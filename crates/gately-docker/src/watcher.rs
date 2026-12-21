//! Docker Engine `/events` 后台订阅 watcher。
//!
//! 对应 Go `internal/modules/docker/watch.go` 的 `watchEvents` /
//! `publishContainerEvent` / `runEventWatch`：订阅 `die` 与 `oom` 容器事件，
//! 转换成 `docker.exited` 通知事件发布到 gately-events 通知总线；连接中断后静默重连，
//! 停止信号会唤醒读取循环并结束后台线程，不阻塞调用方。

use crate::{container_event_reason, rfc3339_unix_seconds, short_id, Client, LogLevel};
use gately_events::{publish_notice, Notice};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 生产环境默认读取超时：定时检查停止信号，避免永久阻塞在 socket 读取上。
pub const EVENTS_POLL_INTERVAL: Duration = Duration::from_secs(1);
/// 生产环境断线重连间隔，与 Go `runEventWatch` 的 30 秒保持一致。
pub const EVENTS_RECONNECT_DELAY: Duration = Duration::from_secs(30);

const EVENTS_FILTERS: &str = r#"{"type":["container"],"event":["die","oom"]}"#;

/// 事件流中一条 Docker 事件（只取用关心的字段）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DockerEvent {
    pub typ: String,
    pub action: String,
    pub id: String,
    pub attributes: HashMap<String, String>,
}

impl DockerEvent {
    pub fn name(&self) -> &str {
        self.attributes
            .get("name")
            .map(String::as_str)
            .unwrap_or("")
    }

    pub fn image(&self) -> &str {
        self.attributes
            .get("image")
            .map(String::as_str)
            .unwrap_or("")
    }

    pub fn exit_code(&self) -> Option<&str> {
        self.attributes.get("exitCode").map(String::as_str)
    }

    /// 容器显示名：优先使用 name 属性，缺失时回退到短 ID（与 Go 一致）。
    pub fn display_name(&self) -> String {
        let name = self.name();
        if name.is_empty() {
            short_id(&self.id)
        } else {
            name.to_string()
        }
    }
}

/// 解析一行换行分隔的 Docker 事件 JSON；格式不符时返回 `None`。
pub fn parse_event_line(line: &str) -> Option<DockerEvent> {
    let value: Value = serde_json::from_str(line).ok()?;
    let typ = value
        .get("Type")
        .or_else(|| value.get("type"))
        .and_then(Value::as_str)?
        .to_string();
    let action = value
        .get("Action")
        .or_else(|| value.get("action"))
        .and_then(Value::as_str)?
        .to_string();
    let actor = value.get("Actor").or_else(|| value.get("actor"));
    let id = actor
        .and_then(|item| item.get("ID").or_else(|| item.get("id")))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let mut attributes = HashMap::new();
    if let Some(items) = actor
        .and_then(|item| item.get("Attributes").or_else(|| item.get("attributes")))
        .and_then(Value::as_object)
    {
        for (key, item) in items {
            if let Some(text) = item.as_str() {
                attributes.insert(key.clone(), text.to_string());
            }
        }
    }
    Some(DockerEvent {
        typ,
        action,
        id,
        attributes,
    })
}

/// 把容器事件转换成 `docker.exited` 通知；无关动作与退出码为 0 的 `die` 不发布。
pub fn container_event_notice(event: &DockerEvent) -> Option<Notice> {
    let display = event.display_name();
    let (level, title) =
        container_event_reason(&event.action, event.name(), &event.id, event.exit_code())?;
    let level = match level {
        LogLevel::Error => "error",
        LogLevel::Warn => "warn",
        _ => "info",
    }
    .to_string();

    let image = event.image();
    let message = match event.action.as_str() {
        "oom" => {
            if image.is_empty() {
                format!("容器 {display} 触发 OOM。")
            } else {
                format!("容器 {display}（{image}）触发 OOM。")
            }
        }
        "die" => {
            let code = event.exit_code().unwrap_or("");
            if image.is_empty() {
                format!("容器 {display} 退出，退出码 {code}。")
            } else {
                format!("容器 {display}（{image}）退出，退出码 {code}。")
            }
        }
        _ => title.clone(),
    };

    let mut fields = HashMap::new();
    fields.insert("container".to_string(), display.clone());
    if !image.is_empty() {
        fields.insert("image".to_string(), image.to_string());
    }
    if event.action == "die" {
        if let Some(code) = event.exit_code() {
            fields.insert("exitCode".to_string(), code.to_string());
        }
    }

    Some(Notice {
        typ: "docker.exited".to_string(),
        source: display,
        level,
        title,
        message,
        fields,
        time: notice_time(),
    })
}

fn notice_time() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    rfc3339_unix_seconds(seconds)
}

/// Docker Engine `/events` 请求路径；filters 用 query 编码。
pub fn events_path() -> String {
    format!("/events?filters={}", query_escape(EVENTS_FILTERS))
}

fn query_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// 可启动/停止的后台 watcher 句柄。停止时唤醒读取循环并等待线程结束。
#[derive(Debug)]
pub struct EventWatcher {
    cancel: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl EventWatcher {
    /// 使用生产默认超时启动 watcher；配置不可达时不影响调用方，重连在后台线程进行。
    pub fn start(host: &str) -> Self {
        Self::start_with(host, EVENTS_POLL_INTERVAL, EVENTS_RECONNECT_DELAY)
    }

    /// 可配置读取超时与重连间隔，便于测试快速收敛。
    pub fn start_with(host: &str, poll: Duration, reconnect: Duration) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let thread_cancel = Arc::clone(&cancel);
        let host = host.to_string();
        let handle = thread::spawn(move || {
            run_event_watch(&host, &thread_cancel, poll, reconnect);
        });
        Self {
            cancel,
            handle: Some(handle),
        }
    }

    pub fn is_running(&self) -> bool {
        self.handle
            .as_ref()
            .is_some_and(|handle| !handle.is_finished())
    }

    pub fn stop(&mut self) {
        self.cancel.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EventWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run_event_watch(host: &str, cancel: &Arc<AtomicBool>, poll: Duration, reconnect: Duration) {
    run_event_watch_with(host, cancel, poll, reconnect, |event| {
        if let Some(notice) = container_event_notice(&event) {
            let _ = publish_notice(notice);
        }
    });
}

/// 持续订阅事件；连接中断或客户端不可用时按 `reconnect` 间隔静默重试，停止信号可随时唤醒。
fn run_event_watch_with<F>(
    host: &str,
    cancel: &Arc<AtomicBool>,
    poll: Duration,
    reconnect: Duration,
    mut handle_event: F,
) where
    F: FnMut(DockerEvent),
{
    let path = events_path();
    while !cancel.load(Ordering::SeqCst) {
        let result = Client::new(host)
            .map_err(|error| error.0)
            .and_then(|client| {
                client
                    .stream_events(&path, cancel, poll, |line| {
                        if let Some(event) = parse_event_line(line) {
                            handle_event(event);
                        }
                        Ok(())
                    })
                    .map_err(|error| error.message)
            });
        // 与 Go 一致：不可用时不打印重复日志，仅保持重连。
        let _ = result;
        if cancel.load(Ordering::SeqCst) {
            return;
        }
        wait_cancel(cancel, reconnect);
    }
}

fn wait_cancel(cancel: &AtomicBool, duration: Duration) {
    if duration.is_zero() {
        return;
    }
    let step = Duration::from_millis(50).min(duration);
    let mut waited = Duration::ZERO;
    while waited < duration && !cancel.load(Ordering::SeqCst) {
        thread::sleep(step);
        waited += step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    static EVENT_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn die_event(name: &str, image: &str, code: &str) -> String {
        format!(
            r#"{{"Type":"container","Action":"die","Actor":{{"ID":"abcdef0123456789","Attributes":{{"name":"{name}","image":"{image}","exitCode":"{code}"}}}}}}"#
        )
    }

    fn oom_event(name: &str, image: &str) -> String {
        format!(
            r#"{{"Type":"container","Action":"oom","Actor":{{"ID":"abcdef0123456789","Attributes":{{"name":"{name}","image":"{image}"}}}}}}"#
        )
    }

    fn action_event(action: &str, name: &str) -> String {
        format!(
            r#"{{"Type":"container","Action":"{action}","Actor":{{"ID":"abcdef0123456789","Attributes":{{"name":"{name}","image":"nginx"}}}}}}"#
        )
    }

    #[test]
    fn parses_events_and_builds_notices() {
        let parsed = parse_event_line(&die_event("web", "nginx:1", "137")).expect("die event");
        assert_eq!(parsed.typ, "container");
        assert_eq!(parsed.action, "die");
        assert_eq!(parsed.display_name(), "web");
        let notice = container_event_notice(&parsed).expect("die notice");
        assert_eq!(notice.typ, "docker.exited");
        assert_eq!(notice.level, "warn");
        assert_eq!(notice.fields["exitCode"], "137");
        assert_eq!(notice.fields["image"], "nginx:1");

        let normal = parse_event_line(&die_event("web", "nginx:1", "0")).expect("die 0");
        assert!(container_event_notice(&normal).is_none());

        let oom = parse_event_line(&oom_event("cache", "redis:7")).expect("oom event");
        let notice = container_event_notice(&oom).expect("oom notice");
        assert_eq!(notice.level, "error");
        assert!(notice.title.contains("内存不足"));

        let unrelated = parse_event_line(&action_event("start", "web")).expect("start event");
        assert!(container_event_notice(&unrelated).is_none());
        assert!(parse_event_line("not json").is_none());
        assert!(events_path().contains("die") && events_path().contains("oom"));
    }

    struct FakeEventsDaemon {
        addr: SocketAddr,
        incoming: std::sync::mpsc::Sender<String>,
        events_sent: Arc<AtomicBool>,
        connections: Arc<AtomicUsize>,
        shutdown: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl FakeEventsDaemon {
        fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.set_nonblocking(true).expect("nonblocking");
            let addr = listener.local_addr().expect("addr");
            let (incoming, outgoing) = std::sync::mpsc::channel::<String>();
            let events_sent = Arc::new(AtomicBool::new(false));
            let connections = Arc::new(AtomicUsize::new(0));
            let shutdown = Arc::new(AtomicBool::new(false));
            let sent_flag = Arc::clone(&events_sent);
            let conns = Arc::clone(&connections);
            let stop = Arc::clone(&shutdown);
            let handle = thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            conns.fetch_add(1, Ordering::SeqCst);
                            let mut raw = Vec::new();
                            let mut byte = [0u8; 1];
                            while !raw.ends_with(b"\r\n\r\n") {
                                match stream.read(&mut byte) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => raw.push(byte[0]),
                                }
                            }
                            let request = String::from_utf8_lossy(&raw).into_owned();
                            if request.contains("/version ") {
                                let body = r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#;
                                let response = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = stream.write_all(response.as_bytes());
                                let _ = stream.flush();
                            } else if request.contains("/events") {
                                // 真实 Docker `/events` 使用 chunked；用分块帧验证流读取器。
                                let _ = stream.write_all(
                                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n",
                                );
                                let _ = stream.flush();
                                loop {
                                    if stop.load(Ordering::SeqCst) {
                                        break;
                                    }
                                    match outgoing.recv_timeout(Duration::from_millis(50)) {
                                        Ok(line) => {
                                            let payload = format!("{line}\n");
                                            let frame =
                                                format!("{:X}\r\n{}\r\n", payload.len(), payload);
                                            if stream.write_all(frame.as_bytes()).is_err()
                                                || stream.flush().is_err()
                                            {
                                                break;
                                            }
                                            sent_flag.store(true, Ordering::SeqCst);
                                        }
                                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                                            break
                                        }
                                    }
                                }
                                let _ = stream.write_all(b"0\r\n\r\n");
                            } else {
                                let _ = stream.write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                                );
                            }
                        }
                        Err(error) if error.kind() == ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                addr,
                incoming,
                events_sent,
                connections,
                shutdown,
                handle: Some(handle),
            }
        }

        fn host(&self) -> String {
            format!("tcp://{}", self.addr)
        }

        fn send(&self, line: &str) {
            let _ = self.incoming.send(line.to_string());
        }

        fn stop(&mut self) {
            self.shutdown.store(true, Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn recv_notice(
        receiver: &std::sync::mpsc::Receiver<Notice>,
        timeout: Duration,
    ) -> Option<Notice> {
        receiver.recv_timeout(timeout).ok()
    }

    fn wait_connections(daemon: &FakeEventsDaemon, wanted: usize) {
        for _ in 0..200 {
            if daemon.connections.load(Ordering::SeqCst) >= wanted {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("events daemon did not accept {wanted} connections");
    }

    #[test]
    fn watcher_publishes_die_oom_filters_unrelated_and_stops() {
        let _guard = EVENT_TEST_LOCK
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut daemon = FakeEventsDaemon::start();
        let notices = gately_events::subscribe_notices();
        let mut watcher = EventWatcher::start_with(
            &daemon.host(),
            Duration::from_millis(100),
            Duration::from_millis(100),
        );
        wait_connections(&daemon, 2);

        daemon.send(&die_event("watcher-die-137", "nginx:1.2", "137"));
        let notice = recv_notice(&notices, Duration::from_secs(2)).expect("die notice");
        assert_eq!(notice.typ, "docker.exited");
        assert_eq!(notice.level, "warn");
        assert_eq!(notice.source, "watcher-die-137");
        assert_eq!(notice.fields["exitCode"], "137");

        daemon.send(&oom_event("watcher-oom-1", "redis:7"));
        let notice = recv_notice(&notices, Duration::from_secs(2)).expect("oom notice");
        assert_eq!(notice.source, "watcher-oom-1");
        assert_eq!(notice.level, "error");

        daemon.send(&die_event("watcher-die-zero", "nginx", "0"));
        assert!(recv_notice(&notices, Duration::from_millis(400)).is_none());

        daemon.send(&action_event("start", "watcher-start-1"));
        assert!(recv_notice(&notices, Duration::from_millis(400)).is_none());

        watcher.stop();
        assert!(!watcher.is_running());
        assert!(daemon.events_sent.load(Ordering::SeqCst));
        let connections_after_stop = daemon.connections.load(Ordering::SeqCst);

        daemon.send(&die_event("watcher-after-stop", "nginx", "1"));
        assert!(recv_notice(&notices, Duration::from_millis(400)).is_none());
        thread::sleep(Duration::from_millis(250));
        assert_eq!(
            daemon.connections.load(Ordering::SeqCst),
            connections_after_stop
        );

        daemon.stop();
    }
}
