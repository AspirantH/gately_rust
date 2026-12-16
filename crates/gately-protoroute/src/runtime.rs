//! 规则运行时：预读首包、选择路由并透传连接。全部使用 std::net 线程，不引入 async runtime。

use crate::config::rule_label;
use crate::proxy;
use crate::router::Router;
use crate::sniff::{describe_sniff, sniff_conn_headers, sniff_timeout};
use crate::{Rule, Settings};
use gately_l4proxy as l4;
use gately_logbuf::LogBuffer;
use gately_module::hops;
use serde::Serialize;
use std::collections::HashMap;
use std::io::{self, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SPA_READ_TIMEOUT: Duration = Duration::from_secs(2);
const SPA_MAX_PACKET: usize = 4096;

/// 规则统计快照，字段与 Go 版 `StatsSnapshot` 对齐。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleStats {
    pub active_conns: i64,
    pub total_conns: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub route_conns: Vec<u64>,
    pub default_conns: u64,
    pub rejected: i64,
    pub denied: i64,
    pub knock_denied: i64,
}

/// 运行时可热替换的部分：每条新连接开始时读取一次，替换后旧连接仍使用原表。
struct RuntimeState {
    rule: Rule,
    settings: Settings,
    router: Router,
    filter: Option<gately_iplist::Filter>,
    source: String,
}

impl RuntimeState {
    fn new(rule: Rule, settings: Settings, previous: Option<&RuntimeState>) -> Self {
        let mut router = Router::new(&rule);
        if let Some(previous) = previous {
            router.inherit_counts(&previous.router);
        }
        Self {
            filter: rule.access().compile(),
            source: rule_label(&rule),
            rule,
            settings,
            router,
        }
    }

    fn sniff_timeout(&self) -> Duration {
        sniff_timeout(self.rule.sniff_timeout)
    }

    fn dial_timeout(&self) -> Duration {
        Duration::from_secs(self.settings.dial_timeout.max(1) as u64)
    }
}

struct Shared {
    current: Mutex<Arc<RuntimeState>>,
    stats: Arc<l4::Stats>,
    rejected: AtomicI64,
    denied: AtomicI64,
    knock_denied: AtomicI64,
    logs: Option<Arc<LogBuffer>>,
}

impl Shared {
    fn current(&self) -> Arc<RuntimeState> {
        let state = Arc::clone(
            &*self
                .current
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        );
        state
    }

    fn log(&self, level: &str, message: impl Into<String>) {
        if let Some(logs) = &self.logs {
            let source = self.current().source.clone();
            logs.push(level, &source, message.into());
        }
    }
}

struct ActiveGuard(Arc<l4::Stats>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.add_active(-1);
    }
}

/// 计算规则每端口的连接上限，规则未设置时使用模块全局默认值。
pub fn effective_limits(rule: &Rule, settings: &Settings) -> l4::Limits {
    let max = if rule.max_connections > 0 {
        rule.max_connections as usize
    } else {
        settings.default_max_connections.max(1) as usize
    };
    l4::Limits {
        max,
        per_source: l4::per_source_limit(
            rule.max_conns_per_source.max(0) as usize,
            settings.default_max_conns_per_source.max(0) as usize,
            max,
        ),
        exempt: l4::parse_exempt(&settings.per_source_exempt).unwrap_or_default(),
    }
}

fn listen_address(host: &str, port: u16, protocol: &str) -> String {
    if host.is_empty() {
        if protocol == "tcp4" {
            format!("0.0.0.0:{port}")
        } else {
            format!("[::]:{port}")
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 一条规则的全部 TCP 监听器；`stop` 后不再接受新连接并关闭已有连接。
pub struct Runner {
    shared: Arc<Shared>,
    server: l4::Server,
    rule: Rule,
    settings: Settings,
    pub listen_errors: Vec<String>,
    listening: HashMap<String, Vec<u16>>,
}

impl Runner {
    pub fn new(rule: Rule, settings: Settings, logs: Option<Arc<LogBuffer>>) -> Self {
        let shared = Arc::new(Shared {
            current: Mutex::new(Arc::new(RuntimeState::new(
                rule.clone(),
                settings.clone(),
                None,
            ))),
            stats: Arc::new(l4::Stats::default()),
            rejected: AtomicI64::new(0),
            denied: AtomicI64::new(0),
            knock_denied: AtomicI64::new(0),
            logs,
        });
        Self {
            shared,
            server: l4::Server::new(),
            rule,
            settings,
            listen_errors: Vec::new(),
            listening: HashMap::new(),
        }
    }

    pub fn snapshot(&self) -> RuleStats {
        let current = self.shared.current();
        let base = self.shared.stats.snapshot();
        RuleStats {
            active_conns: base.active_conns,
            total_conns: base.total_conns,
            bytes_in: base.bytes_in,
            bytes_out: base.bytes_out,
            route_conns: current
                .router
                .targets
                .iter()
                .map(|target| target.connections.load(Ordering::Relaxed))
                .collect(),
            default_conns: current
                .router
                .fallback
                .as_ref()
                .map(|target| target.connections.load(Ordering::Relaxed))
                .unwrap_or(0),
            rejected: self.shared.rejected.load(Ordering::Relaxed),
            denied: self.shared.denied.load(Ordering::Relaxed),
            knock_denied: self.shared.knock_denied.load(Ordering::Relaxed),
        }
    }

    pub fn firewall_ports(&self) -> Vec<gately_fwopen::Port> {
        let mut out = Vec::new();
        for protocol in &self.rule.protocols {
            if let Some(ports) = self.listening.get(protocol) {
                out.extend(gately_fwopen::for_listen(
                    protocol,
                    &self.rule.listen_address,
                    ports,
                ));
            }
        }
        out
    }

    pub fn listening_ports(&self) -> Vec<u16> {
        self.listening.values().flatten().copied().collect()
    }

    /// 监听参数与连接上限都不变时才可热替换路由表；有端口监听失败时重启以便重试。
    pub fn can_update(&self, rule: &Rule, settings: &Settings) -> bool {
        if !self.listen_errors.is_empty() {
            return false;
        }
        self.rule.protocols == rule.protocols
            && self.rule.listen_address == rule.listen_address
            && self.rule.listen_ports == rule.listen_ports
            && self.rule.target_ports == rule.target_ports
            && effective_limits(&self.rule, &self.settings).equal(&effective_limits(rule, settings))
    }

    /// 热替换路由表与默认目标，监听器与已有连接保持不变，命中计数由新表继承。
    pub fn update(&mut self, rule: Rule, settings: Settings) {
        let previous = self.shared.current();
        let next = Arc::new(RuntimeState::new(
            rule.clone(),
            settings.clone(),
            Some(&previous),
        ));
        {
            let mut guard = self
                .shared
                .current
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            *guard = next;
        }
        self.rule = rule;
        self.settings = settings;
        self.shared.log("info", "配置已更新，监听未中断");
    }

    /// 为每种协议与每个监听端口建立监听器；部分失败时其余端口照常工作。
    pub fn start(&mut self) -> Result<(), String> {
        let pairs = l4::map_ports(&self.rule.listen_ports, &self.rule.target_ports)?;
        let limits = effective_limits(&self.rule, &self.settings);
        let mut ok = 0;
        for protocol in self.rule.protocols.clone() {
            for pair in &pairs {
                let address = listen_address(&self.rule.listen_address, pair.listen, &protocol);
                let listener = match TcpListener::bind(&address).or_else(|error| {
                    if protocol == "tcp" && self.rule.listen_address.is_empty() {
                        TcpListener::bind(format!("0.0.0.0:{}", pair.listen))
                    } else {
                        Err(error)
                    }
                }) {
                    Ok(listener) => listener,
                    Err(error) => {
                        let message = format!("{protocol} {address} 监听失败: {error}");
                        self.shared.log("error", &message);
                        self.listen_errors.push(message);
                        continue;
                    }
                };
                if protocol == "tcp" && self.rule.listen_address.is_empty() {
                    #[allow(deprecated)]
                    let _ = listener.set_only_v6(false);
                }
                let warn_shared = Arc::clone(&self.shared);
                let handle_shared = Arc::clone(&self.shared);
                let handle_inner = Arc::clone(&handle_shared);
                let target_port = pair.target;
                let listen_port = pair.listen;
                if let Err(error) = self.server.serve_tcp_listener(
                    listener,
                    limits.clone(),
                    move |message| warn_shared.log("warn", message),
                    move |client| {
                        let state = handle_shared.current();
                        handle(&handle_inner, state, client, listen_port, target_port);
                    },
                ) {
                    let message = format!("{protocol} {address} 监听失败: {error}");
                    self.shared.log("error", &message);
                    self.listen_errors.push(message);
                    continue;
                }
                ok += 1;
                self.listening
                    .entry(protocol.clone())
                    .or_default()
                    .push(pair.listen);
                let disabled = self
                    .rule
                    .routes
                    .iter()
                    .filter(|route| route.disabled)
                    .count();
                if disabled > 0 {
                    self.shared.log(
                        "info",
                        format!(
                            "{protocol} {address} 已启动（协议分流，{} 条路由，{disabled} 条已停用）",
                            self.rule.routes.len()
                        ),
                    );
                } else {
                    self.shared.log(
                        "info",
                        format!(
                            "{protocol} {address} 已启动（协议分流，{} 条路由）",
                            self.rule.routes.len()
                        ),
                    );
                }
            }
        }
        if ok == 0 {
            self.stop();
            return Err("所有端口监听失败".into());
        }
        self.shared.log("info", "协议分流规则已启动");
        Ok(())
    }

    pub fn stop(&mut self) {
        self.server.stop();
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle(
    shared: &Shared,
    state: Arc<RuntimeState>,
    mut client: TcpStream,
    listen_port: u16,
    target_port: u16,
) {
    let peer = client.peer_addr().ok();
    let peer_text = peer
        .map(|address| address.to_string())
        .unwrap_or_else(|| "unknown".into());
    let spa = state.rule.has_spa_route();
    let mut knock_only = false;
    if let Some(filter) = &state.filter {
        match filter.reason(peer) {
            gately_iplist::DENY_LIST => {
                shared.denied.fetch_add(1, Ordering::Relaxed);
                shared.log(
                    "debug",
                    format!("{peer_text} 不满足来源 IP 访问控制，已断开"),
                );
                return;
            }
            gately_iplist::DENY_KNOCK => {
                if !spa {
                    shared.knock_denied.fetch_add(1, Ordering::Relaxed);
                    shared.log("debug", format!("{peer_text} 没有有效的敲门授权，已断开"));
                    return;
                }
                knock_only = true;
            }
            _ => {}
        }
    }
    shared.stats.add_active(1);
    let _active = ActiveGuard(Arc::clone(&shared.stats));
    shared.stats.add_total(1);
    let sniff = state.sniff_timeout();
    let _ = client.set_read_timeout(Some(sniff));
    let (peeked, result) =
        match sniff_conn_headers(&mut client, spa, Some(&state.router.want_headers)) {
            Ok(value) => value,
            Err(error) => {
                shared.log("debug", format!("{peer_text} 识别首包失败: {error}"));
                return;
            }
        };
    let _ = client.set_read_timeout(None);
    let target = match state.router.matches(&result) {
        Some(target) => target,
        None => {
            shared.rejected.fetch_add(1, Ordering::Relaxed);
            shared.log(
                "debug",
                format!(
                    "{peer_text} {} 未命中路由且未设置默认目标，已断开",
                    describe_sniff(&result)
                ),
            );
            return;
        }
    };
    let knock_denied = (knock_only && !target.spa)
        || (!target.knock.is_empty()
            && !peer.is_some_and(|address| {
                gately_iplist::knock_gate()
                    .is_some_and(|gate| gate.allowed(address.ip(), &target.knock))
            }));
    if knock_denied {
        shared.knock_denied.fetch_add(1, Ordering::Relaxed);
        shared.log(
            "debug",
            format!(
                "{peer_text} {} 没有有效的敲门授权，已断开",
                describe_sniff(&result)
            ),
        );
        return;
    }
    target.connections.fetch_add(1, Ordering::Relaxed);
    if target.spa {
        handle_spa(shared, &state, &mut client, peer, peeked);
        return;
    }
    let port = if target.fallback {
        target_port
    } else if target.port == 0 {
        listen_port
    } else {
        target.port as u16
    };
    let timeout = state.dial_timeout();
    let mut last_error = io::Error::new(io::ErrorKind::NotFound, "没有目标地址");
    let mut upstream = None;
    for host in target.picker().order() {
        match proxy::dial_tcp(&state.rule.upstream_proxy, &host, port, timeout) {
            Ok(stream) => {
                upstream = Some(stream);
                break;
            }
            Err(error) => last_error = error,
        }
    }
    let mut upstream = match upstream {
        Some(stream) => stream,
        None => {
            shared.log(
                "warn",
                format!(
                    "{peer_text} {} 连接目标失败: {last_error}",
                    describe_sniff(&result)
                ),
            );
            return;
        }
    };
    let destination = upstream
        .peer_addr()
        .unwrap_or_else(|_| "0.0.0.0:0".parse().expect("固定地址可解析"));
    let source = peer.unwrap_or_else(|| "0.0.0.0:0".parse().expect("固定地址可解析"));
    let local_target = destination.ip().is_loopback()
        || matches!(destination.ip(), std::net::IpAddr::V4(addr) if addr.is_private());
    let _hop = if local_target {
        hops::track(
            client.local_addr().ok(),
            upstream.local_addr().ok(),
            &source.to_string(),
            hops::Hop {
                module: "protoroute".to_owned(),
                rule: state.rule.key.clone(),
                route: target.name.clone(),
                ..hops::Hop::default()
            },
        )
    } else {
        None
    };
    if let Err(error) = l4::write_prefix(
        &mut upstream,
        source,
        destination,
        &target.proxy_protocol,
        &peeked,
    ) {
        shared.log("warn", format!("{peer_text} 写入目标失败: {error}"));
        return;
    }
    shared.log(
        "debug",
        format!(
            "{peer_text} {} -> {}",
            describe_sniff(&result),
            upstream
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_default()
        ),
    );
    if let Ok((upload, download)) = l4::join_streams(&mut client, &upstream) {
        shared.stats.add_bytes_in(upload + peeked.len() as i64);
        shared.stats.add_bytes_out(download);
    }
}

fn handle_spa(
    shared: &Shared,
    state: &RuntimeState,
    client: &mut TcpStream,
    peer: Option<SocketAddr>,
    mut packet: Vec<u8>,
) {
    let _ = client.set_read_timeout(Some(SPA_READ_TIMEOUT));
    let mut buffer = [0_u8; 2048];
    while packet.len() <= SPA_MAX_PACKET {
        match client.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(count) => packet.extend_from_slice(&buffer[..count]),
        }
    }
    if packet.len() > SPA_MAX_PACKET {
        shared.log(
            "debug",
            format!(
                "{} 敲门报文超过 {SPA_MAX_PACKET} 字节，已丢弃",
                peer.map(|address| address.to_string()).unwrap_or_default()
            ),
        );
        return;
    }
    let Some(address) = peer else {
        return;
    };
    let via = format!("TCP {}", state.source);
    if gately_knockgate::default_registry()
        .submit(&packet, address.ip(), &via)
        .is_err()
    {
        shared.log(
            "warn",
            format!("{} 发来敲门报文，但端口敲门模块未运行", address),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Route;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;
    use std::time::Instant;

    fn free_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    fn echo_backend() -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let handle = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        if Instant::now() >= deadline {
                            return;
                        }
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            };
            let mut buffer = [0_u8; 4096];
            if let Ok(count) = stream.read(&mut buffer) {
                let _ = stream.write_all(&buffer[..count]);
            }
        });
        (port, handle)
    }

    fn connect(addr: SocketAddr) -> TcpStream {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if let Ok(stream) = TcpStream::connect(addr) {
                return stream;
            }
            if Instant::now() >= until {
                panic!("监听端口未就绪: {addr}");
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_for_stats(runner: &Runner) -> RuleStats {
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            let snapshot = runner.snapshot();
            if snapshot.total_conns == 1
                && snapshot.route_conns == vec![0, 1]
                && snapshot.bytes_in >= 50
                && snapshot.bytes_out > 0
            {
                return snapshot;
            }
            if Instant::now() >= until {
                return snapshot;
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn route(name: &str, host: &str, port: u16) -> Route {
        Route {
            name: name.into(),
            protocol: "http".into(),
            domains: vec![host.into()],
            target_addresses: vec!["127.0.0.1".into()],
            target_port: port as i32,
            ..Route::default()
        }
    }

    fn rule(port: u16, first: u16, second: u16) -> Rule {
        Rule {
            protocols: vec!["tcp".into()],
            listen_address: "127.0.0.1".into(),
            listen_ports: port.to_string(),
            routes: vec![
                route("one", "a.example.com", first),
                route("two", "b.example.com", second),
            ],
            ..Rule::default()
        }
    }

    #[test]
    fn computes_limits() {
        let limits = effective_limits(&Rule::default(), &Settings::default());
        assert_eq!(limits.max, 256);
        assert_eq!(limits.per_source, 128);
    }

    #[test]
    fn dispatches_http_host_to_backend_and_counts() {
        let listen = free_port();
        let (first, first_handle) = echo_backend();
        let (second, second_handle) = echo_backend();
        let mut config = rule(listen, first, second);
        config.validate().unwrap();
        let settings = Settings::default();
        let mut runner = Runner::new(config, settings, None);
        runner.start().unwrap();
        let address: SocketAddr = format!("127.0.0.1:{listen}").parse().unwrap();

        let mut client = connect(address);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: B.Example.COM\r\nX-Test: 1\r\n\r\n")
            .unwrap();
        let mut reply = vec![0_u8; 256];
        let count = client.read(&mut reply).unwrap();
        // 后端收到的是原始字节，归一化只用于路由匹配。
        assert!(String::from_utf8_lossy(&reply[..count])
            .to_ascii_lowercase()
            .contains("b.example.com"));
        // 上传统计在转发线程读到客户端 EOF 后落账；不关闭写端会让 Linux 上的该线程一直阻塞。
        client.shutdown(std::net::Shutdown::Write).unwrap();
        first_handle.join().unwrap();

        // 后端线程退出不代表转发线程已完成统计；等待计数收敛，断言强度不变。
        let snapshot = wait_for_stats(&runner);
        assert_eq!(snapshot.total_conns, 1);
        assert_eq!(snapshot.route_conns, vec![0, 1]);
        assert!(snapshot.bytes_in >= 50);
        assert!(snapshot.bytes_out > 0);
        runner.stop();
        second_handle.join().unwrap();
    }

    #[test]
    fn hot_update_keeps_route_counts_on_inflight_connections() {
        let listen = free_port();
        let (first, first_handle) = echo_backend();
        let (second, second_handle) = echo_backend();
        let mut config = rule(listen, first, second);
        config.validate().unwrap();
        let changed = config.clone();
        let mut runner = Runner::new(config, Settings::default(), None);
        runner.start().unwrap();
        let address: SocketAddr = format!("127.0.0.1:{listen}").parse().unwrap();

        let mut client = connect(address);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .unwrap();
        let mut reply = [0_u8; 256];
        let _ = client.read(&mut reply).unwrap();
        first_handle.join().unwrap();
        assert_eq!(runner.snapshot().route_conns[0], 1);

        let mut updated = changed.clone();
        updated.routes[0].target_port = second as i32;
        assert!(runner.can_update(&updated, &Settings::default()));
        runner.update(updated, Settings::default());
        assert_eq!(runner.snapshot().route_conns[0], 1);

        let mut client = connect(address);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .unwrap();
        let mut reply = [0_u8; 256];
        let _ = client.read(&mut reply).unwrap();
        assert_eq!(runner.snapshot().route_conns[0], 2);
        runner.stop();
        second_handle.join().unwrap();
    }

    #[test]
    fn denies_source_in_blacklist_without_dialing() {
        let listen = free_port();
        let (first, backend) = echo_backend();
        let mut config = rule(listen, first, free_port());
        config.ip_mode = gately_iplist::MODE_BLACKLIST.into();
        config.ip_list = vec!["127.0.0.1".into()];
        config.validate().unwrap();
        let mut runner = Runner::new(config, Settings::default(), None);
        runner.start().unwrap();
        let address: SocketAddr = format!("127.0.0.1:{listen}").parse().unwrap();
        let mut client = connect(address);
        let _ = client.write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n");
        client
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut reply = [0_u8; 8];
        assert!(client.read(&mut reply).unwrap_or(0) == 0);
        assert_eq!(runner.snapshot().denied, 1);
        runner.stop();
        backend.join().unwrap();
    }
}
