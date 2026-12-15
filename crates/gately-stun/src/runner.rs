//! 单条 STUN 规则的运行时：TCP/UDP 协议引擎、地址发布、访问控制与统计。

use crate::config::{select_ip, with_default_port, Rule, Settings, BIND_INTERFACE};
use crate::notify::{self, NotifiedStore};
use crate::proto;
use gately_banlist::default_store;
use gately_fwopen::{Group, Port};
use gately_iplist::Filter;
use gately_logbuf::{LogBuffer, Logger};
use gately_stunaddr;
use serde::Serialize;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const STATUS_STOPPED: &str = "stopped";
pub const STATUS_CONNECTING: &str = "connecting";
pub const STATUS_OK: &str = "ok";
pub const STATUS_RETRYING: &str = "retrying";
pub const STATUS_FAILED: &str = "failed";
const MAX_CHECK_FAILURES: usize = 3;
const MAX_HISTORY: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AddrChange {
    pub time: String,
    pub addr: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Stats {
    pub active_conns: i64,
    pub total_conns: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
    pub denied: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RuleState {
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub public_addr: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub local_addr: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub stun_server: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub since: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mapping: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub firewall: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<AddrChange>,
    pub stats: Stats,
}

struct Shared {
    rule: Rule,
    settings: Settings,
    logs: Option<Arc<LogBuffer>>,
    log: Option<Logger>,
    cancel: Arc<AtomicBool>,
    done: AtomicBool,
    state: Mutex<RuleState>,
    stats: Arc<Mutex<Stats>>,
    filter: Mutex<Option<Filter>>,
    port: Mutex<i32>,
    last_published: Mutex<String>,
    last_notified: Mutex<String>,
    notified: Arc<NotifiedStore>,
    server_idx: Mutex<usize>,
    fw: Option<Arc<Group>>,
    target_problems: Vec<String>,
}

/// 可克隆的运行实例句柄；克隆共享同一运行状态。
#[derive(Clone)]
pub struct Runner {
    shared: Arc<Shared>,
}

impl Runner {
    pub fn new(
        rule: Rule,
        settings: Settings,
        logs: Option<Arc<LogBuffer>>,
        notified: Arc<NotifiedStore>,
        fw: Option<Arc<Group>>,
    ) -> Self {
        let log = logs
            .clone()
            .map(|logs| Logger::new(logs, rule.name.clone()));
        let filter = rule.access.to_access().compile();
        let target_problems = if rule.disable_forward {
            Vec::new()
        } else {
            gately_l4proxy::target_problems(&rule.target_addresses)
        };
        let port = rule.local_port;
        let last_notified = notified.get(&rule.key);
        Self {
            shared: Arc::new(Shared {
                rule,
                settings,
                logs,
                log,
                cancel: Arc::new(AtomicBool::new(false)),
                done: AtomicBool::new(true),
                state: Mutex::new(RuleState {
                    status: STATUS_STOPPED.to_owned(),
                    ..RuleState::default()
                }),
                stats: Arc::new(Mutex::new(Stats::default())),
                filter: Mutex::new(filter),
                port: Mutex::new(port),
                last_published: Mutex::new(String::new()),
                last_notified: Mutex::new(last_notified),
                notified,
                server_idx: Mutex::new(0),
                fw,
                target_problems,
            }),
        }
    }

    /// 只替换访问控制过滤器，不打断已建立的穿透会话。
    pub fn set_access(&self, access: &crate::config::AccessConfig) {
        *self.shared.filter.lock().unwrap() = access.to_access().compile();
        log(&self.shared, "info", "来源 IP 访问控制已更新，穿透未中断");
    }

    pub fn start(&self) {
        let shared = Arc::clone(&self.shared);
        shared.cancel.store(false, Ordering::Relaxed);
        shared.done.store(false, Ordering::Relaxed);
        thread::spawn(move || {
            for problem in &shared.target_problems {
                log(&shared, "warn", problem);
            }
            loop {
                set_status(&shared, STATUS_CONNECTING, "");
                let runner = Runner {
                    shared: Arc::clone(&shared),
                };
                let result = if shared.rule.protocol == crate::config::PROTO_UDP4 {
                    session_udp(&shared)
                } else {
                    session_tcp(&runner)
                };
                if shared.cancel.load(Ordering::Relaxed) {
                    break;
                }
                let message = result.err().unwrap_or_else(|| "穿透会话结束".to_owned());
                log(&shared, "error", &message);
                if !shared.rule.auto_retry {
                    gately_stunaddr::delete(&shared.rule.key);
                    set_status(&shared, STATUS_FAILED, &message);
                    break;
                }
                gately_stunaddr::delete(&shared.rule.key);
                set_status(&shared, STATUS_RETRYING, &message);
                let delay = Duration::from_millis(shared.rule.retry_interval.max(1) as u64);
                if sleep_cancel(&shared.cancel, delay) {
                    break;
                }
            }
            shared.done.store(true, Ordering::Relaxed);
        });
    }

    pub fn stop(&self) {
        self.shared.cancel.store(true, Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.shared.done.load(Ordering::Relaxed) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        gately_stunaddr::delete(&self.shared.rule.key);
        if let Some(fw) = &self.shared.fw {
            fw.want(&self.shared.rule.key, Vec::new(), None);
        }
        let mut state = self.shared.state.lock().unwrap();
        state.status = STATUS_STOPPED.to_owned();
        state.error.clear();
        state.public_addr.clear();
    }

    pub fn snapshot(&self) -> RuleState {
        let mut state = self
            .shared
            .state
            .lock()
            .map(|state| state.clone())
            .unwrap_or_default();
        if !self.shared.target_problems.is_empty() {
            let mut messages = self.shared.target_problems.clone();
            if !state.error.is_empty() {
                messages.insert(0, state.error.clone());
            }
            state.error = messages.join("；");
        }
        state.history = state
            .history
            .into_iter()
            .rev()
            .take(MAX_HISTORY)
            .collect::<Vec<_>>();
        state.history.reverse();
        state.stats = self
            .shared
            .stats
            .lock()
            .map(|stats| stats.clone())
            .unwrap_or_default();
        if let Some(fw) = &self.shared.fw {
            if self.shared.rule.auto_firewall {
                state.firewall = fw.status(&self.shared.rule.key);
            }
        }
        state
    }

    pub fn public_addr(&self) -> String {
        self.shared
            .state
            .lock()
            .map(|state| state.public_addr.clone())
            .unwrap_or_default()
    }

    pub fn local_port(&self) -> i32 {
        *self.shared.port.lock().unwrap()
    }
}

fn log(shared: &Shared, level: &str, message: &str) {
    if let Some(logger) = &shared.log {
        match level {
            "warn" => logger.warn(message),
            "error" => logger.error(message),
            "debug" => logger.debug(message),
            _ => logger.info(message),
        }
    }
}

fn set_status(shared: &Shared, status: &str, error: &str) {
    if let Ok(mut state) = shared.state.lock() {
        state.status = status.to_owned();
        state.error = error.to_owned();
        if status != STATUS_OK {
            state.public_addr.clear();
        }
    }
}

fn sleep_cancel(cancel: &AtomicBool, duration: Duration) -> bool {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        if cancel.load(Ordering::Relaxed) {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    cancel.load(Ordering::Relaxed)
}

fn publish(shared: &Shared, addr: SocketAddr) {
    let text = addr.to_string();
    let changed = {
        let mut last = shared.last_published.lock().unwrap();
        let changed = *last != text;
        *last = text.clone();
        let mut state = shared.state.lock().unwrap();
        state.status = STATUS_OK.to_owned();
        state.error.clear();
        state.public_addr = text.clone();
        if changed {
            state.since = notify::rfc3339_now();
            state.history.push(AddrChange {
                time: notify::rfc3339_now(),
                addr: text.clone(),
            });
            if state.history.len() > MAX_HISTORY {
                let start = state.history.len() - MAX_HISTORY;
                state.history.drain(..start);
            }
        }
        changed
    };
    gately_stunaddr::set(&shared.rule.key, &shared.rule.name, addr);
    if changed {
        log(shared, "info", &format!("公网地址: {text}"));
        notify::publish_changed(&shared.rule.name, &shared.rule.key, addr);
    }
    let hooks = notify::webhooks(&shared.rule, &shared.settings);
    if hooks.is_empty() && !shared.rule.script_enable {
        return;
    }
    let mark = format!(
        "{}|{}",
        text,
        notify::notify_fingerprint(&hooks, shared.rule.script_enable, &shared.rule.script)
    );
    let skip = {
        let mut last = shared.last_notified.lock().unwrap();
        let skip = shared.rule.webhook_only_on_change && *last == mark;
        *last = mark.clone();
        skip
    };
    if skip {
        return;
    }
    let shared = Arc::new(NotifyJob {
        rule_key: shared.rule.key.clone(),
        hooks,
        script_enable: shared.rule.script_enable,
        script: shared.rule.script.clone(),
        vars: notify::notify_vars(&shared.rule.name, addr),
        mark,
        notified: Arc::clone(&shared.notified),
        log: shared.log.clone(),
    });
    thread::spawn(move || {
        let mut ok = true;
        for hook in &shared.hooks {
            let result = notify::send_webhook(&hook.config, &shared.vars);
            match result {
                Ok(_) => log_arc(
                    &shared,
                    "info",
                    if hook.global {
                        "全局 Webhook 调用成功"
                    } else {
                        "Webhook 调用成功"
                    },
                ),
                Err(error) => {
                    ok = false;
                    log_arc(
                        &shared,
                        "error",
                        &format!(
                            "{}调用失败: {error}",
                            if hook.global {
                                "全局 Webhook "
                            } else {
                                "Webhook "
                            }
                        ),
                    );
                }
            }
        }
        if shared.script_enable {
            match notify::run_script(&shared.script, &shared.vars) {
                Ok(output) => {
                    let message = if output.is_empty() {
                        "脚本执行完成".to_owned()
                    } else {
                        format!("脚本输出: {output}")
                    };
                    log_arc(&shared, "info", &message);
                }
                Err(error) => {
                    ok = false;
                    log_arc(&shared, "error", &format!("脚本执行失败: {error}"));
                }
            }
        }
        if ok {
            shared.notified.set(&shared.rule_key, shared.mark.clone());
        }
    });
}

struct NotifyJob {
    rule_key: String,
    hooks: Vec<notify::NamedHook>,
    script_enable: bool,
    script: String,
    vars: std::collections::HashMap<String, String>,
    mark: String,
    notified: Arc<NotifiedStore>,
    log: Option<Logger>,
}

fn log_arc(job: &NotifyJob, level: &str, message: &str) {
    if let Some(logger) = &job.log {
        match level {
            "warn" => logger.warn(message),
            "error" => logger.error(message),
            _ => logger.info(message),
        }
    }
}

fn ordered_servers(shared: &Shared) -> Vec<String> {
    let list: Vec<String> = if shared.rule.use_global_servers || shared.rule.stun_servers.is_empty()
    {
        shared
            .settings
            .stun_servers
            .iter()
            .map(|server| with_default_port(server, "3478"))
            .collect()
    } else {
        shared.rule.stun_servers.clone()
    };
    if list.is_empty() {
        return list;
    }
    let start = *shared.server_idx.lock().unwrap() % list.len();
    list[start..]
        .iter()
        .chain(list[..start].iter())
        .cloned()
        .collect()
}

fn remember_server(shared: &Shared, server: &str) {
    let servers = if shared.rule.use_global_servers || shared.rule.stun_servers.is_empty() {
        shared
            .settings
            .stun_servers
            .iter()
            .map(|value| with_default_port(value, "3478"))
            .collect::<Vec<_>>()
    } else {
        shared.rule.stun_servers.clone()
    };
    if let Some(index) = servers.iter().position(|value| value == server) {
        if let Ok(mut idx) = shared.server_idx.lock() {
            *idx = index;
        }
        if let Ok(mut state) = shared.state.lock() {
            state.stun_server = server.to_owned();
        }
    }
}

fn keep_alive_servers(shared: &Shared) -> Vec<String> {
    let list = if shared.rule.keep_alive_servers.is_empty() {
        &shared.settings.keep_alive_servers
    } else {
        &shared.rule.keep_alive_servers
    };
    list.iter()
        .map(|server| with_default_port(server, "80"))
        .collect()
}

fn resolve_bind_ip(shared: &Shared) -> Result<IpAddr, String> {
    match shared.rule.bind.mode.as_str() {
        BIND_INTERFACE => {
            let address = local_ip()
                .ok_or_else(|| format!("读取网卡 {} 失败", shared.rule.bind.interface))?;
            select_ip(&[address.to_string()], &shared.rule.bind.regex).and_then(|selected| {
                selected
                    .parse::<IpAddr>()
                    .map_err(|error: std::net::AddrParseError| error.to_string())
            })
        }
        _ => {
            if shared.rule.bind.ip.is_empty() {
                Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
            } else {
                shared
                    .rule
                    .bind
                    .ip
                    .parse::<Ipv4Addr>()
                    .map(IpAddr::V4)
                    .map_err(|error| error.to_string())
            }
        }
    }
}

fn local_ip() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("203.0.113.1:80").ok()?;
    socket.local_addr().ok().map(|addr| addr.ip())
}

fn listen_socket(ip: IpAddr, port: i32) -> Result<TcpListener, String> {
    TcpListener::bind(SocketAddr::new(ip, port as u16))
        .map_err(|error| format!("监听通道端口失败: {error}"))
}

fn query_tcp(shared: &Shared, timeout: Duration) -> Result<(SocketAddr, String), String> {
    let mut errors = Vec::new();
    for server in ordered_servers(shared) {
        let address = match server.to_socket_addrs() {
            Ok(mut list) => match list.find(|addr| addr.is_ipv4()) {
                Some(addr) => addr,
                None => continue,
            },
            Err(error) => {
                errors.push(format!("{server}: {error}"));
                continue;
            }
        };
        let result = (|| -> Result<SocketAddr, String> {
            let mut stream =
                TcpStream::connect_timeout(&address, timeout).map_err(|error| error.to_string())?;
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            proto::binding_tcp(&mut stream)
        })();
        match result {
            Ok(addr) => {
                remember_server(shared, &server);
                return Ok((addr, server));
            }
            Err(error) => errors.push(format!("{server}: {error}")),
        }
    }
    Err(format!("所有 STUN 服务器查询失败: {}", errors.join("；")))
}

struct KeepAlive {
    stream: TcpStream,
    host: String,
}

impl KeepAlive {
    fn probe(&mut self, timeout: Duration) -> Result<(), String> {
        let _ = self.stream.set_read_timeout(Some(timeout));
        let request = format!(
            "HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: keep-alive\r\nUser-Agent: Mozilla/5.0 (Gately)\r\n\r\n",
            self.host
        );
        self.stream
            .write_all(request.as_bytes())
            .map_err(|error| error.to_string())?;
        let mut response = Vec::new();
        let mut byte = [0u8; 1];
        while response.len() < 16 * 1024 {
            let size = self
                .stream
                .read(&mut byte)
                .map_err(|error| error.to_string())?;
            if size == 0 {
                return Err("服务器关闭了长连接".into());
            }
            response.push(byte[0]);
            if response.ends_with(b"\r\n\r\n") {
                return Ok(());
            }
        }
        Err("HTTP 响应头过长".into())
    }
}

fn dial_keep_alive(shared: &Shared, timeout: Duration) -> Option<KeepAlive> {
    for server in keep_alive_servers(shared) {
        let host = server
            .rsplit_once(':')
            .map(|(host, _)| host.to_owned())
            .unwrap_or_default();
        let address = match server.to_socket_addrs() {
            Ok(mut list) => match list.find(|addr| addr.is_ipv4()) {
                Some(addr) => addr,
                None => continue,
            },
            Err(_) => continue,
        };
        let stream = match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let mut keep_alive = KeepAlive { stream, host };
        if keep_alive.probe(timeout).is_ok() {
            return Some(keep_alive);
        }
    }
    None
}

fn open_firewall(shared: &Shared, proto: &str, port: i32) {
    let Some(fw) = &shared.fw else { return };
    if !shared.rule.auto_firewall || port <= 0 {
        return;
    }
    let mut ports = vec![Port {
        proto: proto.to_owned(),
        port: port as u16,
        end: 0,
        family: "4".into(),
        addr: String::new(),
        iface: String::new(),
        out: false,
    }];
    if (shared.rule.upnp || shared.rule.natpmp) && shared.rule.upnp_internal_port > 0 {
        ports.push(Port {
            proto: proto.to_owned(),
            port: shared.rule.upnp_internal_port as u16,
            end: 0,
            family: "4".into(),
            addr: String::new(),
            iface: String::new(),
            out: false,
        });
    }
    fw.want(&shared.rule.key, ports, shared.logs.clone());
    let status = fw.status(&shared.rule.key);
    if !status.is_empty() {
        let level = if fw.failed(&shared.rule.key) {
            "warn"
        } else {
            "info"
        };
        log(shared, level, &status);
    }
}

fn allows(shared: &Shared, peer: Option<SocketAddr>) -> bool {
    if default_store().banned_peer(peer) {
        return false;
    }
    shared
        .filter
        .lock()
        .map(|filter| filter.as_ref().is_none_or(|filter| filter.allows(peer)))
        .unwrap_or(true)
}

fn session_tcp(runner: &Runner) -> Result<(), String> {
    let shared = &runner.shared;
    let ip = resolve_bind_ip(shared)?;
    let timeout = Duration::from_millis(shared.rule.stun_timeout.max(1) as u64);
    let port = if *shared.port.lock().unwrap() == 0 {
        ephemeral_port(ip)?
    } else {
        *shared.port.lock().unwrap()
    };
    *shared.port.lock().unwrap() = port;
    let (mut public, server) = query_tcp(shared, timeout)?;
    let listen_host = if ip.is_unspecified() {
        "0.0.0.0"
    } else {
        &ip.to_string()
    };
    if let Ok(mut state) = shared.state.lock() {
        state.local_addr = format!("{listen_host}:{port}");
        state.stun_server = server;
    }
    open_firewall(shared, "tcp", port);
    let mut keep_alive = if keep_alive_servers(shared).is_empty() {
        None
    } else {
        match dial_keep_alive(shared, timeout) {
            Some(keep_alive) => Some(keep_alive),
            None => return Err("无法建立保活连接".into()),
        }
    };
    let listener = listen_socket(ip, port)?;
    listener
        .set_nonblocking(true)
        .map_err(|error| error.to_string())?;
    let _hold = gately_openports::hold(listen_host, port as u16);

    let accept_shared = Arc::new(AcceptState {
        shared: Runner {
            shared: Arc::clone(&runner.shared),
        },
        listener,
        stop: AtomicBool::new(false),
    });
    let accept_thread = thread::spawn({
        let state = Arc::clone(&accept_shared);
        move || accept_loop(state)
    });

    let check_result = if shared.rule.disable_check {
        Ok(())
    } else {
        let target = SocketAddr::new(public.ip(), public.port());
        TcpStream::connect_timeout(&target, timeout)
            .map(|_| ())
            .map_err(|error| {
                format!("通道有效性检测失败（公网地址 {public} 不可达，可能不是 NAT1 网络或未做端口映射）: {error}")
            })
    };
    if let Err(error) = check_result {
        accept_shared.stop.store(true, Ordering::Relaxed);
        drop(accept_thread.join());
        return Err(error);
    }
    publish(shared, public);

    let heartbeat = Duration::from_millis(shared.rule.heartbeat_interval.max(1) as u64);
    let check_interval = Duration::from_secs(shared.settings.addr_check_interval.max(1) as u64);
    let mut last_heartbeat = Instant::now();
    let mut last_check = Instant::now();
    let mut failures = 0;
    let result = loop {
        if shared.cancel.load(Ordering::Relaxed) {
            break Ok(());
        }
        thread::sleep(Duration::from_millis(20));
        if last_heartbeat.elapsed() >= heartbeat {
            last_heartbeat = Instant::now();
            let mut reconnect = false;
            if let Some(conn) = keep_alive.as_mut() {
                if let Err(error) = conn.probe(timeout) {
                    log(shared, "warn", &format!("保活连接异常，重新建立: {error}"));
                    reconnect = true;
                }
            }
            if reconnect {
                keep_alive = dial_keep_alive(shared, timeout);
                if keep_alive.is_none() {
                    break Err("保活连接断开".into());
                }
                last_check = Instant::now();
            }
        }
        if last_check.elapsed() >= check_interval {
            last_check = Instant::now();
            match query_tcp(shared, timeout) {
                Ok((next, _)) => {
                    failures = 0;
                    if next != public {
                        log(shared, "warn", &format!("公网地址改变: {public} -> {next}"));
                        public = next;
                    }
                    publish(shared, public);
                }
                Err(error) => {
                    failures += 1;
                    log(
                        shared,
                        "warn",
                        &format!("地址检测失败({failures}/{MAX_CHECK_FAILURES}): {error}"),
                    );
                    if failures >= MAX_CHECK_FAILURES {
                        break Err("连续检测公网地址失败".into());
                    }
                }
            }
        }
    };
    accept_shared.stop.store(true, Ordering::Relaxed);
    drop(accept_thread.join());
    result
}

struct AcceptState {
    shared: Runner,
    listener: TcpListener,
    stop: AtomicBool,
}

fn accept_loop(state: Arc<AcceptState>) {
    let max_conns = if state.shared.shared.rule.max_connections > 0 {
        state.shared.shared.rule.max_connections as usize
    } else {
        256
    };
    let active = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    while !state.stop.load(Ordering::Relaxed) && !state.shared.shared.cancel.load(Ordering::Relaxed)
    {
        match state.listener.accept() {
            Ok((stream, peer)) => {
                let peer = Some(peer);
                if !allows(&state.shared.shared, peer) {
                    bump(&state.shared.shared.stats, |stats| stats.denied += 1);
                    continue;
                }
                if active.load(Ordering::Relaxed) >= max_conns {
                    log(
                        &state.shared.shared,
                        "warn",
                        &format!("超过最大连接数 {max_conns}"),
                    );
                    continue;
                }
                active.fetch_add(1, Ordering::Relaxed);
                let shared = state.shared.clone();
                let active = Arc::clone(&active);
                workers.push(thread::spawn(move || {
                    forward_tcp(&shared, stream);
                    active.fetch_add(usize::MAX, Ordering::Relaxed);
                }));
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return,
        }
    }
    for worker in workers {
        drop(worker.join());
    }
}

fn bump(stats: &Mutex<Stats>, update: impl FnOnce(&mut Stats)) {
    if let Ok(mut guard) = stats.lock() {
        update(&mut guard);
    }
}

fn forward_tcp(runner: &Runner, mut client: TcpStream) {
    let shared = &runner.shared;
    bump(&shared.stats, |stats| {
        stats.active_conns += 1;
        stats.total_conns += 1;
    });
    let mut target = None;
    for host in &shared.rule.target_addresses {
        let address = format!("{host}:{}", shared.rule.target_port);
        if let Ok(stream) = TcpStream::connect(&address) {
            target = Some(stream);
            break;
        }
    }
    let Some(mut target) = target else {
        bump(&shared.stats, |stats| stats.active_conns -= 1);
        return;
    };
    let _ = target.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = client.set_read_timeout(Some(Duration::from_millis(200)));
    let mut to_target = Vec::new();
    let mut from_target = Vec::new();
    loop {
        let mut request = [0u8; 16 * 1024];
        let mut reply = [0u8; 16 * 1024];
        let mut progressed = false;
        match client.read(&mut request) {
            Ok(0) => break,
            Ok(size) => {
                if target.write_all(&request[..size]).is_err() {
                    break;
                }
                bump(&shared.stats, |stats| stats.bytes_in += size as i64);
                progressed = true;
                to_target.push(size);
            }
            Err(ref error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
        match target.read(&mut reply) {
            Ok(0) => break,
            Ok(size) => {
                if client.write_all(&reply[..size]).is_err() {
                    break;
                }
                bump(&shared.stats, |stats| stats.bytes_out += size as i64);
                progressed = true;
                from_target.push(size);
            }
            Err(ref error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
        if !progressed && shared.cancel.load(Ordering::Relaxed) {
            break;
        }
    }
    let _ = (to_target, from_target);
    bump(&shared.stats, |stats| stats.active_conns -= 1);
}

fn ephemeral_port(ip: IpAddr) -> Result<i32, String> {
    TcpListener::bind(SocketAddr::new(ip, 0))
        .map(|listener| listener.local_addr().map(|addr| addr.port() as i32))
        .map_err(|error| error.to_string())
        .and_then(|result| result.map_err(|error| error.to_string()))
}

fn query_udp(shared: &Shared, socket: &UdpSocket, timeout: Duration) -> Result<SocketAddr, String> {
    let mut errors = Vec::new();
    for server in ordered_servers(shared) {
        let address = match server.to_socket_addrs() {
            Ok(mut list) => match list.find(|addr| addr.is_ipv4()) {
                Some(addr) => addr,
                None => continue,
            },
            Err(error) => {
                errors.push(format!("{server}: {error}"));
                continue;
            }
        };
        let (request, id) = proto::new_binding_request();
        if socket.send_to(&request, address).is_err() {
            continue;
        }
        let deadline = Instant::now() + timeout;
        let mut buf = [0u8; 2048];
        let mut found = None;
        while Instant::now() < deadline && found.is_none() {
            match socket.recv_from(&mut buf) {
                Ok((size, from)) => {
                    if proto::message_tx_id(&buf[..size]) == Some(id) {
                        if proto::response_address_changed(from, address) {
                            log(
                                shared,
                                "info",
                                &format!("STUN 响应地址变化: {address} -> {from}"),
                            );
                        }
                        found = Some((size, from));
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => {
                    errors.push(format!("{server}: {error}"));
                    break;
                }
            }
        }
        if let Some((size, _)) = found {
            match proto::parse_binding_response(&buf[..size], id) {
                Ok(addr) => {
                    remember_server(shared, &server);
                    return Ok(addr);
                }
                Err(error) => errors.push(format!("{server}: {error}")),
            }
        } else {
            errors.push(format!("{server}: 超时"));
        }
    }
    Err(format!("所有 STUN 服务器查询失败: {}", errors.join("；")))
}

fn session_udp(shared: &Shared) -> Result<(), String> {
    let ip = resolve_bind_ip(shared)?;
    let timeout = Duration::from_millis(shared.rule.stun_timeout.max(1) as u64);
    let port = if *shared.port.lock().unwrap() == 0 {
        let socket = UdpSocket::bind(SocketAddr::new(ip, 0)).map_err(|error| error.to_string())?;
        let port = socket
            .local_addr()
            .map_err(|error| error.to_string())?
            .port();
        port as i32
    } else {
        *shared.port.lock().unwrap()
    };
    *shared.port.lock().unwrap() = port;
    let socket = UdpSocket::bind(SocketAddr::new(ip, port as u16))
        .map_err(|error| format!("监听通道端口失败: {error}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|error| error.to_string())?;
    let listen_host = if ip.is_unspecified() {
        "0.0.0.0".to_owned()
    } else {
        ip.to_string()
    };
    if let Ok(mut state) = shared.state.lock() {
        state.local_addr = format!("{listen_host}:{port}");
    }
    open_firewall(shared, "udp", port);
    let mut public = query_udp(shared, &socket, timeout)?;
    publish(shared, public);

    let target = shared
        .rule
        .target_addresses
        .first()
        .map(|host| format!("{host}:{}", shared.rule.target_port));
    let mut sessions: HashMap<SocketAddr, (Arc<UdpSocket>, thread::JoinHandle<()>)> =
        HashMap::new();
    let heartbeat = Duration::from_millis(shared.rule.heartbeat_interval.max(1) as u64);
    let mut last_heartbeat = Instant::now();
    let mut failures = 0;
    let result = loop {
        if shared.cancel.load(Ordering::Relaxed) {
            break Ok(());
        }
        let mut buf = [0u8; 64 * 1024];
        match socket.recv_from(&mut buf) {
            Ok((size, from)) => {
                if proto::is_message(&buf[..size]) {
                    continue;
                }
                if !allows(shared, Some(from)) {
                    bump(&shared.stats, |stats| stats.denied += 1);
                    continue;
                }
                if !shared.rule.disable_forward {
                    if let Some(target) = &target {
                        let entry = if let Some(entry) = sessions.get(&from) {
                            Some(entry.0.clone())
                        } else {
                            let upstream =
                                UdpSocket::bind("0.0.0.0:0").map_err(|error| error.to_string())?;
                            upstream
                                .connect(target)
                                .map_err(|error| error.to_string())?;
                            let _ = upstream.set_read_timeout(Some(Duration::from_millis(200)));
                            let upstream = Arc::new(upstream);
                            let pump_socket = Arc::clone(&upstream);
                            let pump_client =
                                socket.try_clone().map_err(|error| error.to_string())?;
                            let pump_shared = RunnerHandleLite {
                                cancel: Arc::clone(&shared.cancel),
                                stats: Arc::clone(&shared.stats),
                            };
                            let handle = thread::spawn(move || {
                                pump_udp(pump_socket, pump_client, from, pump_shared);
                            });
                            sessions.insert(from, (Arc::clone(&upstream), handle));
                            bump(&shared.stats, |stats| {
                                stats.active_conns += 1;
                                stats.total_conns += 1;
                            });
                            Some(Arc::clone(&upstream))
                        };
                        if let Some(upstream) = entry {
                            if upstream.send(&buf[..size]).is_ok() {
                                bump(&shared.stats, |stats| stats.bytes_in += size as i64);
                            }
                        }
                    }
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(error) => break Err(error.to_string()),
        }
        if last_heartbeat.elapsed() >= heartbeat {
            last_heartbeat = Instant::now();
            match query_udp(shared, &socket, timeout) {
                Ok(next) => {
                    failures = 0;
                    if next != public {
                        log(shared, "warn", &format!("公网地址改变: {public} -> {next}"));
                        public = next;
                        publish(shared, public);
                    }
                }
                Err(error) => {
                    failures += 1;
                    log(
                        shared,
                        "warn",
                        &format!("UDP 心跳失败({failures}/{MAX_CHECK_FAILURES}): {error}"),
                    );
                    if failures >= MAX_CHECK_FAILURES {
                        break Err("连续 UDP 心跳失败".into());
                    }
                }
            }
        }
    };
    for (_, (upstream, handle)) in sessions {
        drop(upstream);
        drop(handle.join());
    }
    result
}

struct RunnerHandleLite {
    cancel: Arc<AtomicBool>,
    stats: Arc<Mutex<Stats>>,
}

fn pump_udp(
    upstream: Arc<UdpSocket>,
    client: UdpSocket,
    peer: SocketAddr,
    shared: RunnerHandleLite,
) {
    let mut buf = [0u8; 64 * 1024];
    while !shared.cancel.load(Ordering::Relaxed) {
        match upstream.recv(&mut buf) {
            Ok(size) => {
                if client.send_to(&buf[..size], peer).is_ok() {
                    bump(&shared.stats, |stats| stats.bytes_out += size as i64);
                }
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::FakeStun;
    use gately_logbuf::LogBuffer;

    fn build(rule: Rule, settings: Settings, server: &FakeStun) -> Runner {
        let mut rule = rule;
        rule.use_global_servers = true;
        rule.target_addresses = vec!["127.0.0.1".into()];
        rule.target_port = 9;
        rule.validate().unwrap();
        let logs = Arc::new(LogBuffer::new(100));
        let notified = Arc::new(NotifiedStore::load(std::env::temp_dir().join(format!(
            "gately-stun-runner-{}-{}",
            std::process::id(),
            server.addr().port()
        ))));
        let mut settings = settings;
        settings.stun_servers = vec![server.addr().to_string()];
        settings.keep_alive_servers.clear();
        settings.addr_check_interval = 1;
        Runner::new(rule, settings, Some(logs), notified, None)
    }

    fn wait_for(what: &str, mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(8);
        while Instant::now() < deadline {
            if condition() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("等待超时: {what}");
    }

    #[test]
    fn tcp_publishes_address_and_reports_change() {
        let server = FakeStun::bind().unwrap();
        let rule = Rule {
            name: "tcp".into(),
            protocol: crate::config::PROTO_TCP4.into(),
            heartbeat_interval: 500,
            stun_timeout: 500,
            retry_interval: 500,
            disable_check: true,
            ..Rule::default()
        };
        let runner = build(rule, Settings::default(), &server);
        runner.start();
        wait_for("TCP 穿透成功", || runner.snapshot().status == STATUS_OK);
        let first = runner.snapshot().public_addr;
        assert!(!first.is_empty());
        let key = "tcp-key".to_owned();
        gately_stunaddr::set(&key, "tcp", first.parse().unwrap());

        server.set_map_addr(|_| "203.0.113.9:40000".parse().unwrap());
        wait_for("TCP 地址变化", || {
            runner.snapshot().public_addr == "203.0.113.9:40000"
        });
        assert!(runner.snapshot().history.len() >= 2);
        runner.stop();
        assert_eq!(runner.snapshot().status, STATUS_STOPPED);
        server.close();
    }

    #[test]
    fn udp_publishes_address() {
        let server = FakeStun::bind().unwrap();
        let rule = Rule {
            name: "udp".into(),
            protocol: crate::config::PROTO_UDP4.into(),
            heartbeat_interval: 500,
            stun_timeout: 500,
            retry_interval: 500,
            ..Rule::default()
        };
        let runner = build(rule, Settings::default(), &server);
        runner.start();
        wait_for("UDP 穿透成功", || runner.snapshot().status == STATUS_OK);
        assert!(!runner.snapshot().public_addr.is_empty());
        runner.stop();
        server.close();
    }

    #[test]
    fn failed_query_enters_failed_state() {
        let server = FakeStun::bind().unwrap();
        let mut settings = Settings {
            stun_servers: vec!["127.0.0.1:1".into()],
            ..Settings::default()
        };
        settings.keep_alive_servers.clear();
        let mut rule = Rule {
            name: "bad".into(),
            protocol: crate::config::PROTO_TCP4.into(),
            stun_timeout: 500,
            retry_interval: 500,
            auto_retry: false,
            ..Rule::default()
        };
        rule.use_global_servers = true;
        rule.target_addresses = vec!["127.0.0.1".into()];
        rule.target_port = 9;
        rule.validate().unwrap();
        let logs = Arc::new(LogBuffer::new(100));
        let notified = Arc::new(NotifiedStore::load(
            std::env::temp_dir().join(format!("gately-stun-fail-{}", std::process::id())),
        ));
        let runner = Runner::new(rule, settings, Some(logs), notified, None);
        runner.start();
        wait_for("失败状态", || runner.snapshot().status == STATUS_FAILED);
        runner.stop();
        server.close();
    }
}
