//! 端口转发规则运行时：TCP/UDP 监听、访问控制、目标选择、统计与热更新。

use crate::{
    config::{Rule, Settings},
    proxy,
};
use gately_banlist::default_store;
use gately_iplist::{unmap, Filter};
use gately_l4proxy::{
    join_streams, parse_exempt, per_source_limit, write_prefix, Limits, Picker, Stats,
    StatsSnapshot, WarnThrottle,
};
use gately_logbuf::LogBuffer;
use gately_module::{hops, Runtime};
use serde::Serialize;
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct RuleStats {
    #[serde(flatten)]
    pub base: StatsSnapshot,
    pub denied: i64,
}

struct Route {
    rule: Rule,
    settings: Settings,
    picker: Picker,
    filter: Option<Filter>,
}

impl Route {
    fn new(rule: Rule, settings: Settings) -> Self {
        let filter = rule.access.to_access().compile();
        let picker = Picker::new(rule.target_addresses.clone());
        Self {
            rule,
            settings,
            picker,
            filter,
        }
    }

    fn dial_tcp(&self, port: u16) -> io::Result<TcpStream> {
        let timeout = Duration::from_secs(self.settings.dial_timeout.max(1) as u64);
        let mut last = io::Error::new(io::ErrorKind::NotFound, "没有目标地址");
        for host in self.picker.order() {
            match proxy::dial_tcp(&self.rule.upstream_proxy, &host, port, timeout) {
                Ok(stream) => return Ok(stream),
                Err(error) => last = error,
            }
        }
        Err(last)
    }
}

fn dial_udp(hosts: &[String], port: u16) -> io::Result<UdpSocket> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "没有目标地址");
    for host in hosts {
        let host = host.trim_matches(['[', ']']);
        let addresses = match (host, port).to_socket_addrs() {
            Ok(addresses) => addresses,
            Err(error) => {
                last = error;
                continue;
            }
        };
        for address in addresses {
            let bind = if address.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let socket = match UdpSocket::bind(bind) {
                Ok(socket) => socket,
                Err(error) => {
                    last = error;
                    continue;
                }
            };
            if let Err(error) = socket.connect(address) {
                last = error;
                continue;
            }
            return Ok(socket);
        }
    }
    Err(last)
}

struct ActiveGuard(Arc<Stats>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.add_active(-1);
    }
}

struct Shared {
    route: Mutex<Arc<Route>>,
    stats: Arc<Stats>,
    denied: AtomicI64,
    runtime: Arc<Runtime>,
    cancel: Arc<AtomicBool>,
    logs: Option<Arc<LogBuffer>>,
    source: Mutex<String>,
}

impl Shared {
    fn log(&self, level: &str, message: impl Into<String>) {
        if let Some(logs) = &self.logs {
            let source = self
                .source
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            logs.push(level, &source, message.into());
        }
    }
}

pub fn effective_limits(rule: &Rule, settings: &Settings) -> (Limits, Duration) {
    let max = if rule.max_connections > 0 {
        rule.max_connections as usize
    } else {
        settings.default_max_connections
    };
    let limits = Limits {
        max,
        per_source: per_source_limit(
            rule.max_conns_per_source.max(0) as usize,
            settings.default_max_conns_per_source,
            max,
        ),
        exempt: parse_exempt(&settings.per_source_exempt).unwrap_or_default(),
    };
    let udp = if rule.udp_session_timeout > 0 {
        Duration::from_secs(rule.udp_session_timeout as u64)
    } else {
        Duration::from_secs(settings.default_udp_session_timeout.max(1) as u64)
    };
    (limits, udp)
}

fn join_host_port(host: &str, port: u16, protocol: &str) -> String {
    if host.is_empty() {
        if protocol.ends_with('6') {
            format!("[::]:{port}")
        } else {
            format!("0.0.0.0:{port}")
        }
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

struct UdpSession {
    socket: UdpSocket,
    last_active: Arc<AtomicU64>,
}

impl Clone for UdpSession {
    fn clone(&self) -> Self {
        Self {
            socket: self.socket.try_clone().expect("UDP 套接字克隆失败"),
            last_active: Arc::clone(&self.last_active),
        }
    }
}

/// 一条规则的运行时；`stop` 关闭监听器、UDP 通道与全部线程。
pub struct Runner {
    shared: Arc<Shared>,
    server: gately_l4proxy::Server,
    rule: Rule,
    settings: Settings,
    pub listen_errors: Vec<String>,
    listening: HashMap<String, Vec<u16>>,
    udp_handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Runner {
    pub fn new(
        rule: Rule,
        settings: Settings,
        logs: Option<Arc<LogBuffer>>,
        runtime: Arc<Runtime>,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        let source = rule.label();
        let shared = Arc::new(Shared {
            route: Mutex::new(Arc::new(Route::new(rule.clone(), settings.clone()))),
            stats: Arc::new(Stats::default()),
            denied: AtomicI64::new(0),
            runtime,
            cancel,
            logs,
            source: Mutex::new(source),
        });
        Self {
            shared,
            server: gately_l4proxy::Server::new(),
            rule,
            settings,
            listen_errors: Vec::new(),
            listening: HashMap::new(),
            udp_handles: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn stats(&self) -> RuleStats {
        RuleStats {
            base: self.shared.stats.snapshot(),
            denied: self.shared.denied.load(Ordering::Relaxed),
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
        self.listening
            .values()
            .flatten()
            .copied()
            .collect::<Vec<_>>()
    }

    pub fn can_update(&self, rule: &Rule, settings: &Settings) -> bool {
        if !self.listen_errors.is_empty() {
            return false;
        }
        let same_listener = self.rule.protocols == rule.protocols
            && self.rule.listen_address == rule.listen_address
            && self.rule.listen_ports == rule.listen_ports
            && self.rule.target_ports == rule.target_ports;
        same_listener
            && effective_limits(&self.rule, &self.settings)
                .0
                .equal(&effective_limits(rule, settings).0)
            && effective_limits(&self.rule, &self.settings).1 == effective_limits(rule, settings).1
    }

    pub fn update(&mut self, rule: Rule, settings: Settings) {
        *self
            .shared
            .source
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = rule.label();
        *self
            .shared
            .route
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Arc::new(Route::new(rule, settings));
        self.shared.log("info", "配置已更新，监听未中断");
    }

    pub fn start(&mut self) -> Result<(), String> {
        let pairs = gately_l4proxy::map_ports(&self.rule.listen_ports, &self.rule.target_ports)?;
        let (limits, udp_timeout) = effective_limits(&self.rule, &self.settings);
        let mut ok = 0;
        for protocol in self.rule.protocols.clone() {
            for pair in &pairs {
                let address = join_host_port(&self.rule.listen_address, pair.listen, &protocol);
                let started = if protocol.starts_with("tcp") {
                    let warn_shared = Arc::clone(&self.shared);
                    let handler_shared = Arc::clone(&self.shared);
                    let target_port = pair.target;
                    self.server.serve_tcp(
                        &address,
                        limits.clone(),
                        move |message| warn_shared.log("warn", message),
                        move |client| {
                            let route = route_from_shared(&handler_shared);
                            handle_tcp(&handler_shared, route, client, target_port);
                        },
                    )
                } else {
                    self.start_udp(&protocol, &address, pair.target, udp_timeout)
                };
                match started {
                    Ok(()) => {
                        ok += 1;
                        self.listening
                            .entry(protocol.clone())
                            .or_default()
                            .push(pair.listen);
                        let targets = self.rule.target_addresses.join("|");
                        self.shared.log(
                            "info",
                            format!("{protocol} {address} -> {targets}:{} 已启动", pair.target),
                        );
                    }
                    Err(error) => {
                        let message = format!("{protocol} {address} 监听失败: {error}");
                        self.shared.log("error", &message);
                        self.listen_errors.push(message);
                    }
                }
            }
        }
        if ok == 0 {
            self.stop();
            return Err("所有端口监听失败".into());
        }
        Ok(())
    }

    fn start_udp(
        &mut self,
        protocol: &str,
        address: &str,
        target_port: u16,
        idle: Duration,
    ) -> io::Result<()> {
        let protocol = protocol.to_owned();
        let address = address.to_owned();
        let socket = UdpSocket::bind(&address)?;
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let shared = Arc::clone(&self.shared);
        let cancel = Arc::clone(&shared.cancel);
        let max_sessions = self.settings.max_udp_sessions.max(1);
        let warn = Arc::new(WarnThrottle::default());
        let sessions: Arc<Mutex<HashMap<SocketAddr, UdpSession>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let handles = Arc::clone(&self.udp_handles);
        let handle = thread::spawn(move || {
            let mut buffer = vec![0_u8; 64 * 1024];
            loop {
                if cancel.load(Ordering::Acquire) || shared.runtime.is_cancelled() {
                    return;
                }
                let (size, peer) = match socket.recv_from(&mut buffer) {
                    Ok(value) => value,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(error) if cancel.load(Ordering::Acquire) => {
                        let _ = error;
                        return;
                    }
                    Err(error) => {
                        shared.log("warn", format!("UDP 读取失败: {error}"));
                        continue;
                    }
                };
                if default_store().banned(unmap(peer.ip())) {
                    continue;
                }
                let route = route_from_shared(&shared);
                let reason = route
                    .filter
                    .as_ref()
                    .map(|filter| filter.reason_ip(peer.ip()))
                    .unwrap_or("");
                if reason == gately_iplist::DENY_LIST {
                    shared.denied.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let existing = {
                    let map = sessions.lock().unwrap_or_else(|error| error.into_inner());
                    map.get(&peer).cloned()
                };
                let session = if let Some(session) = existing {
                    session
                } else {
                    if reason == gately_iplist::DENY_KNOCK {
                        shared.denied.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let count = {
                        let map = sessions.lock().unwrap_or_else(|error| error.into_inner());
                        map.len()
                    };
                    if count >= max_sessions {
                        let (allow, more) = warn.allow(Instant::now());
                        if allow {
                            let suffix = if more > 0 {
                                format!("（此前 10 秒内另有 {more} 个数据包因此被丢弃）")
                            } else {
                                String::new()
                            };
                            shared.log(
                                "warn",
                                format!(
                                    "{protocol} {address} UDP 会话数达到上限 {max_sessions}，丢弃 {peer} 的数据包{suffix}"
                                ),
                            );
                        }
                        continue;
                    }
                    let target = match dial_udp(route.picker.hosts(), target_port) {
                        Ok(target) => target,
                        Err(error) => {
                            shared.log("warn", format!("{peer} 建立 UDP 会话失败: {error}"));
                            continue;
                        }
                    };
                    if cancel.load(Ordering::Acquire) {
                        return;
                    }
                    let last_active = Arc::new(AtomicU64::new(now_nanos()));
                    let session = UdpSession {
                        socket: target,
                        last_active,
                    };
                    {
                        let mut map = sessions.lock().unwrap_or_else(|error| error.into_inner());
                        if map.contains_key(&peer) {
                            continue;
                        }
                        map.insert(peer, session.clone());
                    }
                    shared.stats.add_active(1);
                    shared.stats.add_total(1);
                    spawn_udp_pump(
                        &shared,
                        &cancel,
                        &sessions,
                        &handles,
                        &listener_for_pump(&socket),
                        peer,
                        session.clone(),
                        idle,
                    );
                    session
                };
                session.last_active.store(now_nanos(), Ordering::Relaxed);
                if session.socket.send(&buffer[..size]).is_ok() {
                    shared.stats.add_bytes_in(size as i64);
                }
            }
        });
        self.udp_handles
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(handle);
        Ok(())
    }

    pub fn stop(&mut self) {
        self.shared.cancel.store(true, Ordering::Release);
        self.server.stop();
        let handles: Vec<JoinHandle<()>> = std::mem::take(
            &mut *self
                .udp_handles
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        );
        for handle in handles {
            let _ = handle.join();
        }
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        self.stop();
    }
}

fn now_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0)
}

fn listener_for_pump(socket: &UdpSocket) -> UdpSocket {
    socket.try_clone().expect("UDP 套接字克隆失败")
}

#[allow(clippy::too_many_arguments)]
fn spawn_udp_pump(
    shared: &Arc<Shared>,
    cancel: &Arc<AtomicBool>,
    sessions: &Arc<Mutex<HashMap<SocketAddr, UdpSession>>>,
    handles: &Arc<Mutex<Vec<JoinHandle<()>>>>,
    listener: &UdpSocket,
    peer: SocketAddr,
    session: UdpSession,
    idle: Duration,
) {
    let shared = Arc::clone(shared);
    let cancel = Arc::clone(cancel);
    let sessions = Arc::clone(sessions);
    let listener = listener.try_clone().expect("UDP 套接字克隆失败");
    let handle = thread::spawn(move || {
        let mut buffer = vec![0_u8; 64 * 1024];
        loop {
            if cancel.load(Ordering::Acquire) {
                break;
            }
            let _ = session.socket.set_read_timeout(Some(idle));
            match session.socket.recv(&mut buffer) {
                Ok(size) => {
                    session.last_active.store(now_nanos(), Ordering::Relaxed);
                    if listener.send_to(&buffer[..size], peer).is_ok() {
                        shared.stats.add_bytes_out(size as i64);
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    let last = session.last_active.load(Ordering::Relaxed);
                    if now_nanos().saturating_sub(last) >= idle.as_nanos() as u64 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let mut map = sessions.lock().unwrap_or_else(|error| error.into_inner());
        if let Some(current) = map.get(&peer) {
            if Arc::ptr_eq(&current.last_active, &session.last_active) {
                map.remove(&peer);
                shared.stats.add_active(-1);
            }
        }
    });
    handles
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(handle);
}

fn route_from_shared(shared: &Shared) -> Arc<Route> {
    Arc::clone(
        &*shared
            .route
            .lock()
            .unwrap_or_else(|error| error.into_inner()),
    )
}

fn handle_tcp(shared: &Shared, route: Arc<Route>, mut client: TcpStream, target_port: u16) {
    let peer = client.peer_addr().ok();
    if let Some(filter) = &route.filter {
        if !filter.allows(peer) {
            shared.denied.fetch_add(1, Ordering::Relaxed);
            shared.log(
                "debug",
                format!(
                    "{} 不满足来源 IP 访问控制，已断开",
                    peer.map(|addr| addr.to_string()).unwrap_or_default()
                ),
            );
            return;
        }
    }
    let _active = ActiveGuard(Arc::clone(&shared.stats));
    shared.stats.add_total(1);
    let mut target = match route.dial_tcp(target_port) {
        Ok(stream) => stream,
        Err(error) => {
            shared.log(
                "warn",
                format!(
                    "{} 连接目标失败: {error}",
                    peer.map(|addr| addr.to_string()).unwrap_or_default()
                ),
            );
            return;
        }
    };
    let source = peer.unwrap_or_else(|| "0.0.0.0:0".parse().expect("固定地址可解析"));
    let destination = target
        .peer_addr()
        .unwrap_or_else(|_| "0.0.0.0:0".parse().expect("固定地址可解析"));
    // 目标为本机时登记一跳，管理端即可按对端地址追溯回端口转发规则。
    let local_target = destination.ip().is_loopback()
        || matches!(destination.ip(), std::net::IpAddr::V4(addr) if addr.is_private());
    let _hop = if local_target {
        hops::track(
            client.local_addr().ok(),
            target.local_addr().ok(),
            &source.to_string(),
            hops::Hop {
                module: "portforward".to_owned(),
                rule: route.rule.key.clone(),
                ..hops::Hop::default()
            },
        )
    } else {
        None
    };
    if let Err(error) = write_prefix(
        &mut target,
        source,
        destination,
        &route.rule.proxy_protocol,
        &[],
    ) {
        shared.log("warn", format!("发送 PROXY 协议头失败: {error}"));
        return;
    }
    if let Ok((bytes_in, bytes_out)) = join_streams(&mut client, &target) {
        shared.stats.add_bytes_in(bytes_in);
        shared.stats.add_bytes_out(bytes_out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_effective_limits() {
        let settings = Settings::default();
        let rule = Rule::default();
        let (limits, udp) = effective_limits(&rule, &settings);
        assert_eq!(limits.max, 256);
        assert_eq!(limits.per_source, 128);
        assert_eq!(udp, Duration::from_secs(60));
    }
}
