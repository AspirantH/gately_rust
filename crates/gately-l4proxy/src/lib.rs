//! Go `internal/l4proxy` 的 Rust 对应物：端口表达式、目标选择、PROXY 协议头、
//! 带连接限制的 TCP 监听与流量统计，供端口转发与协议分流模块共用。

use gately_banlist::default_store;
use gately_iplist::{unmap, Prefix};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_PORTS_PER_RULE: usize = 1024;
const SOURCE_WARN_EVERY: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortPair {
    pub listen: u16,
    pub target: u16,
}

fn split_spec(spec: &str) -> impl Iterator<Item = &str> {
    spec.split([',', '，', ' ', '\t', '\n'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
}

fn parse_port(value: &str) -> Result<u16, String> {
    let value = value.trim();
    let port: u32 = value.parse().map_err(|_| format!("无效端口 {value:?}"))?;
    if port == 0 || port > 65535 {
        return Err(format!("无效端口 {value:?}"));
    }
    Ok(port as u16)
}

/// 解析端口表达式，支持 `80`、`80,443`、`8000-8010` 及其组合，保持书写顺序。
pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in split_spec(spec) {
        let (start, end) = match part.split_once('-') {
            Some((low, high)) => (parse_port(low)?, parse_port(high)?),
            None => {
                let port = parse_port(part)?;
                (port, port)
            }
        };
        if end < start {
            return Err(format!("端口范围 {part:?} 起始大于结束"));
        }
        for port in start..=end {
            out.push(port);
            if out.len() > MAX_PORTS_PER_RULE {
                return Err(format!("单条规则最多 {MAX_PORTS_PER_RULE} 个端口"));
            }
        }
    }
    if out.is_empty() {
        return Err("端口不能为空".into());
    }
    Ok(out)
}

/// 计算监听端口到目标端口的映射；目标端口为空或与监听一一对应。
pub fn map_ports(listen_spec: &str, target_spec: &str) -> Result<Vec<PortPair>, String> {
    let listen = parse_ports(listen_spec).map_err(|error| format!("监听端口: {error}"))?;
    let target = if target_spec.trim().is_empty() {
        listen.clone()
    } else {
        parse_ports(target_spec).map_err(|error| format!("目标端口: {error}"))?
    };
    if target.len() != 1 && target.len() != listen.len() {
        return Err(format!(
            "目标端口数量({})需与监听端口数量({})相同或只填一个",
            target.len(),
            listen.len()
        ));
    }
    Ok(listen
        .into_iter()
        .enumerate()
        .map(|(index, listen_port)| PortPair {
            listen: listen_port,
            target: if target.len() == 1 {
                target[0]
            } else {
                target[index]
            },
        })
        .collect())
}

/// 去掉目标地址两侧的空白与 IPv6 方括号，并丢弃空项。
pub fn clean_targets(targets: &[String]) -> Vec<String> {
    targets
        .iter()
        .map(|value| value.trim().trim_matches(['[', ']']).to_owned())
        .filter(|value| !value.is_empty())
        .collect()
}

fn parse_target_port(raw: &str, port: &str) -> Result<u16, String> {
    let value = parse_port(port)?;
    if value == 0 {
        return Err(format!("目标地址 {raw:?} 的端口无效"));
    }
    Ok(value)
}

fn split_target(raw: &str) -> Result<(String, u16), String> {
    if raw.contains('/') {
        return Err(format!(
            "目标地址 {raw:?} 无效：只填主机名或 IP，不带 http:// 或路径"
        ));
    }
    if raw.starts_with('[') {
        if let Some(host) = raw.strip_suffix(']') {
            return Ok((host.trim_start_matches('[').to_owned(), 0));
        }
        let (host, port) = raw
            .rsplit_once("]:")
            .ok_or_else(|| format!("目标地址 {raw:?} 无效"))?;
        let host = host.trim_start_matches('[');
        if host.is_empty() {
            return Err(format!("目标地址 {raw:?} 无效"));
        }
        return Ok((host.to_owned(), parse_target_port(raw, port)?));
    }
    match raw.matches(':').count() {
        0 => Ok((raw.to_owned(), 0)),
        1 => {
            let (host, port) = raw
                .rsplit_once(':')
                .ok_or_else(|| format!("目标地址 {raw:?} 无效"))?;
            if host.is_empty() {
                return Err(format!("目标地址 {raw:?} 无效"));
            }
            Ok((host.to_owned(), parse_target_port(raw, port)?))
        }
        _ => {
            if raw.parse::<IpAddr>().is_err() {
                return Err(format!("目标地址 {raw:?} 无效：IPv6 地址带端口时写成 [地址]:端口，或把端口填在目标端口里"));
            }
            Ok((raw.to_owned(), 0))
        }
    }
}

/// 清洗目标地址并识别写在地址里的端口。
pub fn split_targets(targets: &[String]) -> Result<(Vec<String>, u16), String> {
    let mut hosts = Vec::new();
    let mut port = 0;
    for raw in targets {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        let (host, found) = split_target(raw)?;
        if host.is_empty() {
            continue;
        }
        if found != 0 {
            if port != 0 && port != found {
                return Err(format!(
                    "目标地址里写的端口不一致（{port} 与 {found}），请把端口填在目标端口里"
                ));
            }
            port = found;
        }
        hosts.push(host);
    }
    Ok((hosts, port))
}

pub fn merge_target_ports(spec: &str, port: u16) -> Result<String, String> {
    if port == 0 {
        return Ok(spec.to_owned());
    }
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(port.to_string());
    }
    if let Ok(ports) = parse_ports(trimmed) {
        if ports.len() == 1 && ports[0] == port {
            return Ok(trimmed.to_owned());
        }
    }
    Err(format!(
        "目标地址里写了端口 {port}，与目标端口 {trimmed} 不一致；请只在一处填写端口"
    ))
}

pub fn merge_target_port(current: u16, port: u16) -> Result<u16, String> {
    if port == 0 || current == port {
        return Ok(current);
    }
    if current == 0 {
        return Ok(port);
    }
    Err(format!(
        "目标地址里写了端口 {port}，与目标端口 {current} 不一致；请只在一处填写端口"
    ))
}

pub fn target_problems(targets: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in targets {
        let raw = raw.trim();
        if raw.is_empty() {
            continue;
        }
        match split_target(raw) {
            Err(error) => out.push(error),
            Ok((_, port)) if port != 0 => out.push(format!(
                "目标地址 {raw:?} 带有端口，连接会失败；请编辑规则，把端口填在目标端口里"
            )),
            Ok(_) => {}
        }
    }
    out
}

pub fn validate_proxy_protocol(version: &str) -> Result<(), String> {
    if matches!(version, "" | "v1" | "v2") {
        Ok(())
    } else {
        Err(format!("不支持的 PROXY 协议版本 {version:?}"))
    }
}

fn proxy_header_v1(source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    let (family, src_ip, dst_ip) = match (source.ip(), destination.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => ("TCP4", src.to_string(), dst.to_string()),
        (src, dst) => ("TCP6", src.to_string(), dst.to_string()),
    };
    format!(
        "PROXY {family} {src_ip} {dst_ip} {} {}\r\n",
        source.port(),
        destination.port()
    )
    .into_bytes()
}

fn proxy_header_v2(source: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    const SIGNATURE: &[u8] = b"\r\n\r\n\0\r\nQUIT\n";
    let mut header = Vec::with_capacity(16 + 36);
    header.extend_from_slice(SIGNATURE);
    header.push(0x21);
    header.push(0x11);
    let address_len = match (source.ip(), destination.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            header.extend_from_slice(&src.octets());
            header.extend_from_slice(&dst.octets());
            header.extend_from_slice(&source.port().to_be_bytes());
            header.extend_from_slice(&destination.port().to_be_bytes());
            16_u16
        }
        (src, dst) => {
            let src = match src {
                IpAddr::V4(value) => value.to_ipv6_mapped(),
                IpAddr::V6(value) => value,
            };
            let dst = match dst {
                IpAddr::V4(value) => value.to_ipv6_mapped(),
                IpAddr::V6(value) => value,
            };
            header.extend_from_slice(&src.octets());
            header.extend_from_slice(&dst.octets());
            header.extend_from_slice(&source.port().to_be_bytes());
            header.extend_from_slice(&destination.port().to_be_bytes());
            36_u16
        }
    };
    let mut length = Vec::with_capacity(2);
    length.extend_from_slice(&address_len.to_be_bytes());
    header.splice(14..14, length);
    header
}

/// 生成 PROXY 协议头与预读数据的合并缓冲区。
pub fn prefix_bytes(
    source: SocketAddr,
    destination: SocketAddr,
    version: &str,
    peeked: &[u8],
) -> Vec<u8> {
    let mut out = match version {
        "v1" => proxy_header_v1(source, destination),
        "v2" => proxy_header_v2(source, destination),
        _ => Vec::new(),
    };
    out.extend_from_slice(peeked);
    out
}

pub fn write_prefix<W: Write>(
    target: &mut W,
    source: SocketAddr,
    destination: SocketAddr,
    version: &str,
    peeked: &[u8],
) -> io::Result<()> {
    let bytes = prefix_bytes(source, destination, version, peeked);
    if bytes.is_empty() {
        return Ok(());
    }
    target.write_all(&bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatsSnapshot {
    pub active_conns: i64,
    pub total_conns: i64,
    pub bytes_in: i64,
    pub bytes_out: i64,
}

#[derive(Debug, Default)]
pub struct Stats {
    active_conns: AtomicI64,
    total_conns: AtomicI64,
    bytes_in: AtomicI64,
    bytes_out: AtomicI64,
}

impl Stats {
    pub fn add_active(&self, delta: i64) {
        self.active_conns.fetch_add(delta, Ordering::Relaxed);
    }

    pub fn add_total(&self, delta: i64) {
        self.total_conns.fetch_add(delta, Ordering::Relaxed);
    }

    pub fn add_bytes_in(&self, delta: i64) {
        self.bytes_in.fetch_add(delta, Ordering::Relaxed);
    }

    pub fn add_bytes_out(&self, delta: i64) {
        self.bytes_out.fetch_add(delta, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            active_conns: self.active_conns.load(Ordering::Relaxed),
            total_conns: self.total_conns.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    pub max: usize,
    pub per_source: usize,
    pub exempt: Vec<Prefix>,
}

impl Limits {
    pub fn equal(&self, other: &Self) -> bool {
        self.max == other.max && self.per_source == other.per_source && self.exempt == other.exempt
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max: 256,
            per_source: 128,
            exempt: Vec::new(),
        }
    }
}

pub fn per_source_limit(rule: usize, default: usize, total: usize) -> usize {
    let mut limit = if rule > 0 { rule } else { default };
    if limit == 0 {
        limit = total / 2;
    }
    limit.clamp(1, total.max(1))
}

/// 解析不受单来源限制约束的地址段；单个 IP 视为 /32 或 /128。
pub fn parse_exempt(list: &[String]) -> Result<Vec<Prefix>, String> {
    let mut out = Vec::new();
    for value in list {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        let prefix = if value.contains('/') {
            Prefix::parse(value).map_err(|error| error.0)?
        } else {
            let addr = value
                .parse::<IpAddr>()
                .map_err(|_| format!("无效的网段 {value:?}"))?;
            Prefix::from_addr(addr)
        };
        out.push(prefix);
    }
    Ok(out)
}

fn in_cidr(addr: IpAddr, cidr: &str) -> bool {
    Prefix::parse(cidr)
        .map(|prefix| prefix.contains(addr))
        .unwrap_or(false)
}

fn exempt_source(addr: IpAddr) -> bool {
    let addr = unmap(addr);
    addr.is_loopback()
        || addr.is_unspecified()
        || in_cidr(addr, "100.64.0.0/10")
        || in_cidr(addr, "10.0.0.0/8")
        || in_cidr(addr, "172.16.0.0/12")
        || in_cidr(addr, "192.168.0.0/16")
        || in_cidr(addr, "169.254.0.0/16")
        || in_cidr(addr, "0.0.0.0/8")
        || in_cidr(addr, "fc00::/7")
        || in_cidr(addr, "fe80::/10")
}

fn source_key(addr: IpAddr) -> Prefix {
    let addr = unmap(addr);
    let bits = if addr.is_ipv4() { 32 } else { 64 };
    Prefix::parse(&format!("{addr}/{bits}"))
        .expect("由合法地址与固定位数构造的网段应能解析")
        .masked()
}

#[derive(Debug, Default)]
pub struct WarnThrottle {
    at: Mutex<Option<Instant>>,
    suppressed: Mutex<usize>,
}

impl WarnThrottle {
    pub fn allow(&self, now: Instant) -> (bool, usize) {
        let mut at = self.at.lock().unwrap_or_else(|error| error.into_inner());
        let mut suppressed = self
            .suppressed
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(previous) = *at {
            if now.duration_since(previous) < SOURCE_WARN_EVERY {
                *suppressed += 1;
                return (false, 0);
            }
        }
        let count = *suppressed;
        *at = Some(now);
        *suppressed = 0;
        (true, count)
    }
}

#[derive(Debug)]
struct SourceLimiter {
    limit: usize,
    exempt: Vec<Prefix>,
    counts: Mutex<HashMap<String, usize>>,
    warn: WarnThrottle,
}

pub enum Admission {
    Allowed(Option<SourceGuard>),
    Denied,
}

pub struct SourceGuard {
    limiter: Arc<SourceLimiter>,
    key: String,
}

impl Drop for SourceGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(count) = counts.get_mut(&self.key) {
            if *count <= 1 {
                counts.remove(&self.key);
            } else {
                *count -= 1;
            }
        }
    }
}

impl SourceLimiter {
    fn new(limits: &Limits) -> Option<Arc<Self>> {
        (limits.per_source > 0).then(|| {
            Arc::new(Self {
                limit: limits.per_source,
                exempt: limits.exempt.clone(),
                counts: Mutex::new(HashMap::new()),
                warn: WarnThrottle::default(),
            })
        })
    }

    fn acquire(self: &Arc<Self>, addr: IpAddr) -> Admission {
        let addr = unmap(addr);
        if exempt_source(addr) || self.exempt.iter().any(|prefix| prefix.contains(addr)) {
            return Admission::Allowed(None);
        }
        let key = source_key(addr).to_string();
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if counts.get(&key).copied().unwrap_or(0) >= self.limit {
            return Admission::Denied;
        }
        *counts.entry(key.clone()).or_insert(0) += 1;
        drop(counts);
        Admission::Allowed(Some(SourceGuard {
            limiter: Arc::clone(self),
            key,
        }))
    }

    fn should_warn(&self, now: Instant) -> (bool, usize) {
        self.warn.allow(now)
    }
}

/// 管理一条规则的全部 TCP 监听器与连接线程；`stop` 后不再接受新连接并等待线程退出。
pub struct Server {
    cancel: Arc<AtomicBool>,
    listeners: Mutex<Vec<TcpListener>>,
    streams: Arc<Mutex<HashMap<u64, TcpStream>>>,
    handles: Arc<Mutex<Vec<JoinHandle<()>>>>,
    next_connection: Arc<AtomicU64>,
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

impl Server {
    pub fn new() -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            listeners: Mutex::new(Vec::new()),
            streams: Arc::new(Mutex::new(HashMap::new())),
            handles: Arc::new(Mutex::new(Vec::new())),
            next_connection: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn serve_tcp<W, H>(
        &self,
        address: &str,
        limits: Limits,
        warn: W,
        handle: H,
    ) -> io::Result<()>
    where
        W: Fn(String) + Send + Sync + 'static,
        H: Fn(TcpStream) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(address)?;
        self.serve_tcp_listener(listener, limits, warn, handle)
    }

    pub fn serve_tcp_listener<W, H>(
        &self,
        listener: TcpListener,
        limits: Limits,
        warn: W,
        handle: H,
    ) -> io::Result<()>
    where
        W: Fn(String) + Send + Sync + 'static,
        H: Fn(TcpStream) + Send + Sync + 'static,
    {
        listener.set_nonblocking(true)?;
        let stored = listener.try_clone()?;
        self.listeners
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(stored);
        let warn: Arc<dyn Fn(String) + Send + Sync> = Arc::new(warn);
        let handle: Arc<dyn Fn(TcpStream) + Send + Sync> = Arc::new(handle);
        let per_source = SourceLimiter::new(&limits);
        let full_warn = Arc::new(WarnThrottle::default());
        let (tx, rx) = mpsc::sync_channel::<()>(limits.max);
        for _ in 0..limits.max {
            let _ = tx.send(());
        }
        let permits = Arc::new(Mutex::new(rx));
        let address = listener.local_addr()?.to_string();
        let cancel = Arc::clone(&self.cancel);
        let streams = Arc::clone(&self.streams);
        let handles = Arc::clone(&self.handles);
        let self_next_id = Arc::clone(&self.next_connection);
        let worker_permits = Arc::clone(&permits);
        let worker_handles = Arc::clone(&handles);
        let worker = thread::spawn(move || loop {
            if cancel.load(Ordering::Acquire) {
                return;
            }
            let (stream, peer) = match listener.accept() {
                Ok(value) => value,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(error) if cancel.load(Ordering::Acquire) => {
                    let _ = error;
                    return;
                }
                Err(error) => {
                    warn(format!("accept 失败: {error}"));
                    thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            let remote = peer.to_string();
            let source = unmap(peer.ip());
            if default_store().banned(source) {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                continue;
            }
            let guard = match &per_source {
                Some(limiter) => match limiter.acquire(source) {
                    Admission::Allowed(guard) => guard,
                    Admission::Denied => {
                        let (should, more) = limiter.should_warn(Instant::now());
                        if should {
                            let key = source_key(source);
                            let suffix = if more > 0 {
                                format!("（此前 10 秒内另有 {more} 个连接因此被拒绝）")
                            } else {
                                String::new()
                            };
                            warn(format!(
                                "{address} 来源 {key} 的并发连接数已达单来源上限 {}，拒绝 {remote}{suffix}。若它是中转或前置代理，请调高规则的单来源最大连接数，或把它加入全局设置的不受单来源限制的来源",
                                limiter.limit
                            ));
                        }
                        let _ = stream.shutdown(std::net::Shutdown::Both);
                        continue;
                    }
                },
                None => None,
            };
            let permit = worker_permits
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .try_recv();
            if permit.is_err() {
                drop(guard);
                let (should, more) = full_warn.allow(Instant::now());
                if should {
                    let suffix = if more > 0 {
                        format!("（此前 10 秒内另有 {more} 个连接因此被拒绝）")
                    } else {
                        String::new()
                    };
                    warn(format!(
                        "{address} 超过最大连接数 {}，拒绝 {remote}{suffix}",
                        limits.max
                    ));
                }
                let _ = stream.shutdown(std::net::Shutdown::Both);
                continue;
            }
            let id = self_next_id.fetch_add(1, Ordering::Relaxed);
            if let Ok(tracked) = stream.try_clone() {
                streams
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .insert(id, tracked);
            }
            let handler = Arc::clone(&handle);
            let sem_release = tx.clone();
            let handler_streams = Arc::clone(&streams);
            let handler_handles = Arc::clone(&worker_handles);
            let joined = thread::spawn(move || {
                let _guard = guard;
                handler(stream);
                let _ = sem_release.send(());
                handler_streams
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .remove(&id);
            });
            handler_handles
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(joined);
        });
        handles
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(worker);
        Ok(())
    }

    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Release);
        self.listeners
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
        let streams: Vec<TcpStream> = std::mem::take(
            &mut *self
                .streams
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        )
        .into_values()
        .collect();
        for stream in streams {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        let handles: Vec<JoinHandle<()>> = std::mem::take(
            &mut *self
                .handles
                .lock()
                .unwrap_or_else(|error| error.into_inner()),
        );
        for handle in handles {
            let _ = handle.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 按轮询顺序连接目标，失败时依次尝试下一个。
pub struct Picker {
    hosts: Vec<String>,
    next: AtomicU64,
}

impl Picker {
    pub fn new(hosts: Vec<String>) -> Self {
        Self {
            hosts,
            next: AtomicU64::new(0),
        }
    }

    pub fn hosts(&self) -> &[String] {
        &self.hosts
    }

    pub fn order(&self) -> Vec<String> {
        if self.hosts.is_empty() {
            return Vec::new();
        }
        let start = (self.next.fetch_add(1, Ordering::Relaxed) as usize) % self.hosts.len();
        (0..self.hosts.len())
            .map(|index| self.hosts[(start + index) % self.hosts.len()].clone())
            .collect()
    }

    pub fn dial_tcp(&self, port: u16, timeout: Duration) -> io::Result<TcpStream> {
        let mut last_error = io::Error::new(io::ErrorKind::NotFound, "没有目标地址");
        for host in self.order() {
            let host = host.trim_matches(['[', ']']).to_owned();
            let addresses = match (host.as_str(), port).to_socket_addrs() {
                Ok(addresses) => addresses,
                Err(error) => {
                    last_error = error;
                    continue;
                }
            };
            for address in addresses {
                match TcpStream::connect_timeout(&address, timeout) {
                    Ok(stream) => return Ok(stream),
                    Err(error) => last_error = error,
                }
            }
        }
        Err(last_error)
    }
}

/// 双向复制连接数据并返回客户端到目标、目标到客户端的字节数。
pub fn join_streams(client: &mut TcpStream, target: &TcpStream) -> io::Result<(i64, i64)> {
    let mut upstream = client.try_clone()?;
    let mut upstream_target = target.try_clone()?;
    let mut downstream = client.try_clone()?;
    let mut target_reader = target.try_clone()?;
    let upload = thread::spawn(move || {
        let mut buffer = [0_u8; 32 * 1024];
        let mut total = 0_i64;
        loop {
            let read = match upstream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(size) => size,
            };
            if upstream_target.write_all(&buffer[..read]).is_err() {
                break;
            }
            total += read as i64;
        }
        let _ = upstream_target.shutdown(std::net::Shutdown::Write);
        total
    });
    let mut buffer = [0_u8; 32 * 1024];
    let mut download = 0_i64;
    loop {
        let read = match target_reader.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(size) => size,
        };
        if downstream.write_all(&buffer[..read]).is_err() {
            break;
        }
        download += read as i64;
    }
    let _ = downstream.shutdown(std::net::Shutdown::Write);
    let upload = upload.join().unwrap_or(0);
    Ok((upload, download))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn parses_ports_and_maps_targets() {
        assert_eq!(
            parse_ports("80, 443,8000-8002").unwrap(),
            vec![80, 443, 8000, 8001, 8002]
        );
        assert!(parse_ports("1-65536").is_err());
        assert_eq!(
            map_ports("80,443", "8080").unwrap(),
            vec![
                PortPair {
                    listen: 80,
                    target: 8080
                },
                PortPair {
                    listen: 443,
                    target: 8080
                }
            ]
        );
        assert!(map_ports("80,443", "1,2,3").is_err());
    }

    #[test]
    fn splits_and_merges_target_addresses() {
        let (hosts, port) =
            split_targets(&[" 127.0.0.1:8080 ".into(), "[::1]:8080".into()]).unwrap();
        assert_eq!(hosts, vec!["127.0.0.1", "::1"]);
        assert_eq!(port, 8080);
        assert!(split_targets(&["127.0.0.1:80".into(), "127.0.0.1:81".into()]).is_err());
        assert_eq!(merge_target_port(0, 8080).unwrap(), 8080);
        assert!(merge_target_port(80, 8080).is_err());
        assert!(target_problems(&["127.0.0.1:80".into()])[0].contains("带有端口"));
    }

    #[test]
    fn computes_limits_and_exemptions() {
        assert_eq!(per_source_limit(0, 0, 256), 128);
        assert_eq!(per_source_limit(4, 0, 256), 4);
        assert_eq!(per_source_limit(1000, 0, 256), 256);
        let exempt = parse_exempt(&["198.51.100.7".into(), "2001:db8:9::/48".into()]).unwrap();
        assert_eq!(exempt.len(), 2);
        assert!(parse_exempt(&["bad".into()]).is_err());
    }

    #[test]
    fn writes_proxy_protocol_headers() {
        let source: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let destination: SocketAddr = "192.0.2.2:80".parse().unwrap();
        let v1 = prefix_bytes(source, destination, "v1", b"payload");
        assert!(v1.starts_with(b"PROXY TCP4 192.0.2.1 192.0.2.2 1234 80\r\n"));
        assert!(v1.ends_with(b"payload"));
        let v2 = prefix_bytes(source, destination, "v2", b"x");
        assert!(v2.starts_with(b"\r\n\r\n\0\r\nQUIT\n"));
        assert_eq!(v2[14], 0);
        assert_eq!(v2[15], 16);
    }

    #[test]
    fn server_accepts_and_pumps_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = Server::new();
        server
            .serve_tcp_listener(
                listener,
                Limits::default(),
                |_| {},
                |mut stream| {
                    let mut buffer = [0_u8; 16];
                    if let Ok(size) = stream.read(&mut buffer) {
                        let _ = stream.write_all(&buffer[..size]);
                    }
                },
            )
            .unwrap();
        let mut client = TcpStream::connect(address).unwrap();
        client.write_all(b"ping").unwrap();
        let mut reply = [0_u8; 4];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ping");
        server.stop();
    }

    #[test]
    fn join_streams_relays_both_directions() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_address = echo.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = echo.accept().unwrap();
            let mut buffer = [0_u8; 8];
            let size = stream.read(&mut buffer).unwrap();
            stream.write_all(&buffer[..size]).unwrap();
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let mut initiator = TcpStream::connect(address).unwrap();
        let (mut client, _) = listener.accept().unwrap();
        let target = TcpStream::connect(echo_address).unwrap();
        initiator.write_all(b"ping").unwrap();
        initiator.shutdown(std::net::Shutdown::Write).unwrap();
        let (upload, download) = join_streams(&mut client, &target).unwrap();
        assert_eq!((upload, download), (4, 4));
        let mut reply = [0_u8; 4];
        initiator.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ping");
        server.join().unwrap();
    }

    #[test]
    fn picker_rotates_targets() {
        let picker = Picker::new(vec!["a".into(), "b".into()]);
        assert_eq!(picker.order(), vec!["a", "b"]);
        assert_eq!(picker.order(), vec!["b", "a"]);
    }
}
