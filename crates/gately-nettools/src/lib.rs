//! Go 版 `internal/modules/nettools` 的纯函数、DTO、任务运行时与 HTTP 路由。
//!
//! 迁移内容包括端口列表、禁止探测列表、扫描网段规范化、MAC/ARP 文本、测速 URL
//! 与任务标题；工具执行通过系统命令和 stdlib 完成，任务仅保存在内存，设置持久化
//! 到 `nettools.json`。模块标识、标题和路由表与 Go 版保持一致。

use gately_config::Store;
use gately_module::{
    Env, Module as ModuleTrait, ModuleError, Request as HttpRequest, Response, Route, Runtime,
};
use serde::{
    de::{DeserializeOwned, Deserializer},
    Deserialize, Serialize,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const ID: &str = "nettools";
pub const TITLE: &str = "网络诊断";

pub const TOOL_PING: &str = "ping";
pub const TOOL_TRACEROUTE: &str = "traceroute";
pub const TOOL_TCP: &str = "tcp";
pub const TOOL_DNS: &str = "dns";
pub const TOOL_SPEED: &str = "speed";
pub const TOOL_SCAN: &str = "scan";

pub const MAX_RUNNING: usize = 4;
pub const MAX_TASKS: usize = 50;
pub const MAX_TASK_LINES: usize = 500;
pub const TASK_TIMEOUT_SECS: u64 = 5 * 60;
pub const MAX_PROBE_PORTS: usize = 1024;
pub const MAX_SCAN_HOSTS: usize = 1024;

pub const DEFAULT_SPEED_URL: &str = "https://speed.cloudflare.com/__down?bytes=50000000";
pub const DEFAULT_DENY: &[&str] = &[
    "169.254.169.254/32",
    "100.100.100.200/32",
    "fd00:ec2::254/128",
];

/// 局域网扫描使用的常见端口，顺序与 Go 版一致。
pub const SCAN_PORTS: &[u16] = &[80, 443, 22, 445, 139, 3389, 8080, 62078, 5000, 53];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NettoolsError(pub String);

impl NettoolsError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for NettoolsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NettoolsError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    addr: IpAddr,
    bits: u8,
}

impl Prefix {
    pub fn parse(value: &str) -> Result<Self, NettoolsError> {
        let (addr, bits) = value
            .split_once('/')
            .ok_or_else(|| NettoolsError::new(format!("无效的网段 {:?}", value)))?;
        if bits.is_empty() || !bits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(NettoolsError::new(format!("无效的网段 {:?}", value)));
        }
        let bits: u8 = bits
            .parse()
            .map_err(|_| NettoolsError::new(format!("无效的网段 {:?}", value)))?;
        let addr = addr
            .parse::<IpAddr>()
            .map_err(|_| NettoolsError::new(format!("无效的网段 {:?}", value)))?;
        let max = ip_max_bits(addr);
        if bits > max {
            return Err(NettoolsError::new(format!("无效的网段 {:?}", value)));
        }
        Ok(Self::new(addr, bits))
    }

    fn new(addr: IpAddr, bits: u8) -> Self {
        Self { addr, bits }
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn bits(&self) -> u8 {
        self.bits
    }

    pub fn masked(&self) -> Self {
        Self::new(mask_addr(self.addr, self.bits), self.bits)
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        if ip_version(self.addr) != ip_version(addr) {
            return false;
        }
        let max = ip_max_bits(self.addr);
        mask_value(ip_value(addr), self.bits, max)
            == mask_value(ip_value(self.addr), self.bits, max)
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

fn string_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default, deserialize_with = "string_vec")]
    pub deny: Vec<String>,
}

impl Settings {
    /// 对应 Go `PUT /settings`：去掉空白条目，保留其余原始输入。
    pub fn cleaned_deny(&self) -> Vec<String> {
        clean_deny(&self.deny)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Request {
    pub tool: String,
    pub target: String,
    pub count: i32,
    pub ports: String,
    #[serde(rename = "type", default)]
    pub record_type: String,
    pub server: String,
    pub url: String,
    pub seconds: i32,
    pub cidr: String,
}

impl Request {
    pub fn new(tool: impl Into<String>) -> Self {
        Self {
            tool: tool.into(),
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TaskStatus {
    Running,
    Done,
    Error,
    Canceled,
}

impl TaskStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Done => "done",
            Self::Error => "error",
            Self::Canceled => "canceled",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Task {
    pub id: String,
    pub tool: String,
    pub title: String,
    pub status: TaskStatus,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub lines: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    pub started: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct FileConfig {
    #[serde(default)]
    settings: Settings,
}

struct TaskEntry {
    task: Task,
    cancel: Arc<AtomicBool>,
    started_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Address(IpAddr),
    Name,
}

fn ip_version(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 6,
    }
}

fn ip_max_bits(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn ip_value(addr: IpAddr) -> u128 {
    match addr {
        IpAddr::V4(addr) => u32::from(addr) as u128,
        IpAddr::V6(addr) => u128::from(addr),
    }
}

fn mask_value(value: u128, bits: u8, max: u8) -> u128 {
    if bits == 0 {
        return 0;
    }
    value & (u128::MAX << (max - bits))
}

fn mask_ip(addr: IpAddr, bits: u8) -> IpAddr {
    match addr {
        IpAddr::V4(addr) => IpAddr::V4(Ipv4Addr::from(
            mask_value(u32::from(addr) as u128, bits, 32) as u32,
        )),
        IpAddr::V6(addr) => IpAddr::V6(Ipv6Addr::from(mask_value(u128::from(addr), bits, 128))),
    }
}

fn mask_addr(addr: IpAddr, bits: u8) -> IpAddr {
    mask_ip(addr, bits)
}

/// 对应 Go 的 `netip.Addr.Unmap()`。
pub fn unmap(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(addr) => addr.to_ipv4_mapped().map_or(IpAddr::V6(addr), IpAddr::V4),
        addr => addr,
    }
}

/// 与 Go `netip.Addr.IsPrivate()` 对 IPv4/IPv6 私有地址的判定一致。
pub fn is_private(addr: IpAddr) -> bool {
    match unmap(addr) {
        IpAddr::V4(addr) => {
            let o = addr.octets();
            o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
        }
        IpAddr::V6(addr) => (addr.octets()[0] & 0xfe) == 0xfc,
    }
}

pub fn is_loopback(addr: IpAddr) -> bool {
    match unmap(addr) {
        IpAddr::V4(addr) => addr.octets()[0] == 127,
        IpAddr::V6(addr) => addr == Ipv6Addr::LOCALHOST,
    }
}

/// 解析 `22, 80,8000-8002,80`，去重并保持顺序，最多 1024 个端口。
pub fn parse_ports(value: &str) -> Result<Vec<u16>, NettoolsError> {
    let mut seen = Vec::new();
    for part in value.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (lo, hi) = part.split_once('-').unwrap_or((part, part));
        let lo = lo.trim();
        let hi = hi.trim();
        let low: u16 = lo
            .parse()
            .map_err(|_| NettoolsError::new(format!("端口 {:?} 无效", part)))?;
        let high: u16 = hi
            .parse()
            .map_err(|_| NettoolsError::new(format!("端口 {:?} 无效", part)))?;
        if low == 0 || low > high {
            return Err(NettoolsError::new(format!("端口 {:?} 无效", part)));
        }
        for port in low..=high {
            if !seen.contains(&port) {
                seen.push(port);
            }
            if seen.len() > MAX_PROBE_PORTS {
                return Err(NettoolsError::new("一次最多探测 1024 个端口"));
            }
        }
    }
    if seen.is_empty() {
        return Err(NettoolsError::new("请填写要探测的端口"));
    }
    Ok(seen)
}

/// 把默认列表与用户配置编译为网段；空条目忽略，IPv4/IPv6 单地址转为 /32、/128。
pub fn build_deny(custom: &[String]) -> Result<Vec<Prefix>, NettoolsError> {
    let mut out = Vec::new();
    let defaults = DEFAULT_DENY.iter().map(|item| (*item).to_string());
    for item in defaults.chain(custom.iter().cloned()) {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        if item.contains('/') {
            out.push(Prefix::parse(item)?.masked());
        } else {
            let addr = item
                .parse::<IpAddr>()
                .map_err(|_| NettoolsError::new(format!("无效的 IP {:?}", item)))?;
            let bits = ip_max_bits(addr);
            out.push(Prefix::new(unmap(addr), bits));
        }
    }
    Ok(out)
}

pub fn clean_deny(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| entry.trim())
        .filter(|entry| !entry.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn deny_contains(deny: &[Prefix], addr: IpAddr) -> bool {
    let addr = unmap(addr);
    deny.iter().any(|prefix| prefix.contains(addr))
}

/// 目标校验的纯函数部分：IP 字面量立即检查禁止列表，域名仅做语法校验。
pub fn check_target(host: &str, deny: &[Prefix]) -> Result<Target, NettoolsError> {
    let host = host.trim();
    if host.is_empty() {
        return Err(NettoolsError::new("请填写目标地址"));
    }
    let literal = host.trim_matches(['[', ']']);
    if let Ok(addr) = literal.parse::<IpAddr>() {
        let addr = unmap(addr);
        if deny_contains(deny, addr) {
            return Err(NettoolsError::new(format!(
                "目标 {} 在禁止探测列表中",
                addr
            )));
        }
        return Ok(Target::Address(addr));
    }
    if host.starts_with('-')
        || host
            .chars()
            .any(|c| matches!(c, ' ' | '/' | '\\' | '?' | '#' | '@'))
    {
        return Err(NettoolsError::new(format!("目标地址 {:?} 无效", host)));
    }
    Ok(Target::Name)
}

fn next_addr(addr: IpAddr) -> Option<IpAddr> {
    match addr {
        IpAddr::V4(addr) => u32::from(addr)
            .checked_add(1)
            .map(|next| IpAddr::V4(Ipv4Addr::from(next))),
        IpAddr::V6(addr) => u128::from(addr)
            .checked_add(1)
            .map(|next| IpAddr::V6(Ipv6Addr::from(next))),
    }
}

/// 解析扫描网段；CIDR 为空时只接受调用方提供的本机网段，其余规则与 Go 一致。
pub fn scan_prefix_with_networks(
    cidr: &str,
    local_networks: &[String],
) -> Result<Prefix, NettoolsError> {
    let value = cidr.trim();
    let value = if value.is_empty() {
        local_networks
            .first()
            .ok_or_else(|| NettoolsError::new("没有找到可扫描的本机网段，请手动填写 CIDR"))?
            .as_str()
    } else {
        value
    };
    let prefix =
        Prefix::parse(value).map_err(|_| NettoolsError::new(format!("网段 {:?} 无效", value)))?;
    let addr = unmap(prefix.addr());
    if !matches!(addr, IpAddr::V4(_)) {
        return Err(NettoolsError::new("目前只支持扫描 IPv4 网段"));
    }
    if !is_private(addr) {
        return Err(NettoolsError::new(
            "出于安全考虑，只允许扫描私有网段（10/8、172.16/12、192.168/16）",
        ));
    }
    Ok(Prefix::new(addr, prefix.bits()).masked())
}

pub fn scan_prefix(cidr: &str) -> Result<Prefix, NettoolsError> {
    scan_prefix_with_networks(cidr, &[])
}

/// 展开扫描目标并移除 IPv4 网络地址与广播地址，网段过大时报错。
pub fn scan_targets(prefix: &Prefix) -> Result<Vec<IpAddr>, NettoolsError> {
    let mut targets = Vec::new();
    let mut current = Some(prefix.masked().addr());
    while let Some(addr) = current {
        if !prefix.contains(addr) {
            break;
        }
        targets.push(addr);
        if targets.len() > MAX_SCAN_HOSTS + 2 {
            return Err(NettoolsError::new(
                "网段过大，一次最多扫描 1024 个地址（相当于 /22）",
            ));
        }
        current = next_addr(addr);
    }
    if matches!(prefix.addr(), IpAddr::V4(_)) && prefix.bits() < 31 && targets.len() > 2 {
        targets = targets[1..targets.len() - 1].to_vec();
    }
    Ok(targets)
}

/// 补齐 macOS ARP 输出中省略的前导零，并统一为小写冒号分隔。
pub fn normalize_mac(value: &str) -> String {
    value
        .to_lowercase()
        .split([':', '-'])
        .filter(|part| !part.is_empty())
        .map(|part| {
            if part.len() == 1 {
                format!("0{}", part)
            } else {
                part.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(":")
}

pub fn mac00(value: &str) -> bool {
    value.is_empty()
        || value == "00:00:00:00:00:00"
        || value.eq_ignore_ascii_case("ff:ff:ff:ff:ff:ff")
        || value == "(incomplete)"
}

fn is_mac_shape(value: &str) -> bool {
    let parts: Vec<&str> = value.split([':', '-']).collect();
    parts.len() == 6
        && parts.iter().all(|part| {
            (1..=2).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
}

fn parse_ipv4_at(line: &str, start: usize) -> Option<(String, usize)> {
    let bytes = line.as_bytes();
    let mut pos = start;
    let mut octets = [0u16; 4];
    for (index, slot) in octets.iter_mut().enumerate() {
        let digit_start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == digit_start {
            return None;
        }
        let octet = line[digit_start..pos].parse::<u16>().ok()?;
        if octet > 255 {
            return None;
        }
        *slot = octet;
        if index < 3 {
            if pos >= bytes.len() || bytes[pos] != b'.' {
                return None;
            }
            pos += 1;
        }
    }
    let addr = Ipv4Addr::new(
        octets[0] as u8,
        octets[1] as u8,
        octets[2] as u8,
        octets[3] as u8,
    );
    Some((addr.to_string(), pos))
}

/// 解析 `arp -an` 风格的单行输出，返回 `(IP, 规范化 MAC)`。
pub fn parse_arp_line(line: &str) -> Option<(String, String)> {
    let bytes = line.as_bytes();
    let mut start = 0;
    while start < bytes.len() {
        if bytes[start].is_ascii_digit() {
            if let Some((ip, mut pos)) = parse_ipv4_at(line, start) {
                if pos < bytes.len() && bytes[pos] == b')' {
                    pos += 1;
                }
                while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                if pos + 2 <= bytes.len()
                    && line
                        .get(pos..pos + 2)
                        .is_some_and(|text| text.eq_ignore_ascii_case("at"))
                {
                    pos += 2;
                    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                        pos += 1;
                    }
                }
                let mac_start = pos;
                while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                let token = &line[mac_start..pos];
                if is_mac_shape(token) {
                    return Some((ip, normalize_mac(token)));
                }
            }
        }
        start += 1;
    }
    None
}

/// 解析 `/proc/net/arp` 的一行；无效 MAC 与未完成条目被忽略。
pub fn parse_proc_arp_line(line: &str) -> Option<(String, String)> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 4 || fields[2] == "0x0" || mac00(fields[3]) {
        return None;
    }
    if fields[0].parse::<Ipv4Addr>().is_err() {
        return None;
    }
    Some((fields[0].to_string(), normalize_mac(fields[3])))
}

fn url_authority(raw: &str) -> Option<(String, String)> {
    let (scheme, rest) = raw.split_once("://")?;
    if scheme.is_empty()
        || scheme
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() {
        return None;
    }
    let hostport = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if hostport.is_empty() {
        return None;
    }
    if let Some(inside) = hostport.strip_prefix('[') {
        let close = inside.find(']')?;
        let remainder = &inside[close + 1..];
        if !remainder.is_empty() && !remainder.starts_with(':') {
            return None;
        }
        let hostname = &inside[..close];
        if hostname.is_empty() {
            return None;
        }
        return Some((hostport[..close + 2].to_string(), hostname.to_string()));
    }
    let (host, hostname) = match hostport.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            (host, host)
        }
        _ => (hostport, hostport),
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), hostname.to_string()))
}

/// 测速任务标题只取 URL 的 host；没有 authority 时保留原始输入。
pub fn speed_host(raw: &str) -> String {
    let raw = raw.trim();
    let raw = if raw.is_empty() {
        DEFAULT_SPEED_URL
    } else {
        raw
    };
    url_authority(raw).map_or_else(|| raw.to_string(), |(host, _)| host)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpUrl {
    pub raw: String,
    pub host: String,
    pub hostname: String,
}

pub fn parse_http_url(raw: &str) -> Result<HttpUrl, NettoolsError> {
    let raw = raw.trim();
    let invalid = || NettoolsError::new("地址需为 http(s):// 开头的完整 URL");
    if raw.chars().any(char::is_whitespace) {
        return Err(invalid());
    }
    let scheme = raw
        .split_once("://")
        .map(|(scheme, _)| scheme)
        .ok_or_else(invalid)?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(invalid());
    }
    let (host, hostname) = url_authority(raw).ok_or_else(invalid)?;
    Ok(HttpUrl {
        raw: raw.to_string(),
        host,
        hostname,
    })
}

fn http_authority(raw: &str) -> &str {
    let rest = raw.split_once("://").map_or(raw, |(_, rest)| rest);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
}

fn http_port(raw: &str) -> u16 {
    let authority = http_authority(raw);
    let port = if let Some(inside) = authority.strip_prefix('[') {
        inside
            .find(']')
            .and_then(|close| authority[close + 2..].strip_prefix(':'))
    } else {
        authority.rsplit_once(':').map(|(_, port)| port)
    };
    port.and_then(|port| port.parse().ok()).unwrap_or(80)
}

pub fn query_value(url: &str, key: &str) -> Option<String> {
    let after_question = url.split_once('?')?.1;
    let query = after_question.split('#').next().unwrap_or(after_question);
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (name == key).then(|| value.to_string())
    })
}

pub fn default_speed_url_bytes() -> Option<u64> {
    query_value(DEFAULT_SPEED_URL, "bytes")?.parse().ok()
}

pub fn tool_title(tool: &str) -> &'static str {
    match tool {
        TOOL_PING => "Ping",
        TOOL_TRACEROUTE => "路由追踪",
        TOOL_TCP => "端口探测",
        TOOL_DNS => "DNS 查询",
        TOOL_SPEED => "测速",
        TOOL_SCAN => "局域网扫描",
        _ => "",
    }
}

/// 前端会提交整个表单，标题只能取当前工具实际使用的字段。
pub fn title(req: &Request) -> String {
    let name = tool_title(&req.tool);
    let arg = match req.tool.as_str() {
        TOOL_SPEED => speed_host(&req.url),
        TOOL_SCAN => req.cidr.trim().to_string(),
        _ => req.target.trim().to_string(),
    };
    if arg.is_empty() {
        name.to_string()
    } else {
        format!("{} {}", name, arg)
    }
}

pub fn well_known_service(port: u16) -> Option<&'static str> {
    match port {
        21 => Some("ftp"),
        22 => Some("ssh"),
        23 => Some("telnet"),
        25 => Some("smtp"),
        53 => Some("dns"),
        80 => Some("http"),
        110 => Some("pop3"),
        143 => Some("imap"),
        443 => Some("https"),
        445 => Some("smb"),
        465 => Some("smtps"),
        587 => Some("submission"),
        993 => Some("imaps"),
        995 => Some("pop3s"),
        1433 => Some("mssql"),
        3306 => Some("mysql"),
        3389 => Some("rdp"),
        5432 => Some("postgres"),
        5900 => Some("vnc"),
        6379 => Some("redis"),
        8080 => Some("http-alt"),
        8443 => Some("https-alt"),
        27017 => Some("mongodb"),
        _ => None,
    }
}

struct ModuleState {
    settings: Settings,
    deny: Vec<Prefix>,
    tasks: HashMap<String, TaskEntry>,
    seq: u64,
    store: Option<Store>,
    started: bool,
    stopped: bool,
}

impl ModuleState {
    fn prune_locked(&mut self) {
        if self.tasks.len() <= MAX_TASKS {
            return;
        }
        let mut oldest: Vec<(i64, String)> = self
            .tasks
            .iter()
            .filter(|(_, entry)| entry.task.status != TaskStatus::Running)
            .map(|(id, entry)| (entry.started_at, id.clone()))
            .collect();
        oldest.sort_by_key(|(started, _)| *started);
        for (_, id) in oldest {
            if self.tasks.len() <= MAX_TASKS {
                break;
            }
            self.tasks.remove(&id);
        }
    }
}

struct Output {
    state: Arc<Mutex<ModuleState>>,
    id: String,
}

impl Output {
    fn line(&self, message: impl Into<String>) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let Some(entry) = state.tasks.get_mut(&self.id) else {
            return;
        };
        let lines = entry.task.lines.get_or_insert_with(Vec::new);
        lines.push(message.into());
        if lines.len() > MAX_TASK_LINES {
            let start = lines.len() - MAX_TASK_LINES;
            lines.drain(..start);
        }
    }

    fn set_result(&self, result: Value) {
        if let Ok(mut state) = self.state.lock() {
            if let Some(entry) = state.tasks.get_mut(&self.id) {
                entry.task.result = Some(result);
            }
        }
    }
}

/// 网络诊断模块：任务保存在内存，只有设置写入 `nettools.json`。
pub struct Module {
    config_dir: PathBuf,
    initialized: bool,
    state: Arc<Mutex<ModuleState>>,
}

impl Default for Module {
    fn default() -> Self {
        Self::new()
    }
}

impl Module {
    pub fn new() -> Self {
        Self {
            config_dir: PathBuf::new(),
            initialized: false,
            state: Arc::new(Mutex::new(ModuleState {
                settings: Settings::default(),
                deny: build_deny(&[]).expect("默认禁止列表必须可解析"),
                tasks: HashMap::new(),
                seq: 0,
                store: None,
                started: false,
                stopped: false,
            })),
        }
    }

    pub fn settings(&self) -> Settings {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .settings
            .clone()
    }

    pub fn deny(&self) -> Vec<Prefix> {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .deny
            .clone()
    }

    pub fn set_settings(&self, settings: Settings) -> Result<(), NettoolsError> {
        let deny = build_deny(&settings.deny)?;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.settings = settings;
        state.deny = deny;
        Ok(())
    }

    pub fn denied(&self, addr: IpAddr) -> bool {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        deny_contains(&state.deny, addr)
    }

    pub fn check_target(&self, host: &str) -> Result<Target, NettoolsError> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        check_target(host, &state.deny)
    }

    pub fn start_task(&self, req: Request) -> Result<Task, NettoolsError> {
        if !known_tool(&req.tool) {
            return Err(NettoolsError::new(format!("未知的工具 {:?}", req.tool)));
        }
        let now = unix_seconds();
        let cancel = Arc::new(AtomicBool::new(false));
        let started = rfc3339_from_unix(now);
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state
            .tasks
            .values()
            .filter(|entry| entry.task.status == TaskStatus::Running)
            .count()
            >= MAX_RUNNING
        {
            return Err(NettoolsError::new(format!(
                "同时运行的任务已达上限 {MAX_RUNNING}，请稍后再试"
            )));
        }
        state.seq += 1;
        let id = format!("{}-{}", base36(now), state.seq);
        let task = Task {
            id: id.clone(),
            title: title(&req),
            tool: req.tool.clone(),
            status: TaskStatus::Running,
            error: String::new(),
            lines: Some(Vec::new()),
            result: None,
            started,
            finished: None,
        };
        state.tasks.insert(
            id.clone(),
            TaskEntry {
                task: task.clone(),
                cancel: Arc::clone(&cancel),
                started_at: now,
            },
        );
        state.prune_locked();
        let deny = state.deny.clone();
        drop(state);

        let shared = Arc::clone(&self.state);
        let output = Output {
            state: Arc::clone(&shared),
            id: id.clone(),
        };
        let watchdog = Arc::clone(&cancel);
        thread::spawn(move || {
            thread::sleep(Duration::from_secs(TASK_TIMEOUT_SECS));
            watchdog.store(true, Ordering::Relaxed);
        });
        thread::spawn(move || {
            let result = run_tool(&req, &output, &deny, &cancel);
            let status = if cancel.load(Ordering::Relaxed) {
                TaskStatus::Canceled
            } else {
                match result {
                    Ok(()) => TaskStatus::Done,
                    Err(error) => {
                        let mut state = shared.lock().unwrap_or_else(|error| error.into_inner());
                        if let Some(entry) = state.tasks.get_mut(&id) {
                            entry.task.error = error.0;
                        }
                        TaskStatus::Error
                    }
                }
            };
            let mut state = shared.lock().unwrap_or_else(|error| error.into_inner());
            if let Some(entry) = state.tasks.get_mut(&id) {
                entry.task.status = status;
                entry.task.finished = Some(rfc3339_from_unix(unix_seconds()));
            }
        });
        Ok(task)
    }

    fn snapshot(entry: &TaskEntry, with_output: bool) -> Task {
        let mut task = entry.task.clone();
        if with_output {
            task.lines = Some(task.lines.unwrap_or_default());
        } else {
            task.lines = None;
            task.result = None;
        }
        task
    }

    fn handle_run(&self, request: &HttpRequest) -> Response {
        let req: Request = match parse_body(request) {
            Ok(req) => req,
            Err(response) => return response,
        };
        match self.start_task(req) {
            Ok(task) => json_response(serde_json::to_value(task).unwrap_or(Value::Null)),
            Err(error) => json_error(400, &error.0),
        }
    }

    fn handle_tasks(&self) -> Response {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let mut list: Vec<(i64, Task)> = state
            .tasks
            .values()
            .map(|entry| (entry.started_at, Self::snapshot(entry, false)))
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.0));
        let tasks: Vec<Task> = list.into_iter().map(|(_, task)| task).collect();
        json_response(serde_json::to_value(tasks).unwrap_or(Value::Null))
    }

    fn handle_task(&self, id: &str) -> Response {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let Some(entry) = state.tasks.get(id) else {
            return json_error(404, "任务不存在");
        };
        json_response(serde_json::to_value(Self::snapshot(entry, true)).unwrap_or(Value::Null))
    }

    fn handle_cancel(&self, id: &str) -> Response {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let Some((status, cancel)) = state
            .tasks
            .get(id)
            .map(|entry| (entry.task.status, Arc::clone(&entry.cancel)))
        else {
            return json_error(404, "任务不存在");
        };
        if status == TaskStatus::Running {
            cancel.store(true, Ordering::Relaxed);
        } else {
            state.tasks.remove(id);
        }
        json_response(json!({"ok": true}))
    }

    fn handle_get_settings(&self) -> Response {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        json_response(serde_json::to_value(&state.settings).unwrap_or(Value::Null))
    }

    fn handle_put_settings(&self, request: &HttpRequest) -> Response {
        let mut settings: Settings = match parse_body(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        settings.deny = clean_deny(&settings.deny);
        let deny = match build_deny(&settings.deny) {
            Ok(deny) => deny,
            Err(error) => return json_error(400, &error.0),
        };
        let bytes = match serde_json::to_vec_pretty(&FileConfig {
            settings: settings.clone(),
        }) {
            Ok(bytes) => bytes,
            Err(error) => return json_error(500, &error.to_string()),
        };
        let mut text = String::from_utf8(bytes).unwrap_or_default();
        text.push('\n');
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let old = state.settings.clone();
        let old_deny = state.deny.clone();
        if let Some(store) = state.store.as_ref() {
            if let Err(error) = store.save_raw(ID, text.as_bytes()) {
                state.settings = old;
                state.deny = old_deny;
                return json_error(500, &format!("保存失败: {}", error.0));
            }
        }
        state.settings = settings.clone();
        state.deny = deny;
        json_response(serde_json::to_value(settings).unwrap_or(Value::Null))
    }

    fn handle_networks(&self) -> Response {
        json_response(serde_json::to_value(local_networks()).unwrap_or(Value::Null))
    }
}

impl ModuleTrait for Module {
    fn id(&self) -> &'static str {
        ID
    }

    fn title(&self) -> &'static str {
        TITLE
    }

    fn init(&mut self, env: &Env) -> Result<(), ModuleError> {
        self.config_dir = env.config_dir.clone();
        let store = Store::open(&env.config_dir)
            .map_err(|error| ModuleError(error.0))?
            .with_history(30);
        let bytes = store
            .load_or_empty(ID)
            .map_err(|error| ModuleError(error.0))?;
        let config: FileConfig =
            serde_json::from_slice(&bytes).map_err(|error| ModuleError(error.to_string()))?;
        let deny = build_deny(&config.settings.deny).map_err(|error| ModuleError(error.0))?;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.settings = config.settings;
        state.deny = deny;
        state.store = Some(store);
        self.initialized = true;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.started = true;
        state.stopped = false;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        for entry in state.tasks.values() {
            if entry.task.status == TaskStatus::Running {
                entry.cancel.store(true, Ordering::Relaxed);
            }
        }
        drop(state);
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.started = false;
        state.stopped = true;
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("POST", "run"),
            Route::new("GET", "tasks"),
            Route::new("GET", "tasks/{id}"),
            Route::new("DELETE", "tasks/{id}"),
            Route::new("GET", "settings"),
            Route::new("PUT", "settings"),
            Route::new("GET", "networks"),
        ]
    }

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        let path = request.path.strip_prefix("/api/nettools")?;
        let method = request.method.to_ascii_uppercase();
        match (method.as_str(), path) {
            ("POST", "/run") => Some(self.handle_run(request)),
            ("GET", "/tasks") => Some(self.handle_tasks()),
            ("GET", path) if path.starts_with("/tasks/") => {
                let id = request.param("id").unwrap_or_default();
                Some(self.handle_task(id))
            }
            ("DELETE", path) if path.starts_with("/tasks/") => {
                let id = request.param("id").unwrap_or_default();
                Some(self.handle_cancel(id))
            }
            ("GET", "/settings") => Some(self.handle_get_settings()),
            ("PUT", "/settings") => Some(self.handle_put_settings(request)),
            ("GET", "/networks") => Some(self.handle_networks()),
            _ => None,
        }
    }
}

fn known_tool(tool: &str) -> bool {
    matches!(
        tool,
        TOOL_PING | TOOL_TRACEROUTE | TOOL_TCP | TOOL_DNS | TOOL_SPEED | TOOL_SCAN
    )
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PortResult {
    port: u16,
    open: bool,
    #[serde(skip_serializing_if = "is_zero")]
    rtt_ms: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    service: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct HostResult {
    ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    mac: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    hostname: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ports: Vec<u16>,
    rtt_ms: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

fn run_tool(
    req: &Request,
    out: &Output,
    deny: &[Prefix],
    cancel: &Arc<AtomicBool>,
) -> Result<(), NettoolsError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(NettoolsError::new("任务已取消"));
    }
    match req.tool.as_str() {
        TOOL_PING => ping_tool(req, out, deny, cancel),
        TOOL_TRACEROUTE => traceroute_tool(req, out, deny, cancel),
        TOOL_TCP => tcp_tool(req, out, deny, cancel),
        TOOL_DNS => dns_tool(req, out, cancel),
        TOOL_SPEED => speed_tool(req, out, deny, cancel),
        TOOL_SCAN => scan_tool(req, out, deny, cancel),
        _ => Err(NettoolsError::new(format!("未知的工具 {:?}", req.tool))),
    }
}

fn resolve_host(host: &str, deny: &[Prefix]) -> Result<Vec<IpAddr>, NettoolsError> {
    let target = check_target(host, deny)?;
    if let Target::Address(addr) = target {
        return Ok(vec![addr]);
    }
    let mut out = Vec::new();
    let socket_addrs = (host.trim(), 0u16)
        .to_socket_addrs()
        .map_err(|error| NettoolsError::new(format!("解析 {} 失败: {error}", host.trim())))?;
    for addr in socket_addrs {
        let ip = unmap(addr.ip());
        if deny_contains(deny, ip) {
            return Err(NettoolsError::new(format!("目标 {} 在禁止探测列表中", ip)));
        }
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    if out.is_empty() {
        return Err(NettoolsError::new(format!("{} 没有解析结果", host.trim())));
    }
    Ok(out)
}

fn ping_tool(
    req: &Request,
    out: &Output,
    deny: &[Prefix],
    cancel: &Arc<AtomicBool>,
) -> Result<(), NettoolsError> {
    let mut addrs = resolve_host(&req.target, deny)?;
    let addr = addrs.remove(0);
    let count = req.count.clamp(1, 20);
    out.line(format!("PING {} ({})", req.target.trim(), addr));
    let args: Vec<String> = if cfg!(windows) {
        vec![
            "-n".into(),
            count.to_string(),
            "-w".into(),
            "2000".into(),
            addr.to_string(),
        ]
    } else {
        vec![
            "-c".into(),
            count.to_string(),
            "-W".into(),
            "2".into(),
            addr.to_string(),
        ]
    };
    let output = Command::new("ping").args(&args).output().map_err(|error| {
        NettoolsError::new(format!(
            "无法创建 ICMP 套接字（{error}）。容器内需要 NET_RAW 权限或设置 net.ipv4.ping_group_range；也可改用 TCP 端口探测"
        ))
    })?;
    let mut replied = false;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if cancel.load(Ordering::Relaxed) {
            return Err(NettoolsError::new("任务已取消"));
        }
        if line.contains("time=") || line.contains("时间=") {
            replied = true;
        }
        out.line(line);
    }
    for line in String::from_utf8_lossy(&output.stderr).lines() {
        out.line(line);
    }
    if !replied && !output.status.success() {
        return Err(NettoolsError::new("目标无响应"));
    }
    Ok(())
}

fn traceroute_tool(
    req: &Request,
    out: &Output,
    deny: &[Prefix],
    cancel: &Arc<AtomicBool>,
) -> Result<(), NettoolsError> {
    if demo_enabled() {
        return Err(NettoolsError::new("演示实例不支持路由追踪"));
    }
    let mut addrs = resolve_host(&req.target, deny)?;
    let ip = addrs.remove(0).to_string();
    let candidates: Vec<(&str, Vec<String>)> = if cfg!(windows) {
        vec![(
            "tracert",
            vec![
                "-d".into(),
                "-h".into(),
                "20".into(),
                "-w".into(),
                "2000".into(),
                ip,
            ],
        )]
    } else {
        vec![
            (
                "traceroute",
                vec![
                    "-n".into(),
                    "-w".into(),
                    "2".into(),
                    "-q".into(),
                    "1".into(),
                    "-m".into(),
                    "20".into(),
                    ip.clone(),
                ],
            ),
            ("tracepath", vec!["-n".into(), ip.clone()]),
        ]
    };
    for (name, args) in candidates {
        if cancel.load(Ordering::Relaxed) {
            return Err(NettoolsError::new("任务已取消"));
        }
        let output = match Command::new(name).args(&args).output() {
            Ok(output) => output,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(NettoolsError::new(error.to_string())),
        };
        out.line(format!("$ {} {}", name, args.join(" ")));
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            out.line(line);
        }
        for line in String::from_utf8_lossy(&output.stderr).lines() {
            out.line(line);
        }
        return if output.status.success() {
            Ok(())
        } else {
            Err(NettoolsError::new(format!("{name} 执行失败")))
        };
    }
    Err(NettoolsError::new(
        "系统中没有 traceroute / tracepath 命令（Docker 镜像可安装 traceroute 包）",
    ))
}

fn tcp_tool(
    req: &Request,
    out: &Output,
    deny: &[Prefix],
    cancel: &Arc<AtomicBool>,
) -> Result<(), NettoolsError> {
    let mut addrs = resolve_host(&req.target, deny)?;
    let host = addrs.remove(0);
    let ports = parse_ports(&req.ports)?;
    out.line(format!(
        "探测 {} ({}) 的 {} 个端口",
        req.target.trim(),
        host,
        ports.len()
    ));
    let results = Arc::new(Mutex::new(vec![None; ports.len()]));
    let mut start = 0;
    while start < ports.len() {
        let end = (start + 100).min(ports.len());
        let handles: Vec<_> = (start..end)
            .map(|index| {
                let port = ports[index];
                let results = Arc::clone(&results);
                let cancel = Arc::clone(cancel);
                thread::spawn(move || {
                    let mut result = PortResult {
                        port,
                        open: false,
                        rtt_ms: 0,
                        service: String::new(),
                    };
                    if !cancel.load(Ordering::Relaxed) {
                        let begun = Instant::now();
                        let address = SocketAddr::new(host, port);
                        if let Ok(stream) =
                            TcpStream::connect_timeout(&address, Duration::from_millis(1500))
                        {
                            drop(stream);
                            result.open = true;
                            result.rtt_ms = begun.elapsed().as_millis() as u64;
                            result.service = well_known_service(port).unwrap_or_default().into();
                        }
                    }
                    if let Ok(mut list) = results.lock() {
                        list[index] = Some(result);
                    }
                })
            })
            .collect();
        for handle in handles {
            let _ = handle.join();
        }
        start = end;
    }
    let results = results
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    let mut open_only = Vec::new();
    for result in results.into_iter().flatten() {
        if result.open {
            let service = if result.service.is_empty() {
                String::new()
            } else {
                format!(" ({})", result.service)
            };
            out.line(format!(
                "端口 {} 开放{}  {} ms",
                result.port, service, result.rtt_ms
            ));
            open_only.push(result);
        }
    }
    out.line(format!(
        "--- 共 {} 个端口，{} 个开放",
        ports.len(),
        open_only.len()
    ));
    out.set_result(if open_only.is_empty() {
        Value::Null
    } else {
        serde_json::to_value(open_only).unwrap_or(Value::Null)
    });
    Ok(())
}

fn dns_tool(req: &Request, out: &Output, cancel: &Arc<AtomicBool>) -> Result<(), NettoolsError> {
    let name = req.target.trim();
    if name.is_empty() {
        return Err(NettoolsError::new("请填写要查询的域名或 IP"));
    }
    let server = req.server.trim();
    let typ = if req.record_type.trim().is_empty() {
        "A".to_owned()
    } else {
        req.record_type.trim().to_ascii_uppercase()
    };
    out.line(format!(
        "查询 {} {}（经 {}）",
        name,
        typ,
        if server.is_empty() {
            "系统解析器"
        } else {
            server
        }
    ));
    let begun = Instant::now();
    let mut lines = query_dns(name, &typ, server, Duration::from_secs(8))?;
    if cancel.load(Ordering::Relaxed) {
        return Err(NettoolsError::new("任务已取消"));
    }
    lines.sort();
    for line in &lines {
        out.line(line);
    }
    out.line(format!(
        "--- {} 条记录，耗时 {} ms",
        lines.len(),
        begun.elapsed().as_millis()
    ));
    Ok(())
}

fn dns_qtype(value: &str) -> Result<u16, NettoolsError> {
    match value {
        "A" => Ok(1),
        "NS" => Ok(2),
        "CNAME" => Ok(5),
        "PTR" => Ok(12),
        "MX" => Ok(15),
        "TXT" => Ok(16),
        "AAAA" => Ok(28),
        _ => Err(NettoolsError::new(format!("不支持的记录类型 {:?}", value))),
    }
}

fn encode_dns_name(name: &str) -> Result<Vec<u8>, NettoolsError> {
    let mut out = Vec::new();
    let trimmed = name.trim().trim_end_matches('.');
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(NettoolsError::new(format!("域名 {:?} 无效", name)));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

fn reverse_dns_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(addr) => format!(
            "{}.in-addr.arpa",
            addr.octets()
                .iter()
                .rev()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(".")
        ),
        IpAddr::V6(addr) => format!(
            "{}.ip6.arpa",
            addr.octets()
                .iter()
                .rev()
                .flat_map(|byte| [format!("{:x}", byte & 0xf), format!("{:x}", byte >> 4)])
                .collect::<Vec<_>>()
                .join(".")
        ),
    }
}

fn read_dns_name(packet: &[u8], mut pos: usize) -> Result<(String, usize), NettoolsError> {
    let mut parts = Vec::new();
    for _ in 0..128 {
        let length = *packet
            .get(pos)
            .ok_or_else(|| NettoolsError::new("DNS 响应格式错误"))?;
        if length == 0 {
            pos += 1;
            break;
        }
        if length & 0xc0 == 0xc0 {
            let pointer = ((length as usize & 0x3f) << 8)
                | *packet
                    .get(pos + 1)
                    .ok_or_else(|| NettoolsError::new("DNS 响应格式错误"))?
                    as usize;
            pos += 2;
            let (name, _) = read_dns_name(packet, pointer)?;
            parts.push(name);
            break;
        }
        pos += 1;
        let end = pos + length as usize;
        let label = packet
            .get(pos..end)
            .ok_or_else(|| NettoolsError::new("DNS 响应格式错误"))?;
        parts.push(String::from_utf8_lossy(label).into_owned());
        pos = end;
    }
    Ok((parts.join("."), pos))
}

fn dns_u16(packet: &[u8], pos: usize) -> Result<u16, NettoolsError> {
    let bytes = packet
        .get(pos..pos + 2)
        .ok_or_else(|| NettoolsError::new("DNS 响应格式错误"))?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn parse_dns_answers(packet: &[u8], qtype: u16) -> Result<Vec<String>, NettoolsError> {
    let mut pos = 12;
    for _ in 0..dns_u16(packet, 4)? {
        let (_, next) = read_dns_name(packet, pos)?;
        pos = next + 4;
    }
    let mut lines = Vec::new();
    for _ in 0..dns_u16(packet, 6)? {
        let (_, next) = read_dns_name(packet, pos)?;
        pos = next;
        let kind = dns_u16(packet, pos)?;
        let length = dns_u16(packet, pos + 8)? as usize;
        pos += 10;
        let data = packet
            .get(pos..pos + length)
            .ok_or_else(|| NettoolsError::new("DNS 响应格式错误"))?;
        pos += length;
        let text = match kind {
            1 if data.len() == 4 => {
                Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string())
            }
            28 if data.len() == 16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(data);
                Some(Ipv6Addr::from(octets).to_string())
            }
            5 | 2 | 12 => read_dns_name(data, 0).ok().map(|(name, _)| name),
            15 if data.len() >= 3 => read_dns_name(data, 2)
                .ok()
                .map(|(name, _)| format!("{} {}", dns_u16(data, 0).unwrap_or(0), name)),
            16 => {
                let mut pos = 0;
                while pos < data.len() {
                    let len = data[pos] as usize;
                    pos += 1;
                    let Some(end) = pos.checked_add(len).filter(|end| *end <= data.len()) else {
                        break;
                    };
                    lines.push(String::from_utf8_lossy(&data[pos..end]).into_owned());
                    pos = end;
                }
                None
            }
            _ => None,
        };
        if kind == qtype {
            if let Some(text) = text {
                lines.push(text);
            }
        }
    }
    Ok(lines)
}

fn system_nameserver() -> Option<SocketAddr> {
    let text = fs::read_to_string("/etc/resolv.conf").ok()?;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Ok(addrs) = (parts.next()?, 53u16).to_socket_addrs() {
                return addrs.into_iter().next();
            }
        }
    }
    None
}

fn dns_server(server: &str) -> Result<SocketAddr, NettoolsError> {
    if server.starts_with("http://") || server.starts_with("https://") {
        return Err(NettoolsError::new("暂不支持 HTTPS DNS 服务器"));
    }
    let (host, port) = if let Some(rest) = server.strip_prefix('[') {
        let (host, rest) = rest
            .split_once(']')
            .ok_or_else(|| NettoolsError::new(format!("DNS 服务器 {:?} 无效", server)))?;
        let port = rest.strip_prefix(':').unwrap_or("53");
        (host, port)
    } else if let Some((host, port)) = server.rsplit_once(':') {
        (host, port)
    } else {
        (server, "53")
    };
    let port = port
        .parse::<u16>()
        .map_err(|_| NettoolsError::new(format!("DNS 服务器 {:?} 无效", server)))?;
    (host, port)
        .to_socket_addrs()
        .map_err(|error| NettoolsError::new(format!("DNS 服务器无效: {error}")))?
        .next()
        .ok_or_else(|| NettoolsError::new(format!("DNS 服务器 {:?} 无效", server)))
}

fn query_dns(
    name: &str,
    typ: &str,
    server: &str,
    timeout: Duration,
) -> Result<Vec<String>, NettoolsError> {
    let qtype = dns_qtype(typ)?;
    let qname = if qtype == 12 {
        if let Ok(addr) = name.parse::<IpAddr>() {
            reverse_dns_name(addr)
        } else {
            name.trim().trim_end_matches('.').to_string()
        }
    } else {
        name.trim().trim_end_matches('.').to_string()
    };
    if server.is_empty() && (qtype == 1 || qtype == 28) {
        let mut lines = Vec::new();
        for addr in (qname.as_str(), 0u16)
            .to_socket_addrs()
            .map_err(|error| NettoolsError::new(format!("解析 {} 失败: {error}", name)))?
        {
            let ip = unmap(addr.ip());
            if (qtype == 1 && ip.is_ipv4()) || (qtype == 28 && ip.is_ipv6()) {
                let text = ip.to_string();
                if !lines.contains(&text) {
                    lines.push(text);
                }
            }
        }
        return Ok(lines);
    }
    let server = if server.is_empty() {
        system_nameserver()
            .ok_or_else(|| NettoolsError::new("未找到系统 DNS 服务器，请填写 server"))?
    } else {
        dns_server(server)?
    };
    let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    packet.extend(encode_dns_name(&qname)?);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    let socket = UdpSocket::bind("0.0.0.0:0")
        .map_err(|error| NettoolsError::new(format!("无法创建 DNS 套接字: {error}")))?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|error| NettoolsError::new(error.to_string()))?;
    socket
        .send_to(&packet, server)
        .map_err(|error| NettoolsError::new(format!("DNS 查询失败: {error}")))?;
    let mut buffer = [0u8; 4096];
    let (size, _) = socket
        .recv_from(&mut buffer)
        .map_err(|error| NettoolsError::new(format!("DNS 查询失败: {error}")))?;
    parse_dns_answers(&buffer[..size], qtype)
}

fn http_download(
    raw: &str,
    cancel: &Arc<AtomicBool>,
    timeout: Duration,
) -> Result<u64, NettoolsError> {
    let parsed = parse_http_url(raw)?;
    if parsed.hostname.starts_with('[') || raw.starts_with("https://") {
        let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let output = Command::new("curl")
            .args([
                "-sS",
                "--max-time",
                &timeout.as_secs().max(1).to_string(),
                "-o",
                null,
                "-w",
                "%{size_download}",
                raw,
            ])
            .output()
            .map_err(|error| NettoolsError::new(format!("HTTPS 测速需要 curl: {error}")))?;
        let text = String::from_utf8_lossy(&output.stdout);
        return text
            .trim()
            .parse::<u64>()
            .map_err(|_| NettoolsError::new("测速响应无效"));
    }
    let port = http_port(raw);
    let address = (parsed.hostname.as_str(), port)
        .to_socket_addrs()
        .map_err(|error| NettoolsError::new(format!("解析测速地址失败: {error}")))?
        .next()
        .ok_or_else(|| NettoolsError::new("测速地址没有解析结果"))?;
    let mut stream = TcpStream::connect_timeout(&address, timeout)
        .map_err(|error| NettoolsError::new(format!("连接测速地址失败: {error}")))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|error| NettoolsError::new(error.to_string()))?;
    let path = raw.split_once("://").map(|(_, rest)| rest).unwrap_or(raw);
    let path = path.find('/').map_or("/", |index| &path[index..]);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: gately\r\n\r\n",
        http_authority(raw)
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|error| NettoolsError::new(error.to_string()))?;
    let mut response = Vec::new();
    let mut chunk = [0u8; 8192];
    while !cancel.load(Ordering::Relaxed) {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(size) => response.extend_from_slice(&chunk[..size]),
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => break,
            Err(error) => return Err(NettoolsError::new(error.to_string())),
        }
    }
    let split = response
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or_else(|| NettoolsError::new("测速响应无效"))?;
    let head = String::from_utf8_lossy(&response[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status) {
        return Err(NettoolsError::new(format!("服务器返回 HTTP {status}")));
    }
    Ok((response.len() - split - 4) as u64)
}

fn speed_tool(
    req: &Request,
    out: &Output,
    deny: &[Prefix],
    cancel: &Arc<AtomicBool>,
) -> Result<(), NettoolsError> {
    let target = if req.url.trim().is_empty() {
        DEFAULT_SPEED_URL.to_owned()
    } else {
        req.url.trim().to_owned()
    };
    let parsed = parse_http_url(&target)?;
    resolve_host(&parsed.hostname, deny)?;
    let seconds = req.seconds.clamp(1, 30) as u64;
    let duration = Duration::from_secs(seconds);
    out.line(format!(
        "下载测速：{}，4 路并发，持续 {} 秒",
        parsed.host, seconds
    ));
    let total = Arc::new(Mutex::new(0u64));
    let first_error = Arc::new(Mutex::new(None::<String>));
    let deadline = Instant::now() + duration;
    let mut handles = Vec::new();
    for _ in 0..4 {
        let target = target.clone();
        let total = Arc::clone(&total);
        let first_error = Arc::clone(&first_error);
        let cancel = Arc::clone(cancel);
        handles.push(thread::spawn(move || {
            while !cancel.load(Ordering::Relaxed) && Instant::now() < deadline {
                match http_download(&target, &cancel, Duration::from_secs(2)) {
                    Ok(bytes) => {
                        let mut total_guard =
                            total.lock().unwrap_or_else(|error| error.into_inner());
                        *total_guard = total_guard.wrapping_add(bytes);
                    }
                    Err(error) => {
                        if !cancel.load(Ordering::Relaxed) {
                            let mut first = first_error.lock().unwrap_or_else(|e| e.into_inner());
                            if first.is_none() {
                                *first = Some(error.0);
                            }
                        }
                        return;
                    }
                }
            }
        }));
    }
    let begun = Instant::now();
    let mut last = 0;
    while !cancel.load(Ordering::Relaxed) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(200));
        let current = *total.lock().unwrap_or_else(|error| error.into_inner());
        if current > last {
            out.line(format!(
                "{:.1} Mbps",
                (current - last) as f64 * 8.0 / 1e6 / 0.2
            ));
            last = current;
        }
    }
    for handle in handles {
        let _ = handle.join();
    }
    let got = *total.lock().unwrap_or_else(|error| error.into_inner());
    let elapsed = begun.elapsed().as_secs_f64().max(0.001);
    if got == 0 {
        let error = first_error
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        return Err(NettoolsError::new(
            error.unwrap_or_else(|| "没有收到数据".into()),
        ));
    }
    out.line(format!(
        "--- 共下载 {:.1} MB，平均 {:.1} Mbps",
        got as f64 / 1e6,
        got as f64 * 8.0 / 1e6 / elapsed
    ));
    Ok(())
}

fn probe_host(ip: IpAddr, cancel: &Arc<AtomicBool>) -> Option<HostResult> {
    let mut host: Option<HostResult> = None;
    let mut ports = Vec::new();
    for port in SCAN_PORTS {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let begun = Instant::now();
        let address = SocketAddr::new(ip, *port);
        match TcpStream::connect_timeout(&address, Duration::from_millis(500)) {
            Ok(stream) => {
                drop(stream);
                if host.is_none() {
                    host = Some(HostResult {
                        ip: ip.to_string(),
                        mac: String::new(),
                        hostname: String::new(),
                        ports: Vec::new(),
                        rtt_ms: begun.elapsed().as_millis() as u64,
                    });
                }
                ports.push(*port);
            }
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                if host.is_none() {
                    host = Some(HostResult {
                        ip: ip.to_string(),
                        mac: String::new(),
                        hostname: String::new(),
                        ports: Vec::new(),
                        rtt_ms: begun.elapsed().as_millis() as u64,
                    });
                }
            }
            Err(_) => {}
        }
    }
    ports.sort_unstable();
    if let Some(host) = host.as_mut() {
        host.ports = ports;
    }
    host
}

fn read_arp() -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Ok(text) = fs::read_to_string("/proc/net/arp") {
        for line in text.lines().skip(1) {
            if let Some((ip, mac)) = parse_proc_arp_line(line) {
                out.insert(ip, mac);
            }
        }
        return out;
    }
    if let Ok(output) = Command::new("arp").arg("-an").output() {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            if let Some((ip, mac)) = parse_arp_line(line) {
                out.insert(ip, mac);
            }
        }
    }
    out
}

fn reverse_hostname(ip: &str, cancel: &Arc<AtomicBool>) -> String {
    if cancel.load(Ordering::Relaxed) {
        return String::new();
    }
    query_dns(ip, "PTR", "", Duration::from_millis(1500))
        .ok()
        .and_then(|lines| lines.into_iter().next())
        .map(|name| name.trim_end_matches('.').to_string())
        .unwrap_or_default()
}

fn scan_tool(
    req: &Request,
    out: &Output,
    deny: &[Prefix],
    cancel: &Arc<AtomicBool>,
) -> Result<(), NettoolsError> {
    let prefix = scan_prefix_with_networks(&req.cidr, &local_networks())?;
    let targets = scan_targets(&prefix)?;
    out.line(format!("扫描 {}，共 {} 个地址", prefix, targets.len()));
    let hosts = Arc::new(Mutex::new(HashMap::new()));
    let deny = Arc::new(deny.to_vec());
    let mut start = 0;
    while start < targets.len() {
        let end = (start + 200).min(targets.len());
        let handles: Vec<_> = (start..end)
            .map(|index| {
                let ip = targets[index];
                let hosts = Arc::clone(&hosts);
                let deny = Arc::clone(&deny);
                let cancel = Arc::clone(cancel);
                thread::spawn(move || {
                    if deny_contains(&deny, ip) {
                        return;
                    }
                    if let Some(host) = probe_host(ip, &cancel) {
                        if let Ok(mut map) = hosts.lock() {
                            map.entry(host.ip.clone()).or_insert(host);
                        }
                    }
                })
            })
            .collect();
        for handle in handles {
            let _ = handle.join();
        }
        start = end;
    }
    if cancel.load(Ordering::Relaxed) {
        return Err(NettoolsError::new("任务已取消"));
    }
    for (ip, mac) in read_arp() {
        if let Ok(parsed) = ip.parse::<IpAddr>() {
            if !prefix.contains(parsed) || mac00(&mac) {
                continue;
            }
            if let Ok(mut map) = hosts.lock() {
                if let Some(host) = map.get_mut(&ip) {
                    host.mac = mac;
                } else {
                    map.insert(
                        ip.clone(),
                        HostResult {
                            ip,
                            mac,
                            hostname: String::new(),
                            ports: Vec::new(),
                            rtt_ms: 0,
                        },
                    );
                }
            }
        }
    }
    let mut list: Vec<HostResult> = hosts
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .values()
        .cloned()
        .collect();
    list.sort_by_key(|host| {
        host.ip
            .parse::<Ipv4Addr>()
            .map(u32::from)
            .unwrap_or_default()
    });
    for host in &mut list {
        host.hostname = reverse_hostname(&host.ip, cancel);
    }
    let dash = |value: &str| {
        if value.is_empty() {
            "-".to_string()
        } else {
            value.to_string()
        }
    };
    for host in &list {
        out.line(format!(
            "{:<15}  {:<17}  {}  {:?}",
            host.ip,
            dash(&host.mac),
            dash(&host.hostname),
            host.ports
        ));
    }
    out.line(format!("--- 发现 {} 台在线设备", list.len()));
    out.set_result(serde_json::to_value(list).unwrap_or(Value::Null));
    Ok(())
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

fn json_error(status: u16, message: &str) -> Response {
    Response::json(status, json!({"error": message}).to_string())
}

fn parse_body<T: DeserializeOwned>(request: &HttpRequest) -> Result<T, Response> {
    if request.body.is_empty() {
        return Err(json_error(400, "请求体不能为空"));
    }
    serde_json::from_slice(&request.body).map_err(|error| json_error(400, &error.to_string()))
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn base36(mut value: i64) -> String {
    if value == 0 {
        return "0".into();
    }
    let mut bytes = Vec::new();
    while value > 0 {
        let digit = (value % 36) as u8;
        bytes.push(if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        });
        value /= 36;
    }
    bytes.reverse();
    String::from_utf8(bytes).unwrap_or_else(|_| "0".into())
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 3) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 146_097 + i64::from(month <= 2), month, day)
}

fn rfc3339_from_unix(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        seconds / 60 % 60,
        seconds % 60
    )
}

fn demo_enabled() -> bool {
    std::env::var_os("GATELY_DEMO").is_some()
}

fn local_networks() -> Vec<String> {
    if demo_enabled() {
        return vec!["192.0.2.0/24".into()];
    }
    let Ok(output) = Command::new("ip")
        .args(["-o", "-4", "addr", "show", "scope", "global"])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        for field in line.split_whitespace() {
            let Some((addr, bits)) = field.split_once('/') else {
                continue;
            };
            let Ok(ip) = addr.parse::<IpAddr>() else {
                continue;
            };
            if !is_private(ip) {
                continue;
            }
            let bits = bits.parse::<u8>().unwrap_or(24).max(24);
            let text = Prefix::new(unmap(ip), bits).masked().to_string();
            if !out.contains(&text) {
                out.push(text);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().expect("测试 IP 必须合法")
    }

    fn request(tool: &str) -> Request {
        Request::new(tool)
    }

    #[test]
    fn parses_ports_like_go() {
        let got = parse_ports("22, 80,8000-8002,80").expect("端口应解析成功");
        assert_eq!(got, vec![22, 80, 8000, 8001, 8002]);
        for bad in ["", "0", "70000", "9-3", "a", "1-2000"] {
            assert!(parse_ports(bad).is_err(), "{} 应解析失败", bad);
        }
        assert_eq!(parse_ports("1-1024").unwrap().len(), 1024);
        assert_eq!(well_known_service(22), Some("ssh"));
    }

    #[test]
    fn deny_list_matches_go_assertions() {
        let deny = build_deny(&[]).expect("默认禁止列表应合法");
        assert!(deny_contains(&deny, ip("169.254.169.254")));
        assert!(check_target("169.254.169.254", &deny).is_err());

        let custom = build_deny(&["10.1.0.0/16".to_string()]).expect("自定义列表应合法");
        assert!(deny_contains(&custom, ip("10.1.2.3")));
        assert!(!deny_contains(&custom, ip("10.2.0.1")));
        assert!(build_deny(&["nope".to_string()]).is_err());

        for bad in ["", "-oProxyCommand=x", "a b", "http://x/y"] {
            assert!(check_target(bad, &deny).is_err(), "{} 应被拒绝", bad);
        }
        assert_eq!(
            check_target("[::1]", &deny).unwrap(),
            Target::Address(ip("::1"))
        );
        assert_eq!(check_target("example.com", &deny).unwrap(), Target::Name);
    }

    #[test]
    fn scan_prefix_matches_go_assertions() {
        for bad in ["8.8.8.0/24", "127.0.0.0/24", "nope", "fd00::/64"] {
            assert!(scan_prefix(bad).is_err(), "{} 应被拒绝", bad);
        }
        let prefix = scan_prefix("192.168.1.77/24").expect("私有网段应被接受");
        assert_eq!(prefix.to_string(), "192.168.1.0/24");
        assert_eq!(
            scan_prefix_with_networks("", &["10.0.0.7/24".to_string()])
                .unwrap()
                .to_string(),
            "10.0.0.0/24"
        );
        let too_large = scan_prefix("10.0.0.0/8").expect("/8 是私有网段");
        assert!(scan_targets(&too_large).is_err());
        let targets = scan_targets(&prefix).expect("/24 应可展开");
        assert_eq!(targets.len(), 254);
        assert_eq!(targets[0], ip("192.168.1.1"));
        assert_eq!(targets[253], ip("192.168.1.254"));
    }

    #[test]
    fn normalizes_mac_and_arp_output() {
        assert_eq!(normalize_mac("a:b:c:d:e:f"), "0a:0b:0c:0d:0e:0f");
        assert_eq!(normalize_mac("AA:BB:CC:DD:EE:FF"), "aa:bb:cc:dd:ee:ff");
        assert_eq!(normalize_mac("aa-bb-cc-dd-ee-ff"), "aa:bb:cc:dd:ee:ff");
        let line = "? (192.168.1.1) at a4:b:c:d:e:f on en0 ifscope [ethernet]";
        assert_eq!(
            parse_arp_line(line),
            Some(("192.168.1.1".to_string(), "a4:0b:0c:0d:0e:0f".to_string()))
        );
        assert_eq!(
            parse_proc_arp_line("192.168.1.2 0x1 0x2 aa:bb:cc:dd:ee:ff eth0"),
            Some(("192.168.1.2".to_string(), "aa:bb:cc:dd:ee:ff".to_string()))
        );
        assert!(mac00("(incomplete)"));
    }

    #[test]
    fn speed_url_and_title_match_go() {
        let bytes = default_speed_url_bytes().expect("默认 URL 应带 bytes 参数");
        assert!(bytes > 0 && bytes < 100_000_000);
        assert_eq!(speed_host("  "), "speed.cloudflare.com");
        assert_eq!(
            speed_host("https://sgp-ping.vultr.com/vultr.com.1000MB.bin"),
            "sgp-ping.vultr.com"
        );
        assert_eq!(
            parse_http_url("http://127.0.0.1:8080/down")
                .unwrap()
                .hostname,
            "127.0.0.1"
        );
        assert!(parse_http_url("ftp://x").is_err());

        let mut speed = request(TOOL_SPEED);
        speed.target = "192.168.18.1".into();
        assert_eq!(title(&speed), "测速 speed.cloudflare.com");
        speed.url = "https://sgp-ping.vultr.com/vultr.com.1000MB.bin".into();
        assert_eq!(title(&speed), "测速 sgp-ping.vultr.com");

        let mut scan = request(TOOL_SCAN);
        scan.target = "192.168.18.1".into();
        assert_eq!(title(&scan), "局域网扫描");
        scan.cidr = "10.0.0.0/24".into();
        assert_eq!(title(&scan), "局域网扫描 10.0.0.0/24");

        let mut ping = request(TOOL_PING);
        ping.target = " 1.1.1.1 ".into();
        ping.cidr = "10.0.0.0/24".into();
        assert_eq!(title(&ping), "Ping 1.1.1.1");
        assert_eq!(title(&request(TOOL_DNS)), "DNS 查询");
    }

    #[test]
    fn settings_cleaning_preserves_go_behavior() {
        let settings = Settings {
            deny: vec![" 10.0.0.0/8 ".into(), "".into(), " 192.168.1.1 ".into()],
        };
        assert_eq!(
            settings.cleaned_deny(),
            vec!["10.0.0.0/8".to_string(), "192.168.1.1".to_string()]
        );
    }

    fn temp_dir(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "gately-nettools-{name}-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn http_request(method: &str, path: impl Into<String>, body: Value) -> HttpRequest {
        let mut request = HttpRequest::new(method, path);
        request.body = serde_json::to_vec(&body).unwrap();
        request
    }

    #[test]
    fn request_json_uses_go_field_names() {
        let req: Request = serde_json::from_value(json!({
            "tool": "dns",
            "target": "example.com",
            "type": "MX",
            "count": 2,
        }))
        .unwrap();
        assert_eq!(req.record_type, "MX");
        assert_eq!(serde_json::to_value(&req).unwrap()["type"], "MX");
        let settings: Settings = serde_json::from_value(json!({"deny": null})).unwrap();
        assert!(settings.deny.is_empty());
    }

    #[test]
    fn module_persists_settings_and_serves_task_routes() {
        let dir = temp_dir("routes");
        let mut module = Module::new();
        let env = Env::new(dir.clone(), Arc::new(gately_logbuf::LogBuffer::new(128)));
        module.init(&env).unwrap();
        module.start(&Runtime::new()).unwrap();

        let put = http_request(
            "PUT",
            "/api/nettools/settings",
            json!({"deny": [" 10.0.0.0/8 ", ""]}),
        );
        let response = module.handle(&put).unwrap();
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["deny"][0], "10.0.0.0/8");
        let saved: Value =
            serde_json::from_slice(&std::fs::read(dir.join("nettools.json")).unwrap()).unwrap();
        assert_eq!(saved["settings"]["deny"][0], "10.0.0.0/8");

        let get = module
            .handle(&HttpRequest::new("GET", "/api/nettools/settings"))
            .unwrap();
        let body: Value = serde_json::from_slice(&get.body).unwrap();
        assert_eq!(body["deny"][0], "10.0.0.0/8");

        let unknown = http_request("POST", "/api/nettools/run", json!({"tool": "nope"}));
        assert_eq!(module.handle(&unknown).unwrap().status, 400);

        let run = http_request(
            "POST",
            "/api/nettools/run",
            json!({"tool": "ping", "target": "1.1.1.1"}),
        );
        let response = module.handle(&run).unwrap();
        assert_eq!(response.status, 200);
        let task: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(task["status"], "running");
        assert_eq!(task["title"], "Ping 1.1.1.1");
        let id = task["id"].as_str().unwrap().to_string();
        assert!(id.contains('-'));

        let list = module
            .handle(&HttpRequest::new("GET", "/api/nettools/tasks"))
            .unwrap();
        let list: Value = serde_json::from_slice(&list.body).unwrap();
        assert!(list.as_array().is_some_and(|items| !items.is_empty()));
        assert_eq!(list[0]["lines"], Value::Null);
        assert!(list[0].get("result").is_none());

        let mut detail_request = HttpRequest::new("GET", format!("/api/nettools/tasks/{id}"));
        detail_request.params.push(("id".into(), id.clone()));
        let detail = module.handle(&detail_request).unwrap();
        assert_eq!(detail.status, 200);
        let detail: Value = serde_json::from_slice(&detail.body).unwrap();
        assert!(detail["lines"].is_array());

        let mut cancel_request = HttpRequest::new("DELETE", format!("/api/nettools/tasks/{id}"));
        cancel_request.params.push(("id".into(), id.clone()));
        let cancelled = module.handle(&cancel_request).unwrap();
        assert_eq!(cancelled.status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&cancelled.body).unwrap()["ok"],
            true
        );

        let networks = module
            .handle(&HttpRequest::new("GET", "/api/nettools/networks"))
            .unwrap();
        assert_eq!(networks.status, 200);
        assert!(serde_json::from_slice::<Value>(&networks.body)
            .unwrap()
            .is_array());
        assert!(module
            .handle(&HttpRequest::new("GET", "/api/nettools/unknown"))
            .is_none());
        module.stop().unwrap();
    }

    fn test_output() -> (Output, Arc<Mutex<ModuleState>>) {
        let state = Arc::new(Mutex::new(ModuleState {
            settings: Settings::default(),
            deny: build_deny(&[]).unwrap(),
            tasks: HashMap::from([(
                "test".to_string(),
                TaskEntry {
                    task: Task {
                        id: "test".into(),
                        tool: "test".into(),
                        title: "test".into(),
                        status: TaskStatus::Running,
                        error: String::new(),
                        lines: Some(Vec::new()),
                        result: None,
                        started: rfc3339_from_unix(0),
                        finished: None,
                    },
                    cancel: Arc::new(AtomicBool::new(false)),
                    started_at: 0,
                },
            )]),
            seq: 0,
            store: None,
            started: true,
            stopped: false,
        }));
        let out = Output {
            state: Arc::clone(&state),
            id: "test".into(),
        };
        (out, state)
    }

    #[test]
    fn tcp_tool_reports_open_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            drop(stream);
        });
        let req = Request {
            tool: TOOL_TCP.into(),
            target: "127.0.0.1".into(),
            ports: address.port().to_string(),
            ..Request::default()
        };
        let (out, state) = test_output();
        let deny = build_deny(&[]).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        tcp_tool(&req, &out, &deny, &cancel).unwrap();
        server.join().unwrap();

        let state = state.lock().unwrap();
        let entry = &state.tasks["test"];
        let lines = entry.task.lines.as_ref().unwrap();
        assert!(lines
            .iter()
            .any(|line| line.contains("端口") && line.contains("开放")));
        let result = entry.task.result.as_ref().unwrap();
        assert_eq!(result[0]["port"], address.port() as u64);
        assert_eq!(result[0]["open"], true);
    }

    #[test]
    fn dns_query_parses_udp_answer() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut buffer = [0u8; 512];
            let (size, peer) = socket.recv_from(&mut buffer).unwrap();
            let mut response = buffer[..size].to_vec();
            response[2] |= 0x80;
            response[3] = 0x80;
            response[6] = 0;
            response[7] = 1;
            response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            socket.send_to(&response, peer).unwrap();
        });
        let lines = query_dns(
            "example.test",
            "A",
            &address.to_string(),
            Duration::from_secs(2),
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(lines, vec!["127.0.0.1".to_string()]);
    }

    #[test]
    fn speed_tool_counts_local_http_download() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer);
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n0123456789abcdef",
                )
                .unwrap();
        });
        let req = Request {
            tool: TOOL_SPEED.into(),
            url: format!("http://127.0.0.1:{port}/down"),
            seconds: 1,
            ..Request::default()
        };
        let (out, state) = test_output();
        let deny = build_deny(&[]).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        speed_tool(&req, &out, &deny, &cancel).unwrap();
        server.join().unwrap();

        let state = state.lock().unwrap();
        let lines = state.tasks["test"].task.lines.as_ref().unwrap();
        assert!(lines.iter().any(|line| line.contains("共下载")));
    }
}
