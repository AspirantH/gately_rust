//! Go 版 `internal/modules/nettools` 的可测试纯函数边界与模块骨架。
//!
//! 本阶段先把不依赖网络、进程和 UI 的规则迁移到 Rust：端口列表、禁止探测列表、
//! 扫描网段规范化、MAC/ARP 文本、测速 URL 和任务标题。工具执行与 HTTP 路由在
//! 后续阶段接入，但模块标识、标题和路由表已与 Go 版保持一致。

use gately_module::{Env, Module as ModuleTrait, ModuleError, Route, Runtime};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    pub deny: Vec<String>,
}

impl Settings {
    /// 对应 Go `PUT /settings`：去掉空白条目，保留其余原始输入。
    pub fn cleaned_deny(&self) -> Vec<String> {
        clean_deny(&self.deny)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Request {
    pub tool: String,
    pub target: String,
    pub count: i32,
    pub ports: String,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// 网络诊断模块的 Rust 骨架；执行器与持久化在后续阶段接入。
pub struct Module {
    settings: Settings,
    deny: Vec<Prefix>,
    config_dir: PathBuf,
    initialized: bool,
    started: bool,
    stopped: bool,
}

impl Default for Module {
    fn default() -> Self {
        Self::new()
    }
}

impl Module {
    pub fn new() -> Self {
        Self {
            deny: build_deny(&[]).expect("默认禁止列表必须可解析"),
            settings: Settings::default(),
            config_dir: PathBuf::new(),
            initialized: false,
            started: false,
            stopped: false,
        }
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn deny(&self) -> &[Prefix] {
        &self.deny
    }

    pub fn set_settings(&mut self, settings: Settings) -> Result<(), NettoolsError> {
        let deny = build_deny(&settings.deny)?;
        self.settings = settings;
        self.deny = deny;
        Ok(())
    }

    pub fn denied(&self, addr: IpAddr) -> bool {
        deny_contains(&self.deny, addr)
    }

    pub fn check_target(&self, host: &str) -> Result<Target, NettoolsError> {
        check_target(host, &self.deny)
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
        self.deny = build_deny(&self.settings.deny).map_err(|err| ModuleError(err.0))?;
        self.initialized = true;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        self.started = true;
        self.stopped = false;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        self.started = false;
        self.stopped = true;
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
}
