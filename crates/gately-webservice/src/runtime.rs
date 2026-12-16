//! Web 服务运行时的纯函数部分：域名/路径匹配、后端选择与健康检查状态机、
//! 访问控制决策、流量统计、nginx 配置解析。真实监听、TLS 终止与字节转发不在此实现。

use crate::config::{Listener, Location, PathRule, Site};
use gately_iplist::{self as iplist, KnockGate, Registry};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::VecDeque;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as i64)
        .unwrap_or(0)
}

/// 去掉 Host 中的端口与 IPv6 方括号并转小写。
pub fn normalize_host(host: &str) -> String {
    let host = host.trim();
    let host = host.rsplit_once('@').map_or(host, |(_, value)| value);
    let host = if let Some(inner) = host.strip_prefix('[') {
        inner.split_once(']').map_or(inner, |(value, _)| value)
    } else {
        host.split_once(':').map_or(host, |(value, _)| value)
    };
    host.trim().to_ascii_lowercase()
}

/// Go `matchDomain`：精确 3、通配 2、全部 1、不匹配 0。
pub fn match_domain(rule: &str, host: &str) -> u8 {
    let host = normalize_host(host);
    let rule = rule.trim().to_ascii_lowercase();
    if rule == host {
        return 3;
    }
    if rule == "*" {
        return 1;
    }
    if gately_hostname::capture_pattern(&rule, &host).1 {
        return 2;
    }
    0
}

/// 按优先级选择站点：精确 > 通配 > 全部；同优先级先填写者优先。
pub fn select_site<'a>(listener: &'a Listener, host: &str) -> Option<&'a Site> {
    let host = normalize_host(host);
    let mut best: Option<(u8, &'a Site)> = None;
    for site in &listener.sites {
        if !site.enable {
            continue;
        }
        for domain in &site.domains {
            let score = match_domain(domain, &host);
            if score == 0 {
                continue;
            }
            if best.is_none_or(|(current, _)| score > current) {
                best = Some((score, site));
            }
        }
    }
    best.map(|(_, site)| site).or(if listener.default.enable {
        Some(&listener.default)
    } else {
        None
    })
}

/// 最长前缀匹配的分路径后端。
pub fn match_location<'a>(site: &'a Site, path: &str) -> Option<&'a Location> {
    site.locations
        .iter()
        .filter(|location| !location.prefix.is_empty() && path.starts_with(&location.prefix))
        .max_by_key(|location| location.prefix.len())
}

/// 最长前缀匹配的路径规则；空前缀不参与。
pub fn match_path_rule<'a>(site: &'a Site, path: &str) -> Option<&'a PathRule> {
    site.rules
        .iter()
        .filter(|rule| !rule.prefix.is_empty() && path.starts_with(&rule.prefix))
        .max_by_key(|rule| rule.prefix.len())
}

/// 缓存规则的通配符路径匹配。
pub fn path_matches(pattern: &str, path: &str) -> bool {
    if pattern.is_empty() || pattern == "/" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return path.starts_with(prefix);
    }
    pattern == path
}

/// 解析后端地址；支持 `weight=N`、`backup` 后缀及 URL 中的用户名口令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamSpec {
    pub url: String,
    pub display_url: String,
    pub weight: i64,
    pub backup: bool,
}

pub fn parse_upstream(target: &str) -> Result<UpstreamSpec, String> {
    let mut weight = 1i64;
    let mut backup = false;
    let mut url = None;
    for part in target.split_whitespace() {
        if part.starts_with('#') {
            break;
        }
        if let Some(value) = part.strip_prefix("weight=") {
            weight = value.parse().map_err(|_| format!("无效的权重 {value:?}"))?;
            if weight < 1 {
                return Err("后端权重至少为 1".into());
            }
        } else if part == "backup" {
            backup = true;
        } else if url.is_none() {
            url = Some(part.to_owned());
        } else {
            return Err(format!("无法识别的后端参数 {part:?}"));
        }
    }
    let url = url.ok_or_else(|| "后端地址不能为空".to_owned())?;
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "后端地址需要 http:// 或 https:// 前缀".to_owned())?;
    if !matches!(scheme, "http" | "https") {
        return Err(format!("不支持的后端协议 {scheme:?}"));
    }
    let host = rest.split('/').next().unwrap_or(rest);
    let host = host.rsplit_once('@').map_or(host, |(_, value)| value);
    if host.is_empty() {
        return Err("后端地址缺少主机".into());
    }
    let display_url = {
        let without_query = url.split('?').next().unwrap_or(&url);
        if let Some((prefix, _)) = without_query.split_once("://") {
            if let Some((_, host)) = without_query
                .split_once("://")
                .and_then(|(_, r)| r.split_once('@'))
            {
                format!("{prefix}://{host}")
            } else {
                without_query.to_owned()
            }
        } else {
            without_query.to_owned()
        }
    };
    Ok(UpstreamSpec {
        url: url.clone(),
        display_url,
        weight,
        backup,
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UpstreamStatus {
    pub url: String,
    pub weight: i64,
    pub backup: bool,
    pub healthy: bool,
    pub conns: i64,
    pub scope: String,
    #[serde(rename = "match")]
    pub match_: String,
    pub requests: i64,
    pub bytes: i64,
}

struct UpstreamState {
    down: AtomicBool,
    retry_at: AtomicI64,
    passive_fails: AtomicI32,
    conns: AtomicI64,
    requests: AtomicI64,
    bytes: AtomicI64,
}

impl Default for UpstreamState {
    fn default() -> Self {
        Self {
            down: AtomicBool::new(false),
            retry_at: AtomicI64::new(0),
            passive_fails: AtomicI32::new(0),
            conns: AtomicI64::new(0),
            requests: AtomicI64::new(0),
            bytes: AtomicI64::new(0),
        }
    }
}

/// 站点的后端池：轮询、随机、IP 哈希、最少连接与被动摘除状态机。
pub struct UpstreamPool {
    specs: Vec<UpstreamSpec>,
    states: Vec<UpstreamState>,
    policy: String,
    rr: AtomicU64,
    scope: String,
    match_: String,
}

impl UpstreamPool {
    pub fn new(targets: &[String], policy: &str) -> Result<Self, String> {
        let mut specs = Vec::new();
        for target in targets {
            if !target.trim().is_empty() {
                specs.push(parse_upstream(target)?);
            }
        }
        if specs.is_empty() {
            return Err("至少填写一个后端地址".into());
        }
        let states = (0..specs.len()).map(|_| UpstreamState::default()).collect();
        Ok(Self {
            specs,
            states,
            policy: policy.to_owned(),
            rr: AtomicU64::new(0),
            scope: String::new(),
            match_: String::new(),
        })
    }

    pub fn with_scope(mut self, scope: &str, match_: &str) -> Self {
        self.scope = scope.to_owned();
        self.match_ = match_.to_owned();
        self
    }

    pub fn len(&self) -> usize {
        self.specs.len()
    }

    /// 按后端序号读取原始配置；代理数据面据此为每次尝试重新规划请求。
    pub fn spec(&self, index: usize) -> Option<&UpstreamSpec> {
        self.specs.get(index)
    }

    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    fn usable(&self, index: usize, now: i64) -> bool {
        let state = &self.states[index];
        if !state.down.load(Ordering::Acquire) {
            return true;
        }
        let retry = state.retry_at.load(Ordering::Acquire);
        retry != 0 && now >= retry
    }

    /// 优先非备用后端，其次备用；全部不可用时回退全部非备用后端。
    pub fn candidates(&self, now: i64) -> Vec<usize> {
        let mut primary = Vec::new();
        let mut backup = Vec::new();
        let mut all = Vec::new();
        for (index, spec) in self.specs.iter().enumerate() {
            if !spec.backup {
                all.push(index);
            }
            if !self.usable(index, now) {
                continue;
            }
            if spec.backup {
                backup.push(index);
            } else {
                primary.push(index);
            }
        }
        if !primary.is_empty() {
            primary
        } else if !backup.is_empty() {
            backup
        } else if !all.is_empty() {
            all
        } else {
            (0..self.specs.len()).collect()
        }
    }

    fn weighted_index(&self, candidates: &[usize], value: u64) -> usize {
        let total: i64 = candidates
            .iter()
            .map(|index| self.specs[*index].weight)
            .sum();
        let mut position = (value % total.max(1) as u64) as i64;
        for index in candidates {
            if position < self.specs[*index].weight {
                return *index;
            }
            position -= self.specs[*index].weight;
        }
        candidates[0]
    }

    pub fn pick(&self, client_ip: Option<IpAddr>, now: i64) -> Option<usize> {
        let candidates = self.candidates(now);
        if candidates.is_empty() {
            return None;
        }
        let picked = if candidates.len() == 1 {
            candidates[0]
        } else {
            match self.policy.as_str() {
                "random" => {
                    self.weighted_index(&candidates, now as u64 ^ self.rr.load(Ordering::Relaxed))
                }
                "ip_hash" => {
                    let hash = client_ip.map(fnv64).unwrap_or(0);
                    self.weighted_index(&candidates, hash)
                }
                "least_conn" => candidates
                    .iter()
                    .copied()
                    .min_by_key(|index| {
                        let state = &self.states[*index];
                        state.conns.load(Ordering::Acquire) * self.specs[*index].weight
                    })
                    .unwrap_or(candidates[0]),
                _ => self.weighted_index(&candidates, self.rr.fetch_add(1, Ordering::Relaxed)),
            }
        };
        self.states[picked].conns.fetch_add(1, Ordering::Relaxed);
        self.states[picked].requests.fetch_add(1, Ordering::Relaxed);
        Some(picked)
    }

    pub fn release(&self, index: usize) {
        self.states[index].conns.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn record_bytes(&self, index: usize, bytes: i64) {
        self.states[index].bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    /// 连续 3 次失败后被动摘除 30 秒；主动检查开启时只置 down。
    pub fn record_failure(&self, index: usize, now: i64, active_check: bool) {
        let state = &self.states[index];
        let fails = state.passive_fails.fetch_add(1, Ordering::Relaxed) + 1;
        if state.down.load(Ordering::Acquire) {
            if !active_check {
                state
                    .retry_at
                    .store(now + 30_000_000_000, Ordering::Release);
            }
            return;
        }
        if fails >= 3 {
            state.passive_fails.store(0, Ordering::Release);
            if !active_check {
                state
                    .retry_at
                    .store(now + 30_000_000_000, Ordering::Release);
            }
            state.down.store(true, Ordering::Release);
        }
    }

    pub fn record_success(&self, index: usize, active_check: bool) {
        let state = &self.states[index];
        state.passive_fails.store(0, Ordering::Release);
        if state.down.load(Ordering::Acquire) && !active_check {
            state.retry_at.store(0, Ordering::Release);
            state.down.store(false, Ordering::Release);
        }
    }

    pub fn set_down(&self, index: usize, down: bool, now: i64) {
        let state = &self.states[index];
        state.down.store(down, Ordering::Release);
        if down {
            state
                .retry_at
                .store(now + 30_000_000_000, Ordering::Release);
        } else {
            state.retry_at.store(0, Ordering::Release);
            state.passive_fails.store(0, Ordering::Release);
        }
    }

    pub fn status(&self) -> Vec<UpstreamStatus> {
        self.specs
            .iter()
            .enumerate()
            .map(|(index, spec)| {
                let state = &self.states[index];
                UpstreamStatus {
                    url: spec.display_url.clone(),
                    weight: spec.weight,
                    backup: spec.backup,
                    healthy: !state.down.load(Ordering::Acquire),
                    conns: state.conns.load(Ordering::Acquire),
                    scope: self.scope.clone(),
                    match_: self.match_.clone(),
                    requests: state.requests.load(Ordering::Acquire),
                    bytes: state.bytes.load(Ordering::Acquire),
                }
            })
            .collect()
    }
}

fn fnv64(addr: IpAddr) -> u64 {
    let text = match addr {
        IpAddr::V4(value) => format!("{value}"),
        IpAddr::V6(value) => format!("{value}"),
    };
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in text.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// 主动健康检查的连续成功/失败计数状态机。
#[derive(Debug, Default)]
pub struct HealthState {
    fails: i64,
    passes: i64,
    down: bool,
}

impl HealthState {
    pub fn record(&mut self, ok: bool, fail_limit: i64, pass_limit: i64) -> bool {
        let limit_fail = fail_limit.max(1);
        let limit_pass = pass_limit.max(1);
        if ok {
            self.passes += 1;
            self.fails = 0;
            if self.passes >= limit_pass {
                self.down = false;
            }
        } else {
            self.fails += 1;
            self.passes = 0;
            if self.fails >= limit_fail {
                self.down = true;
            }
        }
        self.down
    }

    pub fn down(&self) -> bool {
        self.down
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessDecision {
    Allow,
    DenyList,
    DenyKnock,
    DenyCountry,
}

impl AccessDecision {
    pub fn allowed(self) -> bool {
        self == Self::Allow
    }

    pub fn reason(self) -> &'static str {
        match self {
            Self::Allow => "",
            Self::DenyList => "list",
            Self::DenyKnock => "knock",
            Self::DenyCountry => "country",
        }
    }
}

/// 从站点字段构造规则级访问控制。
pub fn site_access(site: &Site) -> iplist::Access {
    iplist::Access {
        ip_mode: site.ip_mode.clone(),
        ip_list: site.ip_list.clone(),
        ip_sets: site.ip_sets.clone(),
        ip_deny_list: site.ip_deny_list.clone(),
        ip_deny_sets: site.ip_deny_sets.clone(),
        knock: site.knock.clone(),
    }
}

fn is_lan(addr: IpAddr) -> bool {
    match iplist::unmap(addr) {
        IpAddr::V4(addr) => addr.is_private() || addr.is_link_local() || addr.is_loopback(),
        IpAddr::V6(addr) => {
            addr.is_loopback() || addr.is_unique_local() || addr.is_unicast_link_local()
        }
    }
}

fn in_cidrs(addr: IpAddr, cidrs: &[String]) -> bool {
    let Ok((set, _)) = iplist::parse(&cidrs.join("\n")) else {
        return false;
    };
    set.contains(addr)
}

/// 综合 IP 名单、订阅列表、敲门授权、KnockLAN 与国家过滤的访问决策。
pub fn access_decision(
    site: &Site,
    addr: Option<SocketAddr>,
    country: &str,
    registry: Arc<Registry>,
    gate: Option<Arc<dyn KnockGate>>,
) -> AccessDecision {
    let ip = addr.map(|value| iplist::unmap(value.ip()));
    if ip.is_some() {
        let country_allowed = match site.country_mode.as_str() {
            "allow" => site
                .countries
                .iter()
                .any(|value| value.eq_ignore_ascii_case(country)),
            "deny" => !site
                .countries
                .iter()
                .any(|value| value.eq_ignore_ascii_case(country)),
            _ => true,
        };
        if !country_allowed {
            return AccessDecision::DenyCountry;
        }
    }
    let mut access = site_access(site);
    if site.knock_lan
        && ip.is_some_and(|address| is_lan(address) || in_cidrs(address, &site.knock_lan_cidrs))
    {
        access.knock.clear();
    }
    let reason = access
        .compile_with(registry, gate)
        .map(|filter| filter.reason(addr).to_owned())
        .unwrap_or_default();
    match reason.as_str() {
        "list" => AccessDecision::DenyList,
        "knock" => AccessDecision::DenyKnock,
        _ => AccessDecision::Allow,
    }
}

/// 按拦截原因分别计数的站点流量统计。
const BLOCK_NAMES: [&str; 5] = ["ban", "ip", "country", "rateLimit", "waf"];

pub struct TrafficStats {
    requests: AtomicU64,
    active: AtomicU64,
    errors: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    blocked: [AtomicU64; 5],
}

impl Default for TrafficStats {
    fn default() -> Self {
        Self {
            requests: AtomicU64::new(0),
            active: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            blocked: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

impl TrafficStats {
    pub fn begin(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn end(&self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn record_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_bytes(&self, incoming: u64, outgoing: u64) {
        self.bytes_in.fetch_add(incoming, Ordering::Relaxed);
        self.bytes_out.fetch_add(outgoing, Ordering::Relaxed);
    }

    pub fn block(&self, reason: &str) {
        if let Some(index) = BLOCK_NAMES.iter().position(|item| *item == reason) {
            self.blocked[index].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> Value {
        let mut blocked = serde_json::Map::new();
        for (name, counter) in BLOCK_NAMES.iter().zip(self.blocked.iter()) {
            blocked.insert(
                (*name).to_owned(),
                Value::from(counter.load(Ordering::Relaxed)),
            );
        }
        serde_json::json!({
            "requests": self.requests.load(Ordering::Relaxed),
            "active": self.active.load(Ordering::Relaxed),
            "errors": self.errors.load(Ordering::Relaxed),
            "bytesIn": self.bytes_in.load(Ordering::Relaxed),
            "bytesOut": self.bytes_out.load(Ordering::Relaxed),
            "blocked": Value::Object(blocked),
        })
    }
}

/// 拓扑回放的简易环形缓冲。
#[derive(Debug)]
pub struct ReplayRing {
    capacity: usize,
    frames: VecDeque<(i64, Value)>,
}

impl ReplayRing {
    pub fn new(capacity_mb: i64) -> Self {
        let capacity = (capacity_mb.max(1) as usize)
            .saturating_mul(1024)
            .min(100_000);
        Self {
            capacity,
            frames: VecDeque::with_capacity(capacity.min(1024)),
        }
    }

    pub fn push(&mut self, timestamp: i64, frame: Value) {
        if self.frames.len() == self.capacity {
            self.frames.pop_front();
        }
        self.frames.push_back((timestamp, frame));
    }

    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub fn since(&self, from: i64, to: i64, limit: usize) -> Vec<Value> {
        self.frames
            .iter()
            .filter(|(timestamp, _)| *timestamp >= from && (to == 0 || *timestamp <= to))
            .rev()
            .take(limit.max(1))
            .map(|(_, frame)| frame.clone())
            .collect()
    }

    pub fn frame(&self, timestamp: i64) -> Option<Value> {
        self.frames
            .iter()
            .rfind(|(stamp, _)| *stamp <= timestamp)
            .map(|(_, frame)| frame.clone())
    }
}

/// 从 nginx 配置文本中提取 server 块，映射为监听与站点（纯文本解析，不执行 include）。
pub fn parse_nginx_conf(text: &str) -> Vec<Listener> {
    let mut listeners = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while let Some(offset) = find_keyword(text, "server", index) {
        let brace = text[offset..]
            .find('{')
            .map(|value| offset + value)
            .unwrap_or(text.len());
        if brace >= text.len() {
            break;
        }
        let mut depth = 0i32;
        let mut end = brace;
        while end < bytes.len() {
            match bytes[end] {
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => {}
            }
            end += 1;
        }
        let body = &text[brace + 1..end.min(text.len())];
        index = end.saturating_add(1);
        let mut listener = Listener {
            key: format!("ng{}", listeners.len() + 1),
            name: format!("nginx {}", listeners.len() + 1),
            enable: true,
            port: 80,
            ..Listener::default()
        };
        let mut site = Site {
            key: "s1".into(),
            name: String::new(),
            enable: true,
            type_: crate::config::TYPE_PROXY.into(),
            ..Site::default()
        };
        for statement in body.split([';', '{', '}']) {
            let line = statement.trim();
            let Some((directive, value)) = line.split_once(char::is_whitespace) else {
                continue;
            };
            let value = value.trim();
            match directive {
                "listen" => {
                    let token = value.split_whitespace().next().unwrap_or("80");
                    let port = token
                        .trim_start_matches("127.0.0.1:")
                        .trim_start_matches("0.0.0.0:");
                    if let Ok(port) = port.parse::<i64>() {
                        listener.port = port;
                    }
                    if value.contains("ssl") {
                        listener.tls = true;
                    }
                }
                "server_name" => {
                    site.domains = value
                        .split_whitespace()
                        .map(ToOwned::to_owned)
                        .filter(|name| name != "_")
                        .collect();
                }
                "proxy_pass" => site.targets.push(value.to_owned()),
                "root" => {
                    site.type_ = crate::config::TYPE_STATIC.into();
                    site.root = value.to_owned();
                }
                "return" => {
                    let mut parts = value.split_whitespace();
                    if let (Some(code), Some(url)) = (parts.next(), parts.next()) {
                        if code.parse::<i64>().is_ok() {
                            site.type_ = crate::config::TYPE_REDIRECT.into();
                            site.redirect_code = code.parse().unwrap_or(302);
                            site.redirect_to = url.to_owned();
                        }
                    }
                }
                _ => {}
            }
        }
        if site.domains.is_empty() {
            site.domains.push(String::new());
        }
        site.name = site.domains.first().cloned().unwrap_or_default();
        listener.sites.push(site);
        listeners.push(listener);
    }
    listeners
}

fn find_keyword(text: &str, keyword: &str, start: usize) -> Option<usize> {
    if start >= text.len() {
        return None;
    }
    let mut offset = start;
    while let Some(found) = text[offset..].find(keyword) {
        let position = offset + found;
        let before_ok = position == 0
            || !text.as_bytes()[position - 1].is_ascii_alphanumeric()
                && text.as_bytes()[position - 1] != b'_';
        let after = position + keyword.len();
        let after_ok = after >= text.len()
            || !text.as_bytes()[after].is_ascii_alphanumeric() && text.as_bytes()[after] != b'_';
        if before_ok && after_ok {
            return Some(position);
        }
        offset = after;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener(sites: Vec<Site>) -> Listener {
        Listener {
            key: "l".into(),
            port: 80,
            sites,
            ..Listener::default()
        }
    }

    #[test]
    fn domain_matching_priority() {
        assert_eq!(match_domain("example.com", "EXAMPLE.com:443"), 3);
        assert_eq!(match_domain("*.example.com", "api.example.com"), 2);
        assert_eq!(match_domain("*", "any.test"), 1);
        assert_eq!(match_domain("example.com", "other.test"), 0);
    }

    #[test]
    fn selects_best_site_and_default() {
        let exact = Site {
            key: "exact".into(),
            enable: true,
            domains: vec!["app.example.com".into()],
            ..Site::default()
        };
        let wildcard = Site {
            key: "wild".into(),
            enable: true,
            domains: vec!["*.example.com".into()],
            ..Site::default()
        };
        let candidate = listener(vec![wildcard, exact.clone()]);
        assert_eq!(
            select_site(&candidate, "app.example.com").unwrap().key,
            "exact"
        );
        assert_eq!(
            select_site(&candidate, "other.example.com").unwrap().key,
            "wild"
        );
        assert!(select_site(&candidate, "elsewhere.test").is_none());
        let mut with_default = candidate;
        with_default.default.enable = true;
        assert!(select_site(&with_default, "elsewhere.test").is_some());
    }

    #[test]
    fn matches_locations_and_rules_by_longest_prefix() {
        let site = Site {
            locations: vec![
                Location {
                    prefix: "/api".into(),
                    ..Location::default()
                },
                Location {
                    prefix: "/api/v1".into(),
                    ..Location::default()
                },
            ],
            rules: vec![PathRule {
                prefix: "/private".into(),
                ip_mode: "whitelist".into(),
                ..PathRule::default()
            }],
            ..Site::default()
        };
        assert_eq!(
            match_location(&site, "/api/v1/users").unwrap().prefix,
            "/api/v1"
        );
        assert!(match_path_rule(&site, "/private/one").is_some());
        assert!(match_path_rule(&site, "/public").is_none());
        assert!(path_matches("/static/*", "/static/a.css"));
        assert!(!path_matches("/static/*", "/api/a.css"));
    }

    #[test]
    fn parses_upstream_specs() {
        let spec = parse_upstream("http://user:pass@127.0.0.1:8080 weight=3 backup #x").unwrap();
        assert_eq!(spec.weight, 3);
        assert!(spec.backup);
        assert_eq!(spec.display_url, "http://127.0.0.1:8080");
        assert!(parse_upstream("ftp://example.com").is_err());
        assert!(parse_upstream("http://x weight=0").is_err());
    }

    #[test]
    fn round_robin_respects_weights() {
        let pool = UpstreamPool::new(
            &["http://a:80 weight=2".into(), "http://b:80 weight=1".into()],
            "",
        )
        .unwrap();
        let picked: Vec<usize> = (0..6).map(|_| pool.pick(None, 0).unwrap()).collect();
        assert_eq!(picked.iter().filter(|index| **index == 0).count(), 4);
        assert_eq!(picked.iter().filter(|index| **index == 1).count(), 2);
    }

    #[test]
    fn ip_hash_is_stable_and_least_conn_picks_idle() {
        let pool =
            UpstreamPool::new(&["http://a:80".into(), "http://b:80".into()], "ip_hash").unwrap();
        let ip = "203.0.113.7".parse().unwrap();
        assert_eq!(pool.pick(Some(ip), 0), pool.pick(Some(ip), 100));
        let least =
            UpstreamPool::new(&["http://a:80".into(), "http://b:80".into()], "least_conn").unwrap();
        assert_eq!(least.pick(None, 0), Some(0));
        assert_eq!(least.pick(None, 0), Some(1));
        least.release(0);
        assert_eq!(least.pick(None, 0), Some(0));
    }

    #[test]
    fn passive_health_state_machine() {
        let pool = UpstreamPool::new(&["http://a:80".into(), "http://b:80".into()], "").unwrap();
        assert!(pool.status()[0].healthy);
        pool.record_failure(0, 1_000, false);
        pool.record_failure(0, 2_000, false);
        assert!(pool.status()[0].healthy);
        pool.record_failure(0, 3_000, false);
        assert!(!pool.status()[0].healthy);
        assert!(!pool.candidates(3_001).contains(&0));
        assert!(pool.candidates(40_000_000_001).contains(&0));
        pool.record_success(0, false);
        assert!(pool.status()[0].healthy);
        let mut active = HealthState::default();
        assert!(!active.record(false, 2, 1));
        assert!(active.record(false, 2, 1));
        assert!(!active.record(true, 2, 1));
    }

    #[test]
    fn access_decision_covers_list_knock_and_country() {
        let mut site = Site {
            ip_mode: "whitelist".into(),
            ip_list: vec!["192.0.2.0/24".into()],
            knock: "knock-1".into(),
            ..Site::default()
        };
        let registry = Arc::new(Registry::new());
        let addr: SocketAddr = "198.51.100.9:1234".parse().unwrap();
        assert_eq!(
            access_decision(&site, Some(addr), "", registry.clone(), None),
            AccessDecision::DenyList
        );
        site.ip_mode.clear();
        site.ip_list.clear();
        assert_eq!(
            access_decision(&site, Some(addr), "", registry.clone(), None),
            AccessDecision::DenyKnock
        );
        struct Gate;
        impl KnockGate for Gate {
            fn rule_exists(&self, _key: &str) -> bool {
                true
            }
            fn allowed(&self, _addr: IpAddr, _key: &str) -> bool {
                true
            }
            fn set_users(
                &self,
                _owner: &str,
                _users: std::collections::HashMap<String, Vec<String>>,
            ) {
            }
        }
        assert_eq!(
            access_decision(
                &site,
                Some(addr),
                "",
                registry.clone(),
                Some(Arc::new(Gate))
            ),
            AccessDecision::Allow
        );
        site.knock.clear();
        site.country_mode = "allow".into();
        site.countries = vec!["CN".into()];
        assert_eq!(
            access_decision(&site, Some(addr), "US", registry.clone(), None),
            AccessDecision::DenyCountry
        );
    }

    #[test]
    fn knock_lan_exempts_private_addresses() {
        let site = Site {
            knock: "rule".into(),
            knock_lan: true,
            knock_lan_cidrs: vec!["100.64.0.0/10".into()],
            ..Site::default()
        };
        let registry = Arc::new(Registry::new());
        let lan: SocketAddr = "192.168.1.2:1234".parse().unwrap();
        let vpn: SocketAddr = "100.64.0.2:1234".parse().unwrap();
        let wan: SocketAddr = "198.51.100.9:1234".parse().unwrap();
        assert_eq!(
            access_decision(&site, Some(lan), "", registry.clone(), None),
            AccessDecision::Allow
        );
        assert_eq!(
            access_decision(&site, Some(vpn), "", registry.clone(), None),
            AccessDecision::Allow
        );
        assert_eq!(
            access_decision(&site, Some(wan), "", registry.clone(), None),
            AccessDecision::DenyKnock
        );
    }

    #[test]
    fn traffic_stats_group_blocks() {
        let stats = TrafficStats::default();
        stats.begin();
        stats.record_bytes(10, 20);
        stats.block("ip");
        stats.block("ip");
        stats.block("waf");
        let snapshot = stats.snapshot();
        assert_eq!(snapshot["requests"], 1);
        assert_eq!(snapshot["active"], 1);
        assert_eq!(snapshot["bytesOut"], 20);
        assert_eq!(snapshot["blocked"]["ip"], 2);
        assert_eq!(snapshot["blocked"]["waf"], 1);
    }

    #[test]
    fn replay_ring_bounds_and_queries() {
        let mut ring = ReplayRing::new(1);
        for index in 0..5 {
            ring.push(index, serde_json::json!({"n": index}));
        }
        assert_eq!(ring.len(), 5);
        let frames = ring.since(0, 0, 2);
        assert_eq!(frames[0]["n"], 4);
        assert_eq!(ring.frame(2).unwrap()["n"], 2);
    }

    #[test]
    fn parses_nginx_server_blocks() {
        let config = r#"
server {
    listen 8443 ssl;
    server_name app.example.com www.example.com;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
server {
    listen 80;
    server_name old.example.com;
    return 301 https://$host$request_uri;
}
"#;
        let listeners = parse_nginx_conf(config);
        assert_eq!(listeners.len(), 2);
        assert_eq!(listeners[0].port, 8443);
        assert!(listeners[0].tls);
        assert_eq!(listeners[0].sites[0].targets, vec!["http://127.0.0.1:8080"]);
        assert_eq!(listeners[1].sites[0].type_, crate::config::TYPE_REDIRECT);
        assert_eq!(listeners[1].sites[0].redirect_code, 301);
    }
}
