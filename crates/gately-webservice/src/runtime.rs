//! Web 服务运行时的纯函数部分：域名/路径匹配、后端选择与健康检查状态机、
//! 访问控制决策、流量统计、nginx 配置解析。真实监听、TLS 终止与字节转发不在此实现。

use crate::config::{Listener, Location, PathRule, Settings, Site};
use gately_http::StreamHandle;
use gately_iplist::{self as iplist, KnockGate, Prefix, Registry};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rate_metrics::{Rate, RatePoint, RateRing, RecentIps};

pub fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as i64)
        .unwrap_or(0)
}

/// 当前 Unix 秒，供分享链接有效期与 IP 列表退避使用。
pub fn now_secs() -> i64 {
    now_ns() / 1_000_000_000
}

/// 把 Go `time.Time` 序列化出的 RFC3339 字符串转为 Unix 秒。
/// 支持 `Z` 与 `±HH:MM` 时区以及小数秒；无法解析时返回 `None`。
pub fn parse_rfc3339_secs(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return None;
    }
    let part = |start: usize, end: usize| -> Option<i64> {
        std::str::from_utf8(bytes.get(start..end)?)
            .ok()?
            .parse()
            .ok()
    };
    let (year, month, day) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
    let (hour, minute, second) = (part(11, 13)?, part(14, 16)?, part(17, 19)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut index = 19;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        while bytes.get(index).is_some_and(|value| value.is_ascii_digit()) {
            index += 1;
        }
    }
    let mut seconds =
        days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second;
    match bytes.get(index) {
        Some(b'Z') => {}
        Some(sign @ (b'+' | b'-')) => {
            let offset_hour = part(index + 1, index + 3)?;
            let offset_minute = part(index + 4, index + 6)?;
            if offset_hour > 23 || offset_minute > 59 {
                return None;
            }
            let offset = offset_hour * 3_600 + offset_minute * 60;
            if *sign == b'+' {
                seconds -= offset;
            } else {
                seconds += offset;
            }
        }
        _ => return None,
    }
    Some(seconds)
}

/// Howard Hinnant 的 civil date → days since 1970-01-01 算法。
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// 把 Unix 秒格式化为 Go 可识别的 RFC3339 UTC 字符串。
pub fn format_rfc3339_secs(seconds: i64) -> String {
    if seconds <= 0 {
        return String::new();
    }
    let days = seconds.div_euclid(86_400);
    let remainder = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        remainder / 3_600,
        (remainder % 3_600) / 60,
        remainder % 60
    )
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (if month <= 2 { year + 1 } else { year }, month, day)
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
    let fields: Vec<&str> = target.split_whitespace().collect();
    let url = *fields.first().ok_or_else(|| "后端地址为空".to_owned())?;
    let invalid = || format!("后端地址 {url:?} 需为 http(s)://主机:端口");

    let (scheme, rest) = url.split_once("://").ok_or_else(invalid)?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return Err(invalid());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if hostport.is_empty() {
        return Err(invalid());
    }
    let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let end = inner.find(']').ok_or_else(invalid)?;
        let host = &inner[..end];
        let tail = &inner[end + 1..];
        if host.is_empty() {
            return Err(invalid());
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(port) = tail.strip_prefix(':') {
            Some(port)
        } else {
            return Err(invalid());
        };
        (host, port)
    } else {
        match hostport.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (hostport, None),
        }
    };
    if host.is_empty() {
        return Err(invalid());
    }
    if let Some(port) = port {
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        let value: u32 = port.parse().map_err(|_| invalid())?;
        if !(1..=65535).contains(&value) {
            return Err(invalid());
        }
    }

    let mut weight = 1i64;
    let mut backup = false;
    for field in fields.iter().skip(1) {
        if *field == "backup" {
            backup = true;
        } else if let Some(value) = field.strip_prefix("weight=") {
            let parsed: i64 = value
                .parse()
                .map_err(|_| format!("权重 {field:?} 需为 1-100 的整数"))?;
            if !(1..=100).contains(&parsed) {
                return Err(format!("权重 {field:?} 需为 1-100 的整数"));
            }
            weight = parsed;
        } else {
            return Err(format!(
                "无法识别的后端参数 {field:?}（支持 weight=N、backup）"
            ));
        }
    }

    let without_query = url.split('?').next().unwrap_or(url);
    let display_url = if let Some((prefix, rest)) = without_query.split_once("://") {
        if let Some((_, host)) = rest.split_once('@') {
            format!("{prefix}://{host}")
        } else {
            without_query.to_owned()
        }
    } else {
        without_query.to_owned()
    };
    Ok(UpstreamSpec {
        url: url.to_owned(),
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
    rate: RateRing,
    recent: RecentIps,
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
            rate: RateRing::new(),
            recent: RecentIps::new(),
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

    /// 判断现有池是否仍可由新配置复用，避免热更新丢失健康与统计状态。
    pub fn matches(&self, targets: &[String], policy: &str) -> bool {
        self.policy == policy
            && self.specs.len() == targets.len()
            && self
                .specs
                .iter()
                .zip(targets.iter())
                .all(|(spec, target)| spec.url == *target)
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

    /// Go `proxyAttempt.use`：选中或切换后端时登记请求与访客地址。
    pub(crate) fn note_use(&self, index: usize, client: Option<IpAddr>, sec: i64) {
        let state = &self.states[index];
        state.rate.add(sec, 1, 0);
        if let Some(client) = client {
            state.recent.touch(client, sec);
        }
    }

    /// Go `upstreamBody` / `upstreamReqBody`：分别登记响应下行与请求上行字节。
    #[cfg(test)]
    pub(crate) fn record_rate(&self, index: usize, sec: i64, down: u64, up: u64) {
        self.record_down(index, sec, down);
        self.record_up(index, sec, up);
    }

    pub(crate) fn record_down(&self, index: usize, sec: i64, bytes: u64) {
        if bytes > 0 {
            self.states[index].rate.add(sec, 0, bytes as i64);
        }
    }

    pub(crate) fn record_up(&self, index: usize, sec: i64, bytes: u64) {
        if bytes > 0 {
            self.states[index].rate.add_up(sec, bytes as i64);
        }
    }

    pub(crate) fn rate(&self, index: usize, now: i64, window: usize) -> Rate {
        self.states[index].rate.rate(now, window)
    }

    pub(crate) fn series(&self, index: usize, now: i64, n: usize) -> Vec<RatePoint> {
        self.states[index].rate.series(now, n)
    }

    pub(crate) fn each_recent<F: FnMut(IpAddr, i64)>(
        &self,
        index: usize,
        now: i64,
        visit: F,
    ) -> bool {
        self.states[index].recent.each(now, visit)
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
/// 与 Go `metricMinutes` 一致：只保留最近 24 小时的分钟桶。
const METRIC_MINUTES: i64 = 1440;
/// 与 Go `topKeysCap` 一致：限制 Top 排行保存的不同来源数量。
const TOP_KEYS_CAP: usize = 5000;
/// 与 Go `latBounds` 一致的首字节延迟分桶上界（毫秒）。
const LAT_BOUNDS: [f64; 50] = [
    1.0, 1.5, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0, 8.0, 10.0, 12.0, 15.0, 20.0, 25.0, 30.0, 40.0, 50.0,
    60.0, 75.0, 90.0, 100.0, 120.0, 150.0, 175.0, 200.0, 250.0, 300.0, 350.0, 400.0, 450.0, 500.0,
    600.0, 750.0, 900.0, 1000.0, 1250.0, 1500.0, 1750.0, 2000.0, 2500.0, 3000.0, 4000.0, 5000.0,
    6000.0, 7500.0, 10000.0, 15000.0, 20000.0, 30000.0, 60000.0,
];
const LAT_BUCKETS: usize = LAT_BOUNDS.len() + 1;
/// Prometheus 导出使用的延迟桶上界（毫秒），与 Go `latExportBounds` 一致。
pub(crate) const LATENCY_EXPORT_BOUNDS: [f64; 13] = [
    5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 30000.0, 60000.0,
];
pub(crate) const LATENCY_BUCKETS: usize = LAT_BUCKETS;

#[derive(Debug, Default, Clone, Copy)]
struct MinuteBucket {
    requests: u64,
    bytes: u64,
    s4xx: u64,
    s5xx: u64,
}

#[derive(Debug, Clone, Copy)]
struct LatencyHistogram {
    counts: [u64; LAT_BUCKETS],
    sums: [f64; LAT_BUCKETS],
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            counts: [0; LAT_BUCKETS],
            sums: [0.0; LAT_BUCKETS],
        }
    }
}

impl LatencyHistogram {
    fn add(&mut self, ms: f64) {
        let index = LAT_BOUNDS
            .iter()
            .position(|bound| *bound >= ms)
            .unwrap_or(LAT_BOUNDS.len());
        self.counts[index] += 1;
        self.sums[index] += ms;
    }

    fn quantile(&self, q: f64) -> f64 {
        let total: u64 = self.counts.iter().sum();
        if total == 0 {
            return 0.0;
        }
        let q = q.clamp(0.0, 1.0);
        let rank = q * total as f64;
        let mut seen = 0.0;
        let mut last = 0;
        for (index, count) in self.counts.iter().enumerate() {
            if *count == 0 {
                continue;
            }
            last = index;
            seen += *count as f64;
            if seen >= rank {
                return self.sums[index] / *count as f64;
            }
        }
        self.sums[last] / self.counts[last] as f64
    }
}

#[derive(Debug, Default)]
struct SiteMetrics {
    status: [u64; 6],
    ips: HashMap<String, u64>,
    minutes: HashMap<i64, MinuteBucket>,
    current_minute: Option<i64>,
    current_latency: LatencyHistogram,
    cumulative_latency: LatencyHistogram,
    latency_ring: HashMap<i64, (f64, f64)>,
}

impl SiteMetrics {
    fn flush_latency(&mut self) {
        let Some(minute) = self.current_minute else {
            return;
        };
        if self.current_latency.counts.iter().sum::<u64>() > 0 {
            self.latency_ring.insert(
                minute,
                (
                    self.current_latency.quantile(0.5),
                    self.current_latency.quantile(0.95),
                ),
            );
        }
        self.current_latency = LatencyHistogram::default();
    }

    fn record(&mut self, ip: &str, status: u16, bytes: u64, latency_ms: Option<f64>, minute: i64) {
        let bucket = self.minutes.entry(minute).or_default();
        bucket.requests += 1;
        bucket.bytes += bytes;
        let class = (status / 100) as usize;
        if class == 4 {
            bucket.s4xx += 1;
        } else if class == 5 {
            bucket.s5xx += 1;
        }
        if (1..=5).contains(&class) {
            self.status[class] += 1;
        }
        if !self.ips.contains_key(ip) && self.ips.len() >= TOP_KEYS_CAP {
            let keep = top_entries(&self.ips, TOP_KEYS_CAP / 2);
            self.ips = keep
                .into_iter()
                .map(|item| (item.key, item.count))
                .collect();
        }
        *self.ips.entry(ip.to_owned()).or_insert(0) += 1;
        if let Some(ms) = latency_ms {
            if self.current_minute != Some(minute) {
                self.flush_latency();
                self.current_minute = Some(minute);
                self.current_latency = LatencyHistogram::default();
            }
            let ms = ms.max(0.0);
            self.current_latency.add(ms);
            self.cumulative_latency.add(ms);
        }
    }

    fn prune(&mut self, current: i64) {
        self.minutes
            .retain(|minute, _| current - *minute < METRIC_MINUTES);
        self.latency_ring
            .retain(|minute, _| current - *minute < METRIC_MINUTES);
    }

    fn view(&mut self, minutes: usize, current: i64) -> TrafficView {
        self.prune(current);
        let mut series = Vec::with_capacity(minutes);
        for offset in (0..minutes).rev() {
            let minute = current - offset as i64;
            let bucket = self.minutes.get(&minute).copied().unwrap_or_default();
            let (p50, p95) = if self.current_minute == Some(minute) {
                (
                    self.current_latency.quantile(0.5),
                    self.current_latency.quantile(0.95),
                )
            } else {
                self.latency_ring
                    .get(&minute)
                    .copied()
                    .unwrap_or((0.0, 0.0))
            };
            series.push(StatPoint {
                minute: minute * 60,
                requests: bucket.requests,
                bytes: bucket.bytes,
                s4xx: bucket.s4xx,
                s5xx: bucket.s5xx,
                p50,
                p95,
            });
        }
        let mut status = BTreeMap::new();
        for (index, name) in ["2xx", "3xx", "4xx", "5xx"].iter().enumerate() {
            status.insert((*name).to_owned(), self.status[index + 2]);
        }
        TrafficView {
            series,
            status,
            bytes_out: 0,
            top_ips: top_entries(&self.ips, 10),
            top_countries: Vec::new(),
        }
    }
}

fn top_entries(entries: &HashMap<String, u64>, limit: usize) -> Vec<TopItem> {
    let mut items: Vec<TopItem> = entries
        .iter()
        .map(|(key, count)| TopItem {
            key: key.clone(),
            count: *count,
        })
        .collect();
    items.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.key.cmp(&right.key))
    });
    items.truncate(limit);
    items
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct StatPoint {
    #[serde(rename = "t")]
    pub minute: i64,
    pub requests: u64,
    pub bytes: u64,
    #[serde(rename = "s4xx")]
    pub s4xx: u64,
    #[serde(rename = "s5xx")]
    pub s5xx: u64,
    pub p50: f64,
    pub p95: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct TopItem {
    pub key: String,
    pub count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct TrafficView {
    pub series: Vec<StatPoint>,
    pub status: BTreeMap<String, u64>,
    #[serde(rename = "bytesOut")]
    pub bytes_out: u64,
    #[serde(rename = "topIps")]
    pub top_ips: Vec<TopItem>,
    #[serde(rename = "topCountries")]
    pub top_countries: Vec<TopItem>,
}

fn conn_clip(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max.min(value.len());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

fn omit_false(value: &bool) -> bool {
    !*value
}

/// Go `ConnView`：实时连接列表中的一条进行中请求或历史记录。
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConnView {
    pub id: String,
    pub ip: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    pub proto: String,
    pub method: String,
    pub host: String,
    pub path: String,
    #[serde(skip_serializing_if = "omit_false")]
    pub websocket: bool,
    pub start: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    pub duration_ms: i64,
    pub down: i64,
    pub up: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<String>,
}

/// Go `ConnsView`：一个站点的实时连接列表。
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConnsView {
    pub total: usize,
    pub matched: usize,
    pub active: Vec<ConnView>,
    pub history: Vec<ConnView>,
    pub closed: u64,
}

/// Go `connTracker.beginCtx` 需要的请求元数据。
#[derive(Debug, Clone)]
pub(crate) struct ConnMeta {
    pub ip: IpAddr,
    pub port: u16,
    pub peer: Option<IpAddr>,
    pub proto: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub incoming: u64,
}

impl Default for ConnMeta {
    fn default() -> Self {
        Self {
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 0,
            peer: None,
            proto: "HTTP/1.1".into(),
            method: String::new(),
            host: String::new(),
            path: String::new(),
            incoming: 0,
        }
    }
}

/// 断开句柄：置 killed 并关闭已登记的上下游 socket，让阻塞中的读写立即失败。
#[derive(Clone, Default)]
pub(crate) struct ConnectionHandle {
    killed: Arc<AtomicBool>,
    streams: Arc<Mutex<Vec<StreamHandle>>>,
}

impl ConnectionHandle {
    pub(crate) fn is_killed(&self) -> bool {
        self.killed.load(Ordering::Acquire)
    }

    pub(crate) fn register(&self, stream: &TcpStream) {
        if let Ok(clone) = stream.try_clone() {
            self.register_client(&StreamHandle::new(clone));
        }
    }

    pub(crate) fn register_client(&self, stream: &StreamHandle) {
        if let Ok(mut streams) = self.streams.lock() {
            streams.push(stream.clone());
        }
    }

    pub(crate) fn kill(&self) -> bool {
        if self.killed.swap(true, Ordering::AcqRel) {
            return false;
        }
        if let Ok(streams) = self.streams.lock() {
            for stream in streams.iter() {
                let _ = stream.shutdown();
            }
        }
        true
    }

    fn clear(&self) {
        if let Ok(mut streams) = self.streams.lock() {
            streams.clear();
        }
    }
}

const CONN_HISTORY_SIZE: usize = 200;

struct ActiveEntry {
    id: u64,
    meta: ConnMeta,
    handle: ConnectionHandle,
    start: SystemTime,
    started: Instant,
    start_sec: i64,
    down: AtomicI64,
    up: AtomicI64,
    websocket: AtomicBool,
    upstream: Option<String>,
}

impl ActiveEntry {
    fn view(&self, now: Instant, now_time: SystemTime) -> (ConnView, SystemTime) {
        let duration = now
            .checked_duration_since(self.started)
            .unwrap_or_default()
            .as_millis()
            .min(i64::MAX as u128) as i64;
        let view = ConnView {
            id: self.id.to_string(),
            ip: self.meta.ip.to_string(),
            port: self.meta.port,
            peer: self.meta.peer.map(|addr| addr.to_string()),
            proto: self.meta.proto.clone(),
            method: self.meta.method.clone(),
            host: self.meta.host.clone(),
            path: self.meta.path.clone(),
            websocket: self.websocket.load(Ordering::Acquire),
            start: gately_banlist::format_rfc3339(self.start).unwrap_or_default(),
            end: Some(gately_banlist::format_rfc3339(now_time).unwrap_or_default()),
            duration_ms: duration,
            down: self.down.load(Ordering::Relaxed),
            up: self.up.load(Ordering::Relaxed),
            result: None,
        };
        (view, self.start)
    }
}

pub struct TrafficStats {
    requests: AtomicU64,
    active: AtomicU64,
    errors: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    blocked: [AtomicU64; 5],
    metrics: Mutex<SiteMetrics>,
    rate: RateRing,
    recent: RecentIps,
    active_seq: AtomicU64,
    active_reqs: Mutex<HashMap<u64, ActiveEntry>>,
    conn_history: Mutex<VecDeque<ConnView>>,
    conn_closed: AtomicU64,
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
            metrics: Mutex::new(SiteMetrics::default()),
            rate: RateRing::new(),
            recent: RecentIps::new(),
            active_seq: AtomicU64::new(0),
            active_reqs: Mutex::new(HashMap::new()),
            conn_history: Mutex::new(VecDeque::new()),
            conn_closed: AtomicU64::new(0),
        }
    }
}

fn conn_matches(view: &ConnView, query: &str) -> bool {
    query.is_empty()
        || view.ip.contains(query)
        || view
            .peer
            .as_deref()
            .is_some_and(|peer| peer.contains(query))
}

fn conn_limit_key(addr: IpAddr) -> String {
    let addr = match addr {
        IpAddr::V6(value) => value
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(value)),
        addr => addr,
    };
    match addr {
        IpAddr::V6(_) => iplist::Prefix::from_parts(addr, 64).masked().to_string(),
        addr => addr.to_string(),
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

    /// 站点级活跃计数；请求数由 `record_request` 登记，避免与 `begin` 重复。
    #[allow(dead_code)]
    pub(crate) fn begin_active(&self) {
        self.active.fetch_add(1, Ordering::Relaxed);
    }

    #[allow(dead_code)]
    pub(crate) fn end_active(&self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }

    /// Go `connTracker.beginCtx`：登记一个进行中的请求，返回编号与断开句柄。
    pub(crate) fn begin_conn(&self, meta: ConnMeta, sec: i64) -> (u64, ConnectionHandle) {
        let id = self.active_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let handle = ConnectionHandle::default();
        let meta = ConnMeta {
            method: conn_clip(&meta.method, 32),
            host: conn_clip(&meta.host, 255),
            path: conn_clip(&meta.path, 512),
            ..meta
        };
        let up = meta.incoming as i64;
        self.active.fetch_add(1, Ordering::Relaxed);
        self.active_reqs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .insert(
                id,
                ActiveEntry {
                    id,
                    meta,
                    handle: handle.clone(),
                    start: SystemTime::now(),
                    started: Instant::now(),
                    start_sec: sec,
                    down: AtomicI64::new(0),
                    up: AtomicI64::new(up),
                    websocket: AtomicBool::new(false),
                    upstream: None,
                },
            );
        (id, handle)
    }

    /// 测试与拓扑路径使用的简化登记入口。
    #[cfg(test)]
    pub(crate) fn begin_request(&self, ip: IpAddr, sec: i64) -> u64 {
        self.begin_conn(
            ConnMeta {
                ip,
                ..ConnMeta::default()
            },
            sec,
        )
        .0
    }

    /// Go `connTracker.end`：注销请求；达到 1 秒或被断开的请求写入历史环。
    pub(crate) fn end_request(&self, id: u64) {
        let entry = self
            .active_reqs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(&id);
        let Some(entry) = entry else {
            return;
        };
        self.active.fetch_sub(1, Ordering::Relaxed);
        entry.handle.clear();
        let killed = entry.handle.is_killed();
        if !killed && entry.started.elapsed() < Duration::from_secs(1) {
            return;
        }
        let now = SystemTime::now();
        let (mut view, _) = entry.view(Instant::now(), now);
        view.result = Some(if killed { "closed" } else { "done" }.into());
        let mut history = self
            .conn_history
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        history.push_back(view);
        while history.len() > CONN_HISTORY_SIZE {
            history.pop_front();
        }
    }

    /// Go `proxyAttempt.use`：把进行中的请求归到选中的后端节点。
    pub(crate) fn set_active_upstream(&self, id: u64, node: String) {
        if let Some(entry) = self
            .active_reqs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get_mut(&id)
        {
            entry.upstream = Some(node);
        }
    }

    pub(crate) fn active_requests(&self) -> Vec<(IpAddr, i64, Option<String>)> {
        self.active_reqs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values()
            .map(|entry| (entry.meta.ip, entry.start_sec, entry.upstream.clone()))
            .collect()
    }

    pub(crate) fn note_conn_down(&self, id: u64, bytes: u64) {
        if bytes == 0 {
            return;
        }
        if let Some(entry) = self
            .active_reqs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&id)
        {
            entry.down.fetch_add(bytes as i64, Ordering::Relaxed);
        }
    }

    /// Go `connTracker.find`：只按编号返回当前站点的进行中请求与访客地址。
    pub(crate) fn find_conn(&self, id: u64) -> Option<(ConnView, IpAddr)> {
        let now = SystemTime::now();
        self.active_reqs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&id)
            .map(|entry| {
                let (mut view, _) = entry.view(Instant::now(), now);
                view.end = None;
                (view, entry.meta.ip)
            })
    }

    /// Go `connTracker.closeConn`：断开指定请求并累加手动断开数。
    pub(crate) fn close_request(&self, id: u64) -> bool {
        let closed = self
            .active_reqs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .get(&id)
            .is_some_and(|entry| entry.handle.kill());
        if closed {
            self.conn_closed.fetch_add(1, Ordering::Relaxed);
        }
        closed
    }

    /// Go `closeConnsByKey`：断开所有访客地址属于该封禁键的进行中请求。
    pub(crate) fn close_by_key(&self, key: &str) -> usize {
        let ids: Vec<u64> = self
            .active_reqs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .filter(|(_, entry)| conn_limit_key(entry.meta.ip) == key)
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter().filter(|id| self.close_request(*id)).count()
    }

    /// Go `connTracker.snapshot`：排序、筛选并按 500 条上限返回进行中请求。
    pub(crate) fn connections_snapshot(&self, query: &str) -> ConnsView {
        let query = conn_clip(query.trim(), 64);
        let now = SystemTime::now();
        let instant = Instant::now();
        let mut rows: Vec<(ConnView, SystemTime, u64)> = self
            .active_reqs
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .values()
            .map(|entry| {
                let (mut view, start) = entry.view(instant, now);
                view.end = None;
                view.result = None;
                (view, start, entry.id)
            })
            .collect();
        rows.sort_by(|left, right| left.1.cmp(&right.1).then(left.2.cmp(&right.2)));
        let total = rows.len();
        let mut matched = 0;
        let mut active = Vec::new();
        for (view, _, _) in rows {
            if !conn_matches(&view, &query) {
                continue;
            }
            matched += 1;
            if active.len() < 500 {
                active.push(view);
            }
        }
        let history = self
            .conn_history
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .rev()
            .filter(|view| conn_matches(view, &query))
            .cloned()
            .collect();
        ConnsView {
            total,
            matched,
            active,
            history,
            closed: self.conn_closed.load(Ordering::Relaxed),
        }
    }

    pub fn record_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_bytes(&self, incoming: u64, outgoing: u64) {
        self.bytes_in.fetch_add(incoming, Ordering::Relaxed);
        self.bytes_out.fetch_add(outgoing, Ordering::Relaxed);
    }

    /// Go `ServeHTTP` 的请求到达打点：登记请求、访客地址与请求体上行字节。
    pub(crate) fn note_request(&self, ip: IpAddr, sec: i64, incoming: u64) {
        self.rate.add(sec, 1, 0);
        self.rate.add_up(sec, incoming as i64);
        self.recent.touch(ip, sec);
    }

    /// Go `statusRecorder.Write` 的响应下行打点。
    pub(crate) fn note_down(&self, sec: i64, outgoing: u64) {
        self.rate.add(sec, 0, outgoing as i64);
    }

    pub(crate) fn rate(&self, now: i64, window: usize) -> Rate {
        self.rate.rate(now, window)
    }

    pub(crate) fn series(&self, now: i64, n: usize) -> Vec<RatePoint> {
        self.rate.series(now, n)
    }

    pub(crate) fn each_recent<F: FnMut(IpAddr, i64)>(&self, now: i64, visit: F) -> bool {
        self.recent.each(now, visit)
    }

    /// 站点级请求登记：与 Go `siteMetrics.record` 同口径，状态类与分钟桶按访客地址统计。
    pub(crate) fn record_request(
        &self,
        ip: &str,
        status: u16,
        incoming: u64,
        outgoing: u64,
        latency_ms: Option<f64>,
        minute: i64,
    ) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.bytes_in.fetch_add(incoming, Ordering::Relaxed);
        self.bytes_out.fetch_add(outgoing, Ordering::Relaxed);
        let key = ip_limit_key(ip);
        let mut metrics = self
            .metrics
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        metrics.record(&key, status, outgoing, latency_ms, minute);
    }

    /// 与 Go `siteMetrics.view` 一致：无效窗口回退到 60 分钟。
    pub(crate) fn view(&self, minutes: usize, current: i64) -> TrafficView {
        let mut metrics = self
            .metrics
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let mut view = metrics.view(minutes, current);
        view.bytes_out = self.bytes_out.load(Ordering::Relaxed);
        view
    }

    pub(crate) fn blocked_value(&self) -> Value {
        self.snapshot()["blocked"].clone()
    }

    pub(crate) fn status_counts(&self) -> [u64; 6] {
        self.metrics
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .status
    }

    pub(crate) fn latency_totals(&self) -> ([u64; LATENCY_BUCKETS], [f64; LATENCY_BUCKETS]) {
        let metrics = self
            .metrics
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        (
            metrics.cumulative_latency.counts,
            metrics.cumulative_latency.sums,
        )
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

pub(crate) fn latency_bound(index: usize) -> f64 {
    LAT_BOUNDS[index]
}

/// 监听器自身处理的请求计数，与 Go `listenerAct` 一致。
#[derive(Debug, Default)]
pub(crate) struct ListenerActions {
    redirect: AtomicU64,
    not_found: AtomicU64,
    redirect_rate: RateRing,
    not_found_rate: RateRing,
    redirect_recent: RecentIps,
    not_found_recent: RecentIps,
}

impl ListenerActions {
    fn ring(&self, redirect: bool) -> &RateRing {
        if redirect {
            &self.redirect_rate
        } else {
            &self.not_found_rate
        }
    }

    fn recent(&self, redirect: bool) -> &RecentIps {
        if redirect {
            &self.redirect_recent
        } else {
            &self.not_found_recent
        }
    }

    /// TLS 终止尚未实现，redirect 计数在 Go 中由 HTTPS 跳转监听器登记；当前保留入口以便后续接线。
    #[allow(dead_code)]
    pub(crate) fn record_redirect(&self, ip: IpAddr, sec: i64) {
        self.redirect.fetch_add(1, Ordering::Relaxed);
        self.redirect_rate.add(sec, 1, 0);
        self.redirect_recent.touch(ip, sec);
    }

    pub(crate) fn record_not_found(&self, ip: IpAddr, sec: i64) {
        self.not_found.fetch_add(1, Ordering::Relaxed);
        self.not_found_rate.add(sec, 1, 0);
        self.not_found_recent.touch(ip, sec);
    }

    pub(crate) fn counts(&self) -> (u64, u64) {
        (
            self.redirect.load(Ordering::Relaxed),
            self.not_found.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn rate(&self, redirect: bool, now: i64, window: usize) -> Rate {
        self.ring(redirect).rate(now, window)
    }

    pub(crate) fn series(&self, redirect: bool, now: i64, n: usize) -> Vec<RatePoint> {
        self.ring(redirect).series(now, n)
    }

    pub(crate) fn each_recent<F: FnMut(IpAddr, i64)>(
        &self,
        redirect: bool,
        now: i64,
        visit: F,
    ) -> bool {
        self.recent(redirect).each(now, visit)
    }
}

pub(crate) fn now_minute() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| (duration.as_secs() / 60) as i64)
        .unwrap_or(0)
}

/// 与 Go `limitKeyAddr` / `limitKey` 一致：IPv4-mapped 地址还原为 IPv4，普通 IPv6 取 /64。
pub(crate) fn ip_limit_key(value: &str) -> String {
    let Ok(address) = value.trim().parse::<IpAddr>() else {
        return value.to_owned();
    };
    match address {
        IpAddr::V4(addr) => addr.to_string(),
        IpAddr::V6(addr) => {
            if let Some(mapped) = addr.to_ipv4() {
                return mapped.to_string();
            }
            let mut segments = addr.segments();
            for segment in segments.iter_mut().skip(4) {
                *segment = 0;
            }
            Ipv6Addr::from(segments).to_string()
        }
    }
}

/// 回放采样间隔（秒），与 Go `replayStep` 一致。
pub const REPLAY_STEP: i64 = 5;
/// 回放默认容量（MiB）与最大容量，与 Go `replayDefaultMB` / `replayMaxMB` 一致。
pub const REPLAY_DEFAULT_MB: i64 = 8;
pub const REPLAY_MAX_MB: i64 = 256;
const REPLAY_FRAME_OVERHEAD: i64 = 128;
const REPLAY_DEFAULT_POINTS: usize = 400;
const REPLAY_MAX_POINTS: usize = 1000;
const REPLAY_SERIES_SECONDS: i64 = 60;
const REPLAY_SERIES_POINTS: usize = (REPLAY_SERIES_SECONDS / REPLAY_STEP) as usize;

/// 一帧回放摘要，用于时间轴概览。
#[derive(Debug, Clone, Copy, Default)]
pub struct ReplaySummary {
    pub qps: f64,
    pub bps: f64,
    pub active: i32,
    pub ips: i32,
    pub issue: bool,
}

fn topology_number(value: &Value, key: &str) -> f64 {
    value.get(key).and_then(Value::as_f64).unwrap_or(0.0)
}

fn upstream_unhealthy(node: &Value) -> bool {
    node.get("upstreams")
        .and_then(Value::as_array)
        .is_some_and(|upstreams| {
            upstreams
                .iter()
                .any(|upstream| upstream.get("healthy").and_then(Value::as_bool) == Some(false))
        })
}

impl ReplaySummary {
    pub(crate) fn from_topology(value: &Value) -> Self {
        let rate = value.get("rate").unwrap_or(&Value::Null);
        let issue = value
            .get("listeners")
            .and_then(Value::as_array)
            .is_some_and(|listeners| {
                listeners.iter().any(|listener| {
                    let enabled = listener
                        .get("enable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let error = listener["error"].as_str().unwrap_or_default();
                    (enabled && !error.is_empty()) || upstream_unhealthy(listener)
                })
            });
        Self {
            qps: topology_number(rate, "qps"),
            bps: topology_number(rate, "bps"),
            active: topology_number(value, "active") as i32,
            ips: topology_number(value, "ipTotal") as i32,
            issue,
        }
    }
}

#[derive(Debug, Clone)]
struct ReplayFrame {
    start: i64,
    end: i64,
    value: Value,
    summary: ReplaySummary,
    cost: i64,
}

#[derive(Debug, Clone, Copy, Default)]
struct ReplayNodeStat {
    ok: bool,
    requests: i64,
    qps: f64,
    bps: f64,
}

fn node_stat(node: &Value, focus: &str) -> Option<ReplayNodeStat> {
    let node_matches = node["id"].as_str() == Some(focus) || node["key"].as_str() == Some(focus);
    if !node_matches {
        return None;
    }
    Some(ReplayNodeStat {
        ok: true,
        requests: node["requests"].as_i64().unwrap_or(0),
        qps: topology_number(&node["rate"], "qps"),
        bps: topology_number(&node["rate"], "bps"),
    })
}

fn topology_node_stat(value: &Value, focus: &str) -> ReplayNodeStat {
    if focus == "internet" || focus == "gately" {
        return ReplayNodeStat {
            ok: true,
            requests: value["requests"].as_i64().unwrap_or(0),
            qps: topology_number(&value["rate"], "qps"),
            bps: topology_number(&value["rate"], "bps"),
        };
    }
    let empty = Vec::new();
    let listeners = value["listeners"].as_array().unwrap_or(&empty);
    for listener in listeners {
        if let Some(stat) = node_stat(listener, focus) {
            return stat;
        }
        let actions = listener["actions"].as_array().unwrap_or(&empty);
        for action in actions {
            if let Some(stat) = node_stat(action, focus) {
                return stat;
            }
        }
        let sites = listener["sites"].as_array().unwrap_or(&empty);
        for site in sites {
            if let Some(stat) = node_stat(site, focus) {
                return stat;
            }
            let upstreams = site["upstreams"].as_array().unwrap_or(&empty);
            for upstream in upstreams {
                if let Some(stat) = node_stat(upstream, focus) {
                    return stat;
                }
            }
        }
    }
    ReplayNodeStat::default()
}

/// 拓扑回放的进程内存储：相同内容的相邻采样合并为一段，按序列化字节数淘汰最旧段。
#[derive(Debug)]
pub struct ReplayRing {
    limit_bytes: i64,
    used: i64,
    frames: VecDeque<ReplayFrame>,
}

/// 无效容量（手工编辑配置）按 Go `effectiveReplaySettings` 回退到默认值。
fn effective_replay_size(size_mb: i64) -> i64 {
    if (1..=REPLAY_MAX_MB).contains(&size_mb) {
        size_mb
    } else {
        REPLAY_DEFAULT_MB
    }
}

impl ReplayRing {
    pub fn new(size_mb: i64) -> Self {
        Self {
            limit_bytes: effective_replay_size(size_mb).saturating_mul(1024 * 1024),
            used: 0,
            frames: VecDeque::new(),
        }
    }

    pub fn set_limit(&mut self, size_mb: i64) {
        self.limit_bytes = effective_replay_size(size_mb).saturating_mul(1024 * 1024);
        self.evict();
    }

    pub fn clear(&mut self) {
        self.frames.clear();
        self.used = 0;
    }

    pub fn push(&mut self, timestamp: i64, frame: Value) {
        let summary = ReplaySummary::from_topology(&frame);
        self.push_summary(timestamp, frame, summary);
    }

    pub fn push_summary(&mut self, timestamp: i64, frame: Value, summary: ReplaySummary) {
        let mut reset = false;
        let mut merged = false;
        if let Some(last) = self.frames.back() {
            if timestamp <= last.end {
                if timestamp > last.end.saturating_sub(REPLAY_STEP) {
                    return;
                }
                reset = true;
            } else if timestamp.saturating_sub(last.end) <= 2 * REPLAY_STEP && last.value == frame {
                merged = true;
            }
        }
        if reset {
            self.clear();
        } else if merged {
            if let Some(last) = self.frames.back_mut() {
                last.end = timestamp;
            }
            return;
        }
        let cost = serde_json::to_vec(&frame)
            .map(|bytes| bytes.len() as i64)
            .unwrap_or(0)
            .saturating_add(REPLAY_FRAME_OVERHEAD);
        self.frames.push_back(ReplayFrame {
            start: timestamp,
            end: timestamp,
            value: frame,
            summary,
            cost,
        });
        self.used = self.used.saturating_add(cost);
        self.evict();
    }

    fn evict(&mut self) {
        while self.used > self.limit_bytes && self.frames.len() > 1 {
            if let Some(oldest) = self.frames.pop_front() {
                self.used = self.used.saturating_sub(oldest.cost);
            } else {
                break;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.frames.len()
    }

    pub fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub fn used(&self) -> i64 {
        self.used
    }

    pub fn limit_bytes(&self) -> i64 {
        self.limit_bytes
    }

    pub fn since(&self, from: i64, to: i64, limit: usize) -> Vec<Value> {
        self.frames
            .iter()
            .filter(|frame| frame.end >= from && (to == 0 || frame.start <= to))
            .rev()
            .take(limit.max(1))
            .map(|frame| frame.value.clone())
            .collect()
    }

    fn find_index(&self, timestamp: i64) -> Option<usize> {
        if self.frames.is_empty() {
            return None;
        }
        let mut index = 0usize;
        while index + 1 < self.frames.len() && self.frames[index + 1].start <= timestamp {
            index += 1;
        }
        Some(index)
    }

    fn covering(&self, timestamp: i64) -> Option<&ReplayFrame> {
        let index = self.find_index(timestamp)?;
        let frame = &self.frames[index];
        if frame.start > timestamp || timestamp >= frame.end.saturating_add(REPLAY_STEP) {
            return None;
        }
        Some(frame)
    }

    fn series(&self, at: i64, focus: &str) -> Vec<Value> {
        let get = |timestamp: i64| -> ReplayNodeStat {
            self.covering(timestamp)
                .map(|frame| topology_node_stat(&frame.value, focus))
                .unwrap_or_default()
        };
        let mut previous = get(at.saturating_sub(REPLAY_SERIES_SECONDS));
        let mut out = Vec::with_capacity(REPLAY_SERIES_POINTS);
        for remaining in (0..REPLAY_SERIES_POINTS).rev() {
            let timestamp = at.saturating_sub(remaining as i64 * REPLAY_STEP);
            let current = get(timestamp);
            let requests = if !current.ok {
                0
            } else if previous.ok && current.requests >= previous.requests {
                current.requests.saturating_sub(previous.requests)
            } else {
                (current.qps * REPLAY_STEP as f64).round() as i64
            };
            let bytes = if current.ok {
                (current.bps * REPLAY_STEP as f64).round() as i64
            } else {
                0
            };
            out.push(serde_json::json!({
                "time": timestamp,
                "requests": requests,
                "bytes": bytes,
            }));
            previous = current;
        }
        out
    }

    /// 返回 t 时刻的回放帧，附 Go `ReplayMeta`；focus 非空时附最近 60 秒曲线。
    pub fn frame(&self, timestamp: i64, focus: &str) -> Option<Value> {
        let index = self.find_index(timestamp)?;
        let frame = &self.frames[index];
        let at = if index == 0 && frame.start > timestamp {
            frame.start
        } else if timestamp <= frame.end {
            frame.start + (timestamp - frame.start) / REPLAY_STEP * REPLAY_STEP
        } else if timestamp < frame.end.saturating_add(REPLAY_STEP)
            || index + 1 == self.frames.len()
        {
            frame.end
        } else {
            self.frames[index + 1].start
        };
        let previous = if at > frame.start {
            at.saturating_sub(REPLAY_STEP)
        } else if index > 0 {
            self.frames[index - 1].end
        } else {
            0
        };
        let next = if at.saturating_add(REPLAY_STEP) <= frame.end {
            at.saturating_add(REPLAY_STEP)
        } else if index + 1 < self.frames.len() {
            self.frames[index + 1].start
        } else {
            0
        };
        let series = if focus.is_empty() {
            None
        } else {
            Some(self.series(at, focus))
        };
        let mut value = frame.value.clone();
        if let Some(object) = value.as_object_mut() {
            object.insert("time".into(), serde_json::json!(at));
            if !focus.is_empty() {
                object.insert("focus".into(), serde_json::json!(focus));
            }
            object.insert(
                "replay".into(),
                serde_json::json!({
                    "start": self.frames[0].start,
                    "end": self.frames[self.frames.len() - 1].end,
                    "frameStart": frame.start,
                    "frameEnd": frame.end,
                    "prev": previous,
                    "next": next,
                    "step": REPLAY_STEP,
                }),
            );
            if let Some(series) = series {
                object.insert("seriesStep".into(), serde_json::json!(REPLAY_STEP));
                object.insert("series".into(), serde_json::json!(series));
            }
        }
        Some(value)
    }

    /// 与 Go `replayStore.index` 一致的时间轴概览。
    pub fn index(&self, from: i64, to: i64, last: i64, points: usize) -> Value {
        let points = if points == 0 {
            REPLAY_DEFAULT_POINTS
        } else {
            points.min(REPLAY_MAX_POINTS)
        };
        let mut out = serde_json::json!({
            "used": self.used,
            "limit": self.limit_bytes,
            "frames": self.frames.len(),
            "samples": 0,
            "start": 0,
            "end": 0,
            "step": REPLAY_STEP,
            "from": 0,
            "to": 0,
            "bucket": 0,
            "buckets": [],
        });
        if self.frames.is_empty() {
            return out;
        }
        let start = self.frames[0].start;
        let end = self.frames[self.frames.len() - 1].end;
        let samples: i64 = self
            .frames
            .iter()
            .map(|frame| (frame.end - frame.start) / REPLAY_STEP + 1)
            .sum();
        out["samples"] = serde_json::json!(samples);
        out["start"] = serde_json::json!(start);
        out["end"] = serde_json::json!(end);

        let mut from = from;
        let mut to = to;
        if last > 0 {
            from = end.saturating_sub(last);
        }
        if from <= 0 || from < start {
            from = start;
        }
        if to <= 0 || to > end {
            to = end;
        }
        if to < from {
            to = from;
        }
        out["from"] = serde_json::json!(from);
        out["to"] = serde_json::json!(to);

        let span = to.saturating_sub(from).saturating_add(REPLAY_STEP).max(1);
        let mut bucket = span.saturating_add(points as i64 - 1) / points as i64;
        bucket = (bucket.saturating_add(REPLAY_STEP - 1) / REPLAY_STEP) * REPLAY_STEP;
        let count = (span.saturating_add(bucket - 1) / bucket).max(1) as usize;
        let mut buckets: Vec<Option<Value>> = vec![None; count];
        for frame in &self.frames {
            if frame.end < from || frame.start > to {
                continue;
            }
            let first = frame.start.max(from);
            let last = frame.end.min(to);
            let first_slot = (first - from) / bucket;
            let last_slot = (last - from) / bucket;
            for slot in first_slot..=last_slot {
                if slot < 0 || slot as usize >= count {
                    continue;
                }
                let entry = buckets[slot as usize].get_or_insert_with(|| {
                    serde_json::json!({
                        "t": from + slot * bucket,
                        "qps": 0.0,
                        "bps": 0.0,
                        "active": 0,
                        "ips": 0,
                    })
                });
                let object = entry.as_object_mut().expect("bucket object");
                let qps = object["qps"].as_f64().unwrap_or(0.0).max(frame.summary.qps);
                let bps = object["bps"].as_f64().unwrap_or(0.0).max(frame.summary.bps);
                let active = object["active"]
                    .as_i64()
                    .unwrap_or(0)
                    .max(frame.summary.active as i64);
                let ips = object["ips"]
                    .as_i64()
                    .unwrap_or(0)
                    .max(frame.summary.ips as i64);
                object.insert(
                    "qps".into(),
                    serde_json::json!((qps * 100.0).round() / 100.0),
                );
                object.insert("bps".into(), serde_json::json!(bps.round()));
                object.insert("active".into(), serde_json::json!(active));
                object.insert("ips".into(), serde_json::json!(ips));
                if frame.summary.issue {
                    object.insert("issue".into(), serde_json::json!(true));
                }
            }
        }
        let buckets: Vec<Value> = buckets.into_iter().flatten().collect();
        out["bucket"] = serde_json::json!(bucket);
        out["buckets"] = serde_json::json!(buckets);
        out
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

fn unmap_addr(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(value) => value
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(value)),
        _ => addr,
    }
}

/// 解析真实 IP 头中的一项：兼容裸 IP、带端口和方括号 IPv6，去除 IPv4-mapped 前缀。
pub fn parse_header_addr(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if let Ok(address) = value.parse::<SocketAddr>() {
        return Some(unmap_addr(address.ip()));
    }
    let bare = value
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(value);
    bare.parse::<IpAddr>().ok().map(unmap_addr)
}

fn parse_port(value: &str) -> Option<u16> {
    let value = value.trim();
    if value.is_empty() || value.len() > 5 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port: u16 = value.parse().ok()?;
    (port > 0).then_some(port)
}

fn format_addr_port(addr: IpAddr, port: u16) -> String {
    match addr {
        IpAddr::V6(value) => format!("[{value}]:{port}"),
        _ => format!("{addr}:{port}"),
    }
}

fn is_local_addr(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(value) => value.is_loopback() || value.is_private() || value.is_link_local(),
        IpAddr::V6(value) => {
            value.is_loopback() || value.is_unique_local() || value.is_unicast_link_local()
        }
    }
}

fn real_ip_policy(settings: &Settings) -> Option<(Vec<Prefix>, Vec<String>, Option<String>)> {
    if settings.real_ip_from.iter().any(|item| {
        let item = item.trim();
        item == "0.0.0.0/0" || item == "::/0"
    }) {
        return None;
    }
    let prefixes = iplist::parse_prefixes(&settings.real_ip_from).ok()?;
    if prefixes.is_empty() {
        return None;
    }
    let headers = if settings.real_ip_headers.is_empty() {
        vec!["X-Forwarded-For".to_owned()]
    } else {
        settings.real_ip_headers.clone()
    };
    let port = settings.real_port_header.trim();
    let port = (!port.is_empty()).then(|| port.to_owned());
    Some((prefixes, headers, port))
}

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

fn last_header_item(headers: &[(String, String)], name: &str) -> Option<u16> {
    let values = header_values(headers, name);
    let value = values.last()?;
    value.split(',').next_back().and_then(parse_port)
}

fn forwarded_https(headers: &[(String, String)], allow_header: bool) -> bool {
    if !allow_header {
        return false;
    }
    header_values(headers, "x-forwarded-proto")
        .first()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("https"))
}

/// 可信代理解析后的访客身份；`client_ap` 与 Go 的 `proxyAttempt.clientAP` 对齐。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInfo {
    pub addr: IpAddr,
    pub port: u16,
    pub client: String,
    pub client_ap: String,
    pub trusted: bool,
    pub https: bool,
}

/// 与 Go `realIPSource.apply` 对齐：只有原始对端可信时才采信真实 IP / 端口头。
pub fn resolve_client(
    peer: SocketAddr,
    headers: &[(String, String)],
    settings: &Settings,
) -> ClientInfo {
    let peer_ip = unmap_addr(peer.ip());
    let Some((prefixes, names, port_header)) = real_ip_policy(settings) else {
        return ClientInfo {
            addr: peer_ip,
            port: peer.port(),
            client: peer.to_string(),
            client_ap: peer.to_string(),
            trusted: false,
            https: forwarded_https(headers, is_local_addr(peer_ip)),
        };
    };
    let trusted = prefixes.iter().any(|prefix| prefix.contains(peer_ip));
    let https = forwarded_https(headers, trusted || is_local_addr(peer_ip));
    let mut info = ClientInfo {
        addr: peer_ip,
        port: peer.port(),
        client: peer.to_string(),
        client_ap: peer.to_string(),
        trusted,
        https,
    };
    if !trusted {
        return info;
    }
    let mut resolved = None;
    for name in &names {
        let values = header_values(headers, name);
        if values.is_empty() {
            continue;
        }
        let items: Vec<&str> = values
            .iter()
            .flat_map(|value| value.split(',').map(str::trim))
            .collect();
        let mut candidate = None;
        let mut valid = true;
        for item in items.iter().rev() {
            let Some(addr) = parse_header_addr(item) else {
                valid = false;
                break;
            };
            if !prefixes.iter().any(|prefix| prefix.contains(addr)) {
                resolved = Some(addr);
                break;
            }
            candidate = Some(addr);
        }
        if resolved.is_some() {
            break;
        }
        if valid {
            resolved = candidate;
        }
    }
    if let Some(addr) = resolved {
        info.addr = addr;
        info.port = port_header
            .as_deref()
            .and_then(|name| last_header_item(headers, name))
            .unwrap_or(0);
        info.client = format_addr_port(addr, info.port);
        info.client_ap = info.client.clone();
    } else {
        info.client = format_addr_port(peer_ip, peer.port());
        info.client_ap = info.client.clone();
    }
    info
}

fn route_user_key(name: &str) -> String {
    if name.contains(':') {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    }
}

fn identity_field(value: &str, field: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.starts_with('{') {
        if let Ok(json) = serde_json::from_str::<Value>(value) {
            return json
                .get(field)
                .or_else(|| json.get("user"))
                .and_then(Value::as_str)
                .map(str::to_owned);
        }
    }
    Some(value.to_owned())
}

/// 从身份请求头推断访客身份名；Rust 数据面不经过管理端认证中间件，因此以站点配置的头为身份来源。
pub fn visitor_names(site: &Site, headers: &[(String, String)]) -> Vec<String> {
    let mut names = Vec::new();
    let mut push = |value: Option<String>| {
        if let Some(value) = value {
            for part in value.split(',') {
                let name = part.trim();
                if !name.is_empty() && !names.iter().any(|item| item == name) {
                    names.push(name.to_owned());
                }
            }
        }
    };
    let user_header = site.user_header.trim();
    if !user_header.is_empty() {
        for value in header_values(headers, user_header) {
            push(identity_field(value, "user"));
        }
    }
    for identity in &site.identity_headers {
        let field = identity.field.trim();
        if matches!(
            field.to_ascii_lowercase().as_str(),
            "user" | "username" | "remote-user" | "name"
        ) {
            for value in header_values(headers, identity.header.trim()) {
                push(identity_field(value, field));
            }
        }
    }
    names
}

/// 返回命中的按用户分流规则序号；第三方身份忽略大小写，站点用户名保持原样。
pub fn match_user_route(site: &Site, headers: &[(String, String)]) -> Option<usize> {
    let names = visitor_names(site, headers);
    if names.is_empty() {
        return None;
    }
    site.user_routes.iter().position(|route| {
        route.users.iter().any(|user| {
            let key = route_user_key(user);
            names.iter().any(|name| route_user_key(name) == key)
        })
    })
}

/// 站点 / 用户 / 分路径后端池的稳定键；空 location 不参与键。
pub fn pool_key(
    listener_key: &str,
    site_key: &str,
    user_route: Option<usize>,
    location: Option<&str>,
) -> String {
    let user = user_route.map_or(String::new(), |index| format!("u{index}/"));
    let location = location
        .filter(|value| !value.is_empty())
        .map_or(String::new(), |value| format!("l{value}"));
    format!("{listener_key}/{site_key}/{user}{location}")
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
    headers.push((name.to_owned(), value));
}

pub(crate) fn utc_stamp() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = year + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        day_seconds / 3600,
        day_seconds / 60 % 60,
        day_seconds % 60
    )
}

pub(crate) fn html_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(character),
        }
    }
    out
}

fn wildcard_capture(site: &Site, host: &str) -> Option<String> {
    let host = normalize_host(host);
    if site.domains.is_empty() {
        return Some(host);
    }
    site.domains
        .iter()
        .filter(|domain| domain.contains('*'))
        .find_map(|domain| {
            let (capture, matched) =
                gately_hostname::capture_pattern(&domain.trim().to_ascii_lowercase(), &host);
            matched.then_some(capture)
        })
}

fn expand_template(
    site: &Site,
    template: &str,
    host: &str,
    path: &str,
    client_ip: &str,
) -> Result<String, ()> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return Ok(out);
        };
        let name = &after[..end];
        let value = match name {
            "host" => host.to_owned(),
            "path" => path.to_owned(),
            "ClientIP" => client_ip.to_owned(),
            "time" => utc_stamp(),
            "1" => match wildcard_capture(site, host) {
                Some(value) => value,
                None => format!("{{{name}}}"),
            },
            _ => return Err(()),
        };
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

/// 应用 `"Header: value"` 列表；变量无法确定或值为空时删除同名头。
pub fn apply_header_lines(
    headers: &mut Vec<(String, String)>,
    lines: &[String],
    site: &Site,
    host: &str,
    path: &str,
    client_ip: &str,
) {
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() || name.contains(['\r', '\n']) {
            continue;
        }
        if value.is_empty() {
            headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
            continue;
        }
        match expand_template(site, value, host, path, client_ip) {
            Ok(value) => set_header(headers, name, value),
            Err(()) => headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name)),
        }
    }
}

/// 解析错误页状态码列表，返回状态码集合与规范化后的写法。
///
/// 与 Go `parseStatusCodes` 一致：支持中英文逗号/分号、顿号与空白分隔，
/// 允许单个状态码、闭区间与 `4xx`/`5xx`，只接受 400~599，最多 50 项。
pub fn parse_error_codes(codes: &str) -> Result<(HashSet<u16>, String), String> {
    let fields: Vec<&str> = codes
        .split(|character: char| {
            matches!(
                character,
                ',' | '，' | ';' | '；' | '、' | ' ' | '\t' | '\n'
            )
        })
        .filter(|field| !field.is_empty())
        .collect();
    if fields.len() > 50 {
        return Err("拦截的状态码最多填写 50 项".into());
    }
    let mut set = HashSet::new();
    let mut normalized: Vec<String> = Vec::new();
    for field in fields {
        let (low, high) = parse_code_token(field)?;
        set.extend(low..=high);
        let token = if low == high {
            low.to_string()
        } else {
            format!("{low}-{high}")
        };
        if !normalized.contains(&token) {
            normalized.push(token);
        }
    }
    Ok((set, normalized.join(", ")))
}

/// 解析一项状态码写法，返回闭区间；与 Go `parseCodeToken` 一致。
fn parse_code_token(field: &str) -> Result<(u16, u16), String> {
    let invalid = || {
        format!(
            "状态码 {:?} 无效，只能填写 400~599 之间的状态码或范围，例如 404, 500-599",
            field
        )
    };
    if field.eq_ignore_ascii_case("4xx") {
        return Ok((400, 499));
    }
    if field.eq_ignore_ascii_case("5xx") {
        return Ok((500, 599));
    }
    let (low, high) = match field.split_once('-') {
        Some((low, high)) => (
            low.trim().parse::<i32>().map_err(|_| invalid())?,
            high.trim().parse::<i32>().map_err(|_| invalid())?,
        ),
        None => {
            let code = field.trim().parse::<i32>().map_err(|_| invalid())?;
            (code, code)
        }
    };
    if !(400..=599).contains(&low) || !(400..=599).contains(&high) || low > high {
        return Err(invalid());
    }
    Ok((low as u16, high as u16))
}

/// Go `webpage.WantsHTML`：浏览器打开页面时才替换后端错误响应。
pub fn wants_html(headers: &[(String, String)]) -> bool {
    headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("accept") && value.contains("text/html"))
}

fn status_text(status: u16) -> &'static str {
    match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        410 => "Gone",
        413 => "Content Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        _ => "Error",
    }
}

fn error_detail(status: u16) -> &'static str {
    match status {
        400 => "服务器无法处理这个请求，请检查地址是否正确。",
        401 => "访问这个页面需要先登录。",
        403 => "你没有访问这个页面的权限。",
        404 => "你访问的页面不存在，可能已被移动或删除，请检查地址是否正确。",
        502..=504 => "上游服务暂时不可用，请稍后重试。",
        _ => "服务器处理请求时出错，请稍后重试。",
    }
}

const MAX_CUSTOM_PAGE: usize = 256 << 10;
const PREVIEW_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src data:; base-uri 'none'; form-action 'none'";
const PREVIEW_REFERRER: &str = "no-referrer";
const CUSTOM_PLACEHOLDERS: [&str; 7] = [
    "{code}", "{status}", "{title}", "{detail}", "{host}", "{path}", "{time}",
];
const DROP_ELEMENTS: [(&str, &str); 12] = [
    ("script", "脚本"),
    ("noscript", "noscript 内容"),
    ("iframe", "内嵌框架"),
    ("frame", "内嵌框架"),
    ("frameset", "内嵌框架"),
    ("object", "插件对象"),
    ("embed", "插件对象"),
    ("applet", "插件对象"),
    ("portal", "内嵌框架"),
    ("base", "base 标签"),
    ("math", "MathML 公式"),
    ("template", "template 模板"),
];
const DANGEROUS_SCHEMES: [&str; 7] = [
    "javascript:",
    "vbscript:",
    "livescript:",
    "data:text/html",
    "data:application/xhtml",
    "data:text/xml",
    "data:application/xml",
];
const CSS_DANGER: [&str; 5] = [
    "expression(",
    "behavior:",
    "-moz-binding",
    "javascript:",
    "vbscript:",
];
const URL_ATTRS: [&str; 6] = [
    "src",
    "srcset",
    "poster",
    "background",
    "data",
    "xlink:href",
];

/// Go `webpage.CheckReport`：自定义页面检查报告，提示文字为中文原文，由接口边界翻译。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomPageReport {
    pub size: usize,
    pub page_title: String,
    pub removed: Vec<String>,
    pub warnings: Vec<String>,
    pub placeholders: Vec<String>,
}

#[derive(Default)]
struct PageSanitizer {
    removed: Vec<String>,
    warnings: Vec<String>,
    external: Vec<String>,
    title: String,
    viewport: bool,
    elements: usize,
    text_bytes: usize,
}

impl PageSanitizer {
    fn remove(&mut self, what: &str) {
        if !self.removed.iter().any(|item| item == what) {
            self.removed.push(what.to_owned());
        }
    }

    fn warn(&mut self, what: &str) {
        if !self.warnings.iter().any(|item| item == what) {
            self.warnings.push(what.to_owned());
        }
    }

    fn add_external(&mut self, url: &str) {
        if self.external.len() < 5 && !self.external.iter().any(|item| item == url) {
            self.external.push(url.to_owned());
        }
    }
}

fn compact(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        if character <= ' ' || character == '\u{7f}' {
            continue;
        }
        out.push(character.to_ascii_lowercase());
    }
    out
}

fn loads_resource(value: &str) -> bool {
    let value = compact(value);
    !value.is_empty() && !value.starts_with("data:") && !value.starts_with('#')
}

fn html_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn clip_shown(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn normalize_css(css: &str) -> String {
    let chars: Vec<char> = css.chars().collect();
    let mut out = String::with_capacity(css.len());
    let mut index = 0;
    while index < chars.len() {
        if chars[index] == '/' && index + 1 < chars.len() && chars[index + 1] == '*' {
            index += 2;
            while index + 1 < chars.len() && !(chars[index] == '*' && chars[index + 1] == '/') {
                index += 1;
            }
            index = if index + 1 < chars.len() {
                index + 2
            } else {
                chars.len()
            };
        } else if chars[index] == '\\' {
            index += 1;
            let start = index;
            let mut hex = String::new();
            while index < chars.len() && index < start + 6 && chars[index].is_ascii_hexdigit() {
                hex.push(chars[index]);
                index += 1;
            }
            if !hex.is_empty() {
                if index < chars.len()
                    && matches!(chars[index], ' ' | '\t' | '\r' | '\n' | '\u{000c}')
                {
                    index += 1;
                }
                match u32::from_str_radix(&hex, 16) {
                    Ok(value) if value == 0 || value > 0x10ffff => out.push('\u{fffd}'),
                    Ok(value) => out.push(char::from_u32(value).unwrap_or('\u{fffd}')),
                    Err(_) => out.push_str(&hex),
                }
            } else if index < chars.len() {
                out.push(chars[index]);
                index += 1;
            }
        } else {
            out.push(chars[index]);
            index += 1;
        }
    }
    out
}

fn scan_css(sanitizer: &mut PageSanitizer, css: &str) -> bool {
    let compacted = compact(css);
    let normalized = compact(&normalize_css(css));
    if CSS_DANGER
        .iter()
        .any(|danger| compacted.contains(danger) || normalized.contains(danger))
    {
        return false;
    }
    for marker in ["url(", "@import"] {
        let mut from = 0;
        while let Some(offset) = compacted[from..].find(marker) {
            let rest_start = from + offset + marker.len();
            let rest = &compacted[rest_start..];
            let trimmed = rest.trim_start_matches(['"', '\'']);
            if marker == "@import" && trimmed.starts_with("url(") {
                from = rest_start;
                continue;
            }
            if loads_resource(trimmed) {
                let end = trimmed.find(['"', '\'', ')']).unwrap_or(120).min(120);
                sanitizer.add_external(&trimmed[..end]);
            }
            from = rest_start;
        }
    }
    true
}

fn is_srcset_descriptor(value: &str) -> bool {
    let Some(last) = value.chars().last() else {
        return false;
    };
    if last != 'w' && last != 'x' {
        return false;
    }
    let head = &value[..value.len() - last.len_utf8()];
    !head.is_empty() && head.parse::<f64>().is_ok()
}

fn parse_tag_name(value: &str) -> String {
    let mut name = String::new();
    for character in value.chars() {
        if character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | ':' | '{' | '}') {
            name.push(character);
        } else {
            break;
        }
    }
    name
}

fn find_tag_end(source: &str, start: usize) -> Option<usize> {
    let mut quote = None;
    for (offset, character) in source[start..].char_indices() {
        if let Some(mark) = quote {
            if character == mark {
                quote = None;
            }
        } else if character == '"' || character == '\'' {
            quote = Some(character);
        } else if character == '>' {
            return Some(start + offset + 1);
        }
    }
    None
}

fn find_element_close(source: &str, from: usize, name: &str) -> Option<usize> {
    let mut index = from;
    let mut depth = 1usize;
    while index < source.len() {
        let offset = source[index..].find('<')?;
        let open = index + offset;
        let end = find_tag_end(source, open)?;
        let tag = &source[open + 1..end - 1];
        let closing = tag.trim_start().starts_with('/');
        let raw = if closing { &tag[1..] } else { tag };
        if parse_tag_name(raw).eq_ignore_ascii_case(name) {
            if closing {
                depth -= 1;
                if depth == 0 {
                    return Some(end);
                }
            } else if !tag.trim_end().ends_with('/') {
                depth += 1;
            }
        }
        index = end;
    }
    None
}

fn parse_attrs(source: &str) -> Vec<(String, String)> {
    let bytes = source.as_bytes();
    let mut attrs = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        while index < bytes.len() && (bytes[index].is_ascii_whitespace() || bytes[index] == b'/') {
            index += 1;
        }
        if index >= bytes.len() || bytes[index] == b'>' {
            break;
        }
        let start = index;
        while index < bytes.len()
            && !bytes[index].is_ascii_whitespace()
            && !matches!(bytes[index], b'=' | b'>' | b'/')
        {
            index += 1;
        }
        if start == index {
            index += 1;
            continue;
        }
        let key = source[start..index].to_ascii_lowercase();
        let mut value = String::new();
        let mut cursor = index;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor < bytes.len() && bytes[cursor] == b'=' {
            cursor += 1;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && matches!(bytes[cursor], b'"' | b'\'') {
                let quote = bytes[cursor];
                cursor += 1;
                let value_start = cursor;
                while cursor < bytes.len() && bytes[cursor] != quote {
                    cursor += 1;
                }
                value = html_unescape(&source[value_start..cursor.min(bytes.len())]);
                if cursor < bytes.len() {
                    cursor += 1;
                }
            } else {
                let value_start = cursor;
                while cursor < bytes.len()
                    && !bytes[cursor].is_ascii_whitespace()
                    && bytes[cursor] != b'>'
                {
                    cursor += 1;
                }
                value = html_unescape(&source[value_start..cursor]);
            }
            index = cursor;
        }
        attrs.push((key, value));
    }
    attrs
}

fn rebuild_tag(name: &str, attrs: Vec<(String, String)>, self_close: bool) -> String {
    let mut out = format!("<{name}");
    for (key, value) in attrs {
        out.push(' ');
        out.push_str(&key);
        out.push_str("=\"");
        out.push_str(&html_escape(&value));
        out.push('"');
    }
    if self_close {
        out.push_str(" /");
    }
    out.push('>');
    out
}

fn strip_visitor_placeholders(value: &str) -> String {
    value.replace("{host}", "").replace("{path}", "")
}

fn clean_attrs(
    sanitizer: &mut PageSanitizer,
    attrs: Vec<(String, String)>,
    tag_name: &str,
) -> Vec<(String, String)> {
    let mut kept = Vec::new();
    for (key, value) in attrs {
        if key.contains(['{', '}']) {
            sanitizer.remove("写在标签或属性名位置的占位符");
            continue;
        }
        if key.starts_with("on") {
            sanitizer.remove("事件处理属性（onclick 等）");
            continue;
        }
        if matches!(key.as_str(), "srcdoc" | "formaction" | "action") {
            sanitizer.remove("可执行或提交数据的属性");
            continue;
        }
        let value = if key == "style" {
            if !scan_css(sanitizer, &value) {
                sanitizer.remove("含有危险写法的样式");
                continue;
            }
            let stripped = strip_visitor_placeholders(&value);
            if stripped != value {
                sanitizer.remove("样式中的 {host}、{path} 占位符");
            }
            stripped
        } else {
            value
        };
        let compacted = compact(&value);
        if DANGEROUS_SCHEMES
            .iter()
            .any(|scheme| compacted.contains(scheme))
        {
            sanitizer.remove("javascript: 等脚本链接");
            continue;
        }
        if key == "srcset" {
            for field in value.split_whitespace() {
                let field = field.trim_end_matches(',');
                if !is_srcset_descriptor(field) && loads_resource(field) {
                    sanitizer.add_external(field);
                }
            }
        } else if (URL_ATTRS.contains(&key.as_str())
            || (key == "href" && !matches!(tag_name, "a" | "area")))
            && loads_resource(&value)
        {
            sanitizer.add_external(value.trim());
        }
        kept.push((key, value));
    }
    kept
}

fn drop_label(name: &str) -> Option<&'static str> {
    DROP_ELEMENTS
        .iter()
        .find(|(element, _)| *element == name)
        .map(|(_, label)| *label)
}

fn attr_value<'a>(attrs: &'a [(String, String)], key: &str) -> &'a str {
    attrs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
        .unwrap_or("")
}

/// Go `webpage.SanitizeCustom` 的 std-only 等价实现：返回清理后的完整页面与检查报告。
pub fn sanitize_custom_page(source: &[u8]) -> Result<(String, CustomPageReport), String> {
    let source = source.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(source);
    if source.iter().all(|byte| byte.is_ascii_whitespace()) {
        return Err("页面内容为空".to_owned());
    }
    if source.len() > MAX_CUSTOM_PAGE {
        return Err(format!("页面不能超过 {} KB", MAX_CUSTOM_PAGE >> 10));
    }
    if source.contains(&0) {
        return Err("页面含有空字符，可能不是文本文件".to_owned());
    }
    let page = std::str::from_utf8(source)
        .map_err(|_| "页面不是 UTF-8 编码，请转换为 UTF-8 后重试".to_owned())?;
    let mut sanitizer = PageSanitizer::default();
    let mut out = String::with_capacity(page.len() + 64);
    let mut has_doctype = false;
    let mut index = 0;
    while index < page.len() {
        if page[index..].starts_with("<!--") {
            index = page[index + 4..]
                .find("-->")
                .map(|offset| index + 4 + offset + 3)
                .unwrap_or(page.len());
            continue;
        }
        if page.as_bytes()[index] == b'<' {
            let end = find_tag_end(page, index).unwrap_or(page.len());
            let tag = &page[index..end];
            let lower = tag.to_ascii_lowercase();
            if lower.starts_with("<!doctype") {
                has_doctype = true;
                out.push_str(tag);
                index = end;
                continue;
            }
            if lower.starts_with("<!") {
                out.push_str(tag);
                index = end;
                continue;
            }
            if let Some(stripped) = lower.strip_prefix("</") {
                let name = parse_tag_name(stripped);
                if name == "form" {
                    sanitizer.remove("表单");
                } else {
                    out.push_str(tag);
                }
                index = end;
                continue;
            }
            let name = parse_tag_name(lower.strip_prefix('<').unwrap_or(&lower));
            if name.is_empty() {
                out.push('<');
                index += 1;
                continue;
            }
            if name.contains(['{', '}']) {
                sanitizer.remove("写在标签或属性名位置的占位符");
                index = find_element_close(page, end, &name).unwrap_or(end);
                continue;
            }
            if let Some(label) = drop_label(&name) {
                sanitizer.remove(label);
                index = find_element_close(page, end, &name).unwrap_or(end);
                continue;
            }
            let self_close = tag.trim_end().ends_with("/>");
            let attrs_start = index + 1 + name.len();
            let attrs = parse_attrs(&page[attrs_start..end.saturating_sub(1)]);
            match name.as_str() {
                "meta" => {
                    let mut remove = false;
                    for (key, value) in &attrs {
                        if key == "http-equiv" && !value.trim().is_empty() {
                            sanitizer.remove("meta http-equiv（自动跳转等）");
                            remove = true;
                        }
                        if key == "charset"
                            && !value.trim().is_empty()
                            && !matches!(
                                value.trim().to_ascii_lowercase().as_str(),
                                "utf-8" | "utf8"
                            )
                        {
                            sanitizer.warn("页面声明的编码不是 UTF-8，已按 UTF-8 输出");
                            remove = true;
                        }
                        if key == "name" && value.eq_ignore_ascii_case("viewport") {
                            sanitizer.viewport = true;
                        }
                    }
                    if remove {
                        index = end;
                        continue;
                    }
                }
                "link" => {
                    let rel = attr_value(&attrs, "rel").to_ascii_lowercase();
                    let href = attr_value(&attrs, "href");
                    if !(rel.contains("icon") && compact(href).starts_with("data:image/")) {
                        if rel.contains("stylesheet") {
                            if !href.is_empty() {
                                sanitizer.add_external(href);
                            }
                            sanitizer.warn("外部样式表不会加载，请把样式写进 <style> 标签");
                        } else {
                            sanitizer.remove("link 标签（预加载、外部资源引用等）");
                        }
                        index = end;
                        continue;
                    }
                }
                "form" => {
                    sanitizer.remove("表单");
                    index = end;
                    continue;
                }
                "style" => {
                    let close_start = page[end..]
                        .to_ascii_lowercase()
                        .find("</style")
                        .map(|offset| end + offset)
                        .unwrap_or(page.len());
                    let close_end = find_element_close(page, end, "style").unwrap_or(page.len());
                    let css = &page[end..close_start];
                    if !scan_css(&mut sanitizer, css) {
                        sanitizer.remove("含有危险写法的样式");
                        index = close_end;
                        continue;
                    }
                    let css = strip_visitor_placeholders(css);
                    if !matches!(name.as_str(), "html" | "head" | "body") {
                        sanitizer.elements += 1;
                    }
                    let attrs = clean_attrs(&mut sanitizer, attrs, &name);
                    out.push_str(&rebuild_tag(&name, attrs, self_close));
                    out.push_str(&css);
                    out.push_str("</style>");
                    index = close_end;
                    continue;
                }
                "title" => {
                    let close_start = page[end..]
                        .to_ascii_lowercase()
                        .find("</title")
                        .map(|offset| end + offset)
                        .unwrap_or(page.len());
                    if sanitizer.title.is_empty() {
                        sanitizer.title = clip_shown(page[end..close_start].trim(), 200);
                    }
                }
                _ => {}
            }
            let attrs = clean_attrs(&mut sanitizer, attrs, &name);
            if !matches!(name.as_str(), "html" | "head" | "body") {
                sanitizer.elements += 1;
            }
            out.push_str(&rebuild_tag(&name, attrs, self_close));
            index = end;
            continue;
        }
        let character = page[index..].chars().next().expect("非空页面");
        if !character.is_whitespace() {
            sanitizer.text_bytes += character.len_utf8();
        }
        out.push(character);
        index += character.len_utf8();
    }
    if sanitizer.elements == 0 {
        return Err("内容不是 HTML 页面".to_owned());
    }
    if sanitizer.elements + sanitizer.text_bytes == 0 {
        return Err("页面没有可显示的内容".to_owned());
    }
    let normalized = if out.to_ascii_lowercase().contains("<html") {
        if has_doctype {
            out
        } else {
            format!("<!DOCTYPE html>{out}")
        }
    } else {
        format!("<!DOCTYPE html><html><head></head><body>{out}</body></html>")
    };
    if !normalized.to_ascii_lowercase().contains("<head") {
        let lower = normalized.to_ascii_lowercase();
        let html_end = lower
            .find("<html")
            .and_then(|start| lower[start..].find('>').map(|offset| start + offset + 1));
        if let Some(position) = html_end {
            let mut wrapped = normalized;
            wrapped.insert_str(position, "<head></head>");
            return finalize_custom_page(wrapped, sanitizer);
        }
    }
    finalize_custom_page(normalized, sanitizer)
}

fn finalize_custom_page(
    page: String,
    mut sanitizer: PageSanitizer,
) -> Result<(String, CustomPageReport), String> {
    if !sanitizer.viewport {
        sanitizer.warn("页面没有设置 viewport，在手机上可能显示得很小");
    }
    if !sanitizer.external.is_empty() {
        sanitizer.warn(&format!(
            "页面引用的图片、字体、样式表等资源不会加载，请改为 data: 内嵌: {}",
            sanitizer.external.join(", ")
        ));
    }
    let placeholders = CUSTOM_PLACEHOLDERS
        .iter()
        .filter(|placeholder| page.contains(**placeholder))
        .map(|placeholder| (*placeholder).to_owned())
        .collect::<Vec<_>>();
    if placeholders.is_empty() {
        sanitizer.warn("页面没有使用占位符，所有状态码都会显示相同的内容");
    }
    let report = CustomPageReport {
        size: page.len(),
        page_title: clip_shown(&sanitizer.title, 200),
        removed: sanitizer.removed,
        warnings: sanitizer.warnings,
        placeholders,
    };
    Ok((page, report))
}

fn html_ext(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            extension.eq_ignore_ascii_case("html") || extension.eq_ignore_ascii_case("htm")
        })
}

/// Go `readErrorPageFile` 的离线等价实现：只接受绝对 HTML 文件并检查其实际路径。
pub fn read_custom_page_file(path: &str) -> Result<(String, CustomPageReport), String> {
    if path.is_empty() {
        return Err("请填写页面文件路径".to_owned());
    }
    let source = std::path::Path::new(path);
    if !source.is_absolute() {
        return Err("页面文件路径需为绝对路径".to_owned());
    }
    if !html_ext(source) {
        return Err("页面文件的扩展名需为 .html 或 .htm".to_owned());
    }
    let real = std::fs::canonicalize(source).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            format!("页面文件 {path} 不存在")
        } else {
            format!("无法访问页面文件: {error}")
        }
    })?;
    if !html_ext(&real) {
        return Err("页面文件是指向非 HTML 文件的符号链接".to_owned());
    }
    let before =
        std::fs::symlink_metadata(&real).map_err(|error| format!("无法读取页面文件: {error}"))?;
    if !before.file_type().is_file() {
        return Err("页面文件不是普通文件".to_owned());
    }
    let data = std::fs::read(&real).map_err(|error| format!("无法读取页面文件: {error}"))?;
    let after = std::fs::metadata(&real).map_err(|error| format!("无法读取页面文件: {error}"))?;
    if !after.is_file() || after.len() != before.len() {
        return Err("页面文件在读取时发生了变化，请重试".to_owned());
    }
    sanitize_custom_page(&data)
}

pub(crate) fn sample_problem(code: u16, lang: gately_i18n::Lang) -> (String, String) {
    let (title, detail) = if code == 502 {
        (
            "无法连接到后端服务",
            "站点的后端服务没有响应，可能未启动或网络不可达。请稍后重试。",
        )
    } else {
        match code {
            400 => ("请求无效", "服务器无法处理这个请求，请检查地址是否正确。"),
            401 => ("需要登录", "访问这个页面需要先登录。"),
            403 => ("禁止访问", "你没有访问这个页面的权限。"),
            404 => (
                "页面不存在",
                "你访问的页面不存在，可能已被移动或删除，请检查地址是否正确。",
            ),
            405 => ("不支持的请求方式", "这个页面不支持当前的请求方式。"),
            408 => ("请求超时", "请求没有在规定时间内完成，请重试。"),
            429 => ("请求过于频繁", "请求次数太多，请稍后再试。"),
            500 => ("服务器内部错误", "站点的后端服务出现了错误，请稍后重试。"),
            501 => ("功能未实现", "站点暂不支持这个请求。"),
            503 => ("服务暂时不可用", "站点正在维护或负载过高，请稍后重试。"),
            504 => ("网关超时", "站点的后端服务响应超时，请稍后重试。"),
            505..=599 => ("服务器错误", "站点的后端服务出现了错误，请稍后重试。"),
            _ => ("请求未能完成", "请求没有成功，请检查访问地址后重试。"),
        }
    };
    (gately_i18n::tr(lang, title), gately_i18n::tr(lang, detail))
}

pub(crate) fn insert_preview_meta(page: &str) -> String {
    let lower = page.to_ascii_lowercase();
    let Some(head) = lower.find("<head") else {
        return page.to_owned();
    };
    let Some(offset) = page[head..].find('>') else {
        return page.to_owned();
    };
    let insert = head + offset + 1;
    format!(
        "{}<meta http-equiv=\"Content-Security-Policy\" content=\"{}\"><meta name=\"referrer\" content=\"{}\">{}",
        &page[..insert],
        PREVIEW_CSP,
        PREVIEW_REFERRER,
        &page[insert..]
    )
}

/// Go `RenderCustom` + `ForPreview`：把示例错误填入页面并插入预览安全 meta。
pub fn render_error_preview(page: &str, code: u16, accept_language: &str) -> String {
    let lang = gately_i18n::request_lang(accept_language);
    let (title, detail) = sample_problem(code, lang);
    let replacements = [
        ("{code}", code.to_string()),
        ("{status}", status_text(code).to_owned()),
        ("{title}", html_escape(&title)),
        ("{detail}", html_escape(&detail)),
        ("{host}", html_escape("www.example.com")),
        ("{path}", html_escape("/missing/page")),
        ("{time}", format!("{} UTC", utc_stamp())),
    ];
    let mut rendered = page.to_owned();
    for (key, value) in replacements {
        rendered = rendered.replace(key, &value);
    }
    insert_preview_meta(&rendered)
}

/// 渲染错误页：自定义页面按 Go `RenderCustom` 的占位符替换，否则输出默认 HTML。
pub fn render_error_page(site: &Site, status: u16, host: &str, path: &str) -> Vec<u8> {
    let title = match status {
        403 => "禁止访问",
        404 => "页面不存在",
        502..=504 => "服务不可用",
        _ => "请求出错",
    };
    if site.error_page.style.eq_ignore_ascii_case("custom") && !site.error_page.page.is_empty() {
        let replacements = [
            ("{code}", status.to_string()),
            ("{status}", status_text(status).to_owned()),
            ("{title}", html_escape(title)),
            ("{detail}", html_escape(error_detail(status))),
            ("{host}", html_escape(host)),
            ("{path}", html_escape(path)),
            ("{time}", utc_stamp()),
        ];
        let mut page = site.error_page.page.clone();
        for (key, value) in replacements {
            page = page.replace(key, &value);
        }
        return page.into_bytes();
    }
    format!(
        "<!doctype html><html lang=\"zh\"><head><meta charset=\"utf-8\"><title>{status} {status_text}</title></head>\
<body><h1>{status} {status_text}</h1><p>{detail}</p><p>{host}{path}</p></body></html>",
        status_text = status_text(status),
        detail = html_escape(error_detail(status)),
        host = html_escape(host),
        path = html_escape(path),
    )
    .into_bytes()
}

/// 响应后处理：先应用站点响应头变量，再按错误页配置替换浏览器页面请求。
#[allow(clippy::too_many_arguments)]
pub fn apply_response_policy(
    headers: &mut Vec<(String, String)>,
    body: &mut Vec<u8>,
    status: u16,
    site: &Site,
    request_headers: &[(String, String)],
    host: &str,
    path: &str,
    client_ip: &str,
) {
    apply_header_lines(headers, &site.response_headers, site, host, path, client_ip);
    if !site.error_page.intercept || !wants_html(request_headers) {
        return;
    }
    let intercepted =
        parse_error_codes(&site.error_page.codes).is_ok_and(|(codes, _)| codes.contains(&status));
    if !intercepted {
        return;
    }
    headers.retain(|(name, _)| {
        !matches!(
            name.to_ascii_lowercase().as_str(),
            "content-encoding"
                | "content-range"
                | "content-disposition"
                | "content-language"
                | "content-location"
                | "etag"
                | "last-modified"
                | "accept-ranges"
                | "expires"
                | "trailer"
                | "transfer-encoding"
                | "content-length"
        )
    });
    *body = render_error_page(site, status, host, path);
    set_header(headers, "content-type", "text/html; charset=utf-8".into());
    set_header(headers, "cache-control", "no-store".into());
    set_header(headers, "x-content-type-options", "nosniff".into());
    set_header(
        headers,
        "content-security-policy",
        "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'".into(),
    );
    set_header(headers, "content-length", body.len().to_string());
}

/// Go `rateRing` / `recentIPs` 的移植，供站点、后端、监听动作与拓扑汇总共用。
pub mod rate_metrics {

    use serde::Serialize;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::Mutex;

    /// Go `rateSlots`：60 个完整秒、当前秒与余量。
    pub(crate) const RATE_SLOTS: usize = 64;
    /// Go `rateSeriesSeconds`：曲线返回 60 个完整秒。
    pub(crate) const RATE_SERIES_SECONDS: usize = 60;
    /// Go `rateAvgWindow`：默认均值窗口，接口可用 `window` 覆盖。
    pub(crate) const RATE_AVG_WINDOW: usize = 10;
    /// Go `recentWindow` / `recentCap`：近期地址窗口与每节点容量。
    pub(crate) const RECENT_WINDOW: i64 = 60;
    pub(crate) const RECENT_CAP: usize = 1024;

    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    struct RateBucket {
        sec: i64,
        req: i64,
        bytes: i64,
        up: i64,
    }

    /// Go `Rate`：`qps`/`bps`/`upBps` 为窗口均值，`qps60` 固定取 60 秒。
    #[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Rate {
        pub qps: f64,
        pub bps: f64,
        pub up_bps: f64,
        pub qps60: f64,
    }

    impl Rate {
        /// Go `Rate.addRate`：逐字段累加，用于监听器与实例汇总。
        pub fn add_rate(&mut self, other: Rate) {
            self.qps += other.qps;
            self.bps += other.bps;
            self.up_bps += other.up_bps;
            self.qps60 += other.qps60;
        }
    }

    /// Go `RatePoint`：`t` 为 Unix 秒，`bytes` 为下行，`up` 为上行。
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
    pub struct RatePoint {
        #[serde(rename = "t")]
        pub time: i64,
        pub requests: i64,
        pub bytes: i64,
        pub up: i64,
    }

    /// Go `addSeries`：同一时刻的曲线按位置累加；首条曲线为空时直接复制。
    pub fn add_series(base: &mut Option<Vec<RatePoint>>, extra: Vec<RatePoint>) {
        match base {
            Some(points) => {
                for (dst, src) in points.iter_mut().zip(extra) {
                    dst.requests += src.requests;
                    dst.bytes += src.bytes;
                    dst.up += src.up;
                }
            }
            None => *base = Some(extra),
        }
    }

    /// Go `rateRing`：64 个槽位按秒号复用，零值可用。
    #[derive(Debug)]
    pub struct RateRing {
        mu: Mutex<[RateBucket; RATE_SLOTS]>,
    }

    impl Default for RateRing {
        fn default() -> Self {
            Self {
                mu: Mutex::new(std::array::from_fn(|_| RateBucket::default())),
            }
        }
    }

    impl RateRing {
        pub fn new() -> Self {
            Self::default()
        }

        fn slot(buckets: &mut [RateBucket; RATE_SLOTS], sec: i64) -> &mut RateBucket {
            let index = sec.rem_euclid(RATE_SLOTS as i64) as usize;
            if buckets[index].sec != sec {
                buckets[index] = RateBucket {
                    sec,
                    ..RateBucket::default()
                };
            }
            &mut buckets[index]
        }

        /// 在 `sec` 秒登记 `req` 个请求与 `bytes` 个下行字节；`sec <= 0` 忽略。
        pub fn add(&self, sec: i64, req: i64, bytes: i64) {
            if sec <= 0 {
                return;
            }
            let mut buckets = self.mu.lock().unwrap_or_else(|error| error.into_inner());
            let bucket = Self::slot(&mut buckets, sec);
            bucket.req += req;
            bucket.bytes += bytes;
        }

        /// 在 `sec` 秒登记 `n` 个上行字节；`sec <= 0` 忽略。
        pub fn add_up(&self, sec: i64, n: i64) {
            if sec <= 0 {
                return;
            }
            let mut buckets = self.mu.lock().unwrap_or_else(|error| error.into_inner());
            Self::slot(&mut buckets, sec).up += n;
        }

        /// `now` 之前 `n` 个完整秒的曲线，不含当前秒，时间正序，缺失秒为 0。
        pub fn series(&self, now: i64, n: usize) -> Vec<RatePoint> {
            let n = n.min(RATE_SLOTS - 1);
            let buckets = self.mu.lock().unwrap_or_else(|error| error.into_inner());
            (1..=n)
                .rev()
                .map(|i| {
                    let sec = now - i as i64;
                    let bucket = &buckets[sec.rem_euclid(RATE_SLOTS as i64) as usize];
                    let live = bucket.sec == sec;
                    RatePoint {
                        time: sec,
                        requests: if live { bucket.req } else { 0 },
                        bytes: if live { bucket.bytes } else { 0 },
                        up: if live { bucket.up } else { 0 },
                    }
                })
                .collect()
        }

        /// `now` 之前 `n` 个完整秒的请求数、下行与上行字节之和。
        pub fn sum(&self, now: i64, n: usize) -> (i64, i64, i64) {
            let n = n.min(RATE_SLOTS - 1);
            let buckets = self.mu.lock().unwrap_or_else(|error| error.into_inner());
            let mut req = 0;
            let mut bytes = 0;
            let mut up = 0;
            for i in 1..=n {
                let sec = now - i as i64;
                let bucket = &buckets[sec.rem_euclid(RATE_SLOTS as i64) as usize];
                if bucket.sec == sec {
                    req += bucket.req;
                    bytes += bucket.bytes;
                    up += bucket.up;
                }
            }
            (req, bytes, up)
        }

        /// 速率快照；调用方保证 `window` 在 `1..=60` 内。
        pub fn rate(&self, now: i64, window: usize) -> Rate {
            let (req, bytes, up) = self.sum(now, window);
            let (req60, _, _) = self.sum(now, RATE_SERIES_SECONDS);
            let divisor = window.max(1) as f64;
            Rate {
                qps: req as f64 / divisor,
                bps: bytes as f64 / divisor,
                up_bps: up as f64 / divisor,
                qps60: req60 as f64 / RATE_SERIES_SECONDS as f64,
            }
        }
    }

    #[derive(Debug, Default)]
    pub(crate) struct RecentIpsState {
        pub(crate) addresses: HashMap<IpAddr, i64>,
        pub(crate) last_sweep: i64,
    }

    /// Go `recentIPs`：最近 60 秒内的活动地址，单节点最多 1024 项。
    #[derive(Debug)]
    pub struct RecentIps {
        pub(crate) mu: Mutex<RecentIpsState>,
        pub(crate) overflow: AtomicI64,
    }

    impl Default for RecentIps {
        fn default() -> Self {
            Self {
                mu: Mutex::new(RecentIpsState::default()),
                overflow: AtomicI64::new(0),
            }
        }
    }

    impl RecentIps {
        pub fn new() -> Self {
            Self::default()
        }

        /// 在 `sec` 秒记录地址出现；IPv4-mapped 地址按 Go 的 `Unmap` 归一。
        pub fn touch(&self, addr: IpAddr, sec: i64) {
            let addr = crate::unmap_ip(addr);
            let mut state = self.mu.lock().unwrap_or_else(|error| error.into_inner());
            if state.addresses.contains_key(&addr) || state.addresses.len() < RECENT_CAP {
                state.addresses.insert(addr, sec);
                return;
            }
            if state.last_sweep != sec {
                state.last_sweep = sec;
                state
                    .addresses
                    .retain(|_, last| *last > sec - RECENT_WINDOW);
                if state.addresses.len() < RECENT_CAP {
                    state.addresses.insert(addr, sec);
                    return;
                }
            }
            self.overflow.store(sec, Ordering::Relaxed);
        }

        /// 遍历窗口内地址并删除过期项，返回窗口内是否发生过容量溢出。
        pub fn each<F: FnMut(IpAddr, i64)>(&self, now: i64, mut visit: F) -> bool {
            let mut state = self.mu.lock().unwrap_or_else(|error| error.into_inner());
            state.addresses.retain(|addr, last| {
                if *last <= now - RECENT_WINDOW {
                    return false;
                }
                visit(*addr, *last);
                true
            });
            self.overflow.load(Ordering::Relaxed) > now - RECENT_WINDOW
        }
    }
}

#[cfg(test)]
mod tests {
    use super::rate_metrics::*;
    use super::*;
    use std::net::Ipv4Addr;

    fn listener(sites: Vec<Site>) -> Listener {
        Listener {
            key: "l".into(),
            port: 80,
            sites,
            ..Listener::default()
        }
    }

    #[test]
    fn rfc3339_round_trip_and_offsets() {
        let seconds = 1_800_000_000;
        let text = format_rfc3339_secs(seconds);
        assert_eq!(parse_rfc3339_secs(&text), Some(seconds));
        assert_eq!(
            parse_rfc3339_secs("2026-01-01T00:00:00Z"),
            Some(1_767_225_600)
        );
        assert_eq!(
            parse_rfc3339_secs("2026-01-01T08:00:00+08:00"),
            Some(1_767_225_600)
        );
        assert_eq!(parse_rfc3339_secs("not-a-time"), None);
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
        let spec = parse_upstream("http://user:pass@127.0.0.1:8080 weight=3 backup").unwrap();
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
    fn rate_points_record_explicit_seconds_and_directions() {
        let sec = 1_700_000_000;
        let pool = UpstreamPool::new(&["http://a:80".into()], "").unwrap();
        pool.record_down(0, sec, 3);
        pool.record_up(0, sec, 5);
        pool.record_rate(0, sec, 7, 11);
        let upstream = pool.rate(0, sec + 1, 1);
        assert_eq!(upstream.bps, 10.0);
        assert_eq!(upstream.up_bps, 16.0);
        assert_eq!(
            pool.series(0, sec + 1, 2).last(),
            Some(&RatePoint {
                time: sec,
                requests: 0,
                bytes: 10,
                up: 16,
            })
        );

        let stats = TrafficStats::default();
        let visitor: IpAddr = "192.0.2.7".parse().unwrap();
        stats.note_request(visitor, sec, 4);
        stats.note_down(sec, 6);
        let site = stats.rate(sec + 1, 1);
        assert_eq!(site.qps, 1.0);
        assert_eq!(site.bps, 6.0);
        assert_eq!(site.up_bps, 4.0);
    }

    #[test]
    fn conn_snapshot_exposes_go_fields_and_filters_by_address() {
        let stats = TrafficStats::default();
        let (first, _) = stats.begin_conn(
            ConnMeta {
                ip: "192.0.2.1".parse().unwrap(),
                port: 1111,
                peer: Some("198.51.100.1".parse().unwrap()),
                method: "GET".into(),
                host: "app.test".into(),
                path: "/a".into(),
                incoming: 5,
                ..ConnMeta::default()
            },
            7,
        );
        let (second, _) = stats.begin_conn(
            ConnMeta {
                ip: "203.0.113.9".parse().unwrap(),
                port: 2222,
                method: "POST".into(),
                host: "app.test".into(),
                path: "/b".into(),
                incoming: 3,
                ..ConnMeta::default()
            },
            7,
        );
        stats.note_conn_down(first, 7);
        let view = stats.connections_snapshot("");
        assert_eq!((view.total, view.matched, view.active.len()), (2, 2, 2));
        assert_eq!(view.active[0].id, first.to_string());
        assert_eq!(view.active[0].ip, "192.0.2.1");
        assert_eq!(view.active[0].port, 1111);
        assert_eq!(view.active[0].peer.as_deref(), Some("198.51.100.1"));
        assert_eq!(view.active[0].proto, "HTTP/1.1");
        assert_eq!(view.active[0].method, "GET");
        assert_eq!(view.active[0].host, "app.test");
        assert_eq!(view.active[0].path, "/a");
        assert_eq!((view.active[0].up, view.active[0].down), (5, 7));
        assert!(view.active[0].end.is_none());
        assert!(view.active[0].result.is_none());
        let json = serde_json::to_value(&view.active[0]).unwrap();
        assert!(json.get("websocket").is_none());
        assert!(json.get("end").is_none());

        let filtered = stats.connections_snapshot("198.51.100");
        assert_eq!((filtered.total, filtered.matched), (2, 1));
        assert_eq!(filtered.active[0].ip, "192.0.2.1");
        assert_eq!(stats.connections_snapshot("APP").matched, 0);
        assert!(second > first);
    }

    #[test]
    fn conn_snapshot_caps_active_at_five_hundred() {
        let stats = TrafficStats::default();
        for index in 0..501 {
            stats.begin_conn(
                ConnMeta {
                    ip: format!("192.0.2.{}", index % 250).parse().unwrap(),
                    ..ConnMeta::default()
                },
                1,
            );
        }
        let view = stats.connections_snapshot("");
        assert_eq!((view.total, view.matched), (501, 501));
        assert_eq!(view.active.len(), 500);
    }

    #[test]
    fn conn_history_records_long_and_killed_requests() {
        let stats = TrafficStats::default();
        let (short, _) = stats.begin_conn(ConnMeta::default(), 1);
        stats.end_request(short);
        assert!(stats.connections_snapshot("").history.is_empty());

        let (long, _) = stats.begin_conn(ConnMeta::default(), 1);
        std::thread::sleep(Duration::from_millis(1100));
        stats.end_request(long);
        let (killed, _) = stats.begin_conn(ConnMeta::default(), 1);
        assert!(stats.close_request(killed));
        stats.end_request(killed);
        let view = stats.connections_snapshot("");
        assert_eq!(view.history.len(), 2);
        assert_eq!(view.history[0].result.as_deref(), Some("closed"));
        assert_eq!(view.history[1].result.as_deref(), Some("done"));
        assert!(view.history[0].end.is_some());
        assert_eq!(view.closed, 1);
    }

    #[test]
    fn conn_close_by_key_matches_ipv6_prefix() {
        let stats = TrafficStats::default();
        let addr: IpAddr = "2001:db8:1234::5".parse().unwrap();
        let (first, _) = stats.begin_conn(
            ConnMeta {
                ip: addr,
                ..ConnMeta::default()
            },
            1,
        );
        let (second, _) = stats.begin_conn(
            ConnMeta {
                ip: "2001:db8:1234::99".parse().unwrap(),
                ..ConnMeta::default()
            },
            1,
        );
        assert!(stats.close_request(first));
        assert_eq!(stats.close_by_key(&conn_limit_key(addr)), 1);
        assert_eq!(stats.connections_snapshot("").closed, 2);
        assert!(second > first);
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
    fn ip_limit_key_matches_go() {
        assert_eq!(ip_limit_key("203.0.113.8"), "203.0.113.8");
        assert_eq!(ip_limit_key("::ffff:192.0.2.9"), "192.0.2.9");
        assert_eq!(ip_limit_key("2001:db8:abcd:1::1"), "2001:db8:abcd:1::");
        assert_eq!(ip_limit_key("not-ip"), "not-ip");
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
        assert_eq!(ring.frame(2, "").unwrap()["n"], 2);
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

    fn header(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    #[test]
    fn resolves_trusted_proxy_chain_and_port() {
        let settings = Settings {
            real_ip_from: vec!["10.0.0.0/8".into()],
            real_ip_headers: vec!["X-Forwarded-For".into()],
            real_port_header: "X-Real-Port".into(),
            ..Settings::default()
        };
        let headers = vec![
            header("X-Forwarded-For", "203.0.113.9, 10.0.0.2, 10.0.0.3"),
            header("X-Real-Port", "60000, 50000"),
            header("X-Forwarded-Proto", "https"),
        ];
        let peer: SocketAddr = "10.0.0.3:1234".parse().unwrap();
        let info = resolve_client(peer, &headers, &settings);
        assert_eq!(info.addr.to_string(), "203.0.113.9");
        assert_eq!(info.port, 50000);
        assert_eq!(info.client, "203.0.113.9:50000");
        assert_eq!(info.client_ap, info.client);
        assert!(info.trusted);
        assert!(info.https);
    }

    #[test]
    fn untrusted_peer_ignores_real_ip_headers() {
        let settings = Settings {
            real_ip_from: vec!["10.0.0.0/8".into()],
            real_ip_headers: vec!["X-Forwarded-For".into()],
            ..Settings::default()
        };
        let headers = vec![header("X-Forwarded-For", "203.0.113.9")];
        let peer: SocketAddr = "203.0.113.1:1234".parse().unwrap();
        let info = resolve_client(peer, &headers, &settings);
        assert_eq!(info.client, "203.0.113.1:1234");
        assert!(!info.trusted);
    }

    #[test]
    fn matches_user_route_with_case_sensitive_site_user() {
        let site = Site {
            user_routes: vec![crate::config::UserRoute {
                users: vec!["alice".into(), "oidc:Bob".into()],
                targets: vec!["http://127.0.0.1:1".into()],
            }],
            user_header: "Remote-User".into(),
            ..Site::default()
        };
        assert_eq!(
            match_user_route(
                &site,
                &[header("remote-user", "alice"), header("X-Ignore", "x")]
            ),
            Some(0)
        );
        assert_eq!(
            match_user_route(&site, &[header("remote-user", "OIDC:bob")]),
            Some(0)
        );
        assert_eq!(
            match_user_route(&site, &[header("remote-user", "ALICE")]),
            None
        );
    }

    #[test]
    fn response_policy_expands_vars_and_replaces_error_page() {
        let mut site = Site {
            response_headers: vec!["X-Tenant: {host}".into(), "X-Missing: {unknown}".into()],
            ..Site::default()
        };
        site.error_page.intercept = true;
        site.error_page.codes = "500-599".into();
        let request_headers = vec![header("Accept", "text/html,application/xhtml+xml")];
        let mut headers = vec![header("Content-Encoding", "gzip")];
        let mut body = b"upstream error".to_vec();
        apply_response_policy(
            &mut headers,
            &mut body,
            502,
            &site,
            &request_headers,
            "app.example.test",
            "/x",
            "203.0.113.9",
        );
        assert!(headers
            .iter()
            .any(|(name, value)| name == "X-Tenant" && value == "app.example.test"));
        assert!(!headers.iter().any(|(name, _)| name == "X-Missing"));
        assert!(!headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-encoding")));
        assert!(String::from_utf8_lossy(&body).contains("502 Bad Gateway"));
    }

    #[test]
    fn error_codes_parse_ranges_and_wildcards() {
        let (codes, normalized) = parse_error_codes("404，500-502;4xx、 5XX").unwrap();
        assert_eq!(normalized, "404, 500-502, 400-499, 500-599");
        assert!(codes.contains(&404));
        assert!(codes.contains(&500));
        assert!(codes.contains(&502));
        assert!(codes.contains(&499));
        assert!(codes.contains(&599));
        assert!(codes.contains(&503));
        let (_, normalized) = parse_error_codes("500-502, 404, 500-502").unwrap();
        assert_eq!(normalized, "500-502, 404");
    }

    #[test]
    fn error_codes_reject_invalid_tokens() {
        for input in ["399", "600", "599-500", "abc", "6xx", "404-abc"] {
            assert!(parse_error_codes(input).is_err(), "意外接受 {input:?}");
        }
        let many = "404,".repeat(51);
        assert!(parse_error_codes(&many).is_err());
        let error = parse_error_codes("404；abc").unwrap_err();
        assert!(error.contains("状态码 \"abc\" 无效"), "{error}");
    }

    #[test]
    fn rate_ring_matches_go_series_and_windows() {
        let ring = RateRing::new();
        let now = 1_000_000;
        ring.add(now, 5, 500);
        ring.add(now - 1, 3, 300);
        ring.add(now - 1, 1, 100);
        ring.add(now - 10, 6, 600);
        ring.add(now - 11, 7, 700);
        ring.add(now - 60, 2, 0);
        ring.add(now - 61, 100, 0);
        ring.add(0, 100, 100);

        let series = ring.series(now, RATE_SERIES_SECONDS);
        assert_eq!(series.len(), 60);
        assert_eq!(series[0].time, now - 60);
        assert_eq!(series[59].time, now - 1);
        assert_eq!(series[59].requests, 4);
        assert_eq!(series[59].bytes, 400);
        assert_eq!(series[0].requests, 2);
        assert_eq!(series[30].requests, 0);

        let rate = ring.rate(now, RATE_AVG_WINDOW);
        assert!((rate.qps - 1.0).abs() < 1e-9);
        assert!((rate.bps - 100.0).abs() < 1e-9);
        assert!((rate.qps60 - 19.0 / 60.0).abs() < 1e-9);

        ring.add(now - 1 + RATE_SLOTS as i64, 1, 0);
        let reused = ring.series(now + RATE_SLOTS as i64, 1);
        assert_eq!(reused.len(), 1);
        assert_eq!(reused[0].requests, 1);
        assert_eq!(ring.series(now, 1_000).len(), RATE_SLOTS - 1);
    }

    #[test]
    fn rate_ring_tracks_up_bytes_and_aggregates() {
        let ring = RateRing::new();
        let now = 1_000_000;
        ring.add(now - 1, 2, 1000);
        ring.add_up(now - 1, 300);
        ring.add_up(now - 4, 200);
        ring.add_up(now, 999);
        ring.add_up(0, 999);

        let one = ring.rate(now, 1);
        assert!((one.qps - 2.0).abs() < 1e-9);
        assert!((one.bps - 1000.0).abs() < 1e-9);
        assert!((one.up_bps - 300.0).abs() < 1e-9);
        let five = ring.rate(now, 5);
        assert!((five.qps - 0.4).abs() < 1e-9);
        assert!((five.bps - 200.0).abs() < 1e-9);
        assert!((five.up_bps - 100.0).abs() < 1e-9);

        let series = ring.series(now, 4);
        assert_eq!(series.len(), 4);
        assert_eq!(series[3].up, 300);
        assert_eq!(series[0].up, 200);
        assert_eq!(series[3].bytes, 1000);

        ring.add(now - 1 + RATE_SLOTS as i64, 1, 0);
        let reused = ring.series(now + RATE_SLOTS as i64, 1);
        assert_eq!(reused[0].up, 0);

        let mut sum = Rate::default();
        sum.add_rate(five);
        sum.add_rate(five);
        assert!((sum.up_bps - 200.0).abs() < 1e-9);
        assert!((sum.bps - 400.0).abs() < 1e-9);

        let mut merged = None;
        add_series(&mut merged, series.clone());
        add_series(&mut merged, series);
        let merged = merged.unwrap();
        assert_eq!(merged[3].up, 600);
        assert_eq!(merged[3].bytes, 2000);
    }

    #[test]
    fn recent_ips_matches_go_window_and_capacity() {
        let recent = RecentIps::new();
        let now = 2_000_000;
        recent.touch("::ffff:192.0.2.1".parse().unwrap(), now - 70);
        recent.touch("192.0.2.2".parse().unwrap(), now - 5);
        let mut got = HashMap::new();
        assert!(!recent.each(now, |addr, last| {
            got.insert(addr.to_string(), last);
        }));
        assert_eq!(got.len(), 1);
        assert_eq!(got["192.0.2.2"], now - 5);
        assert_eq!(recent.mu.lock().unwrap().addresses.len(), 1);

        let recent = RecentIps::new();
        for i in 0..RECENT_CAP {
            let sec = if i % 2 == 0 {
                now - RECENT_WINDOW - 1
            } else {
                now - 1
            };
            let addr = Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8);
            recent.touch(IpAddr::V4(addr), sec);
        }
        let extra: IpAddr = "198.51.100.1".parse().unwrap();
        recent.touch(extra, now);
        {
            let state = recent.mu.lock().unwrap();
            assert!(state.addresses.contains_key(&extra));
            assert_eq!(state.addresses.len(), RECENT_CAP / 2 + 1);
        }

        let mut i = 0;
        loop {
            let full = recent.mu.lock().unwrap().addresses.len() >= RECENT_CAP;
            if full {
                break;
            }
            let addr = Ipv4Addr::new(172, 16, (i >> 8) as u8, i as u8);
            recent.touch(IpAddr::V4(addr), now);
            i += 1;
        }
        let dropped: IpAddr = "198.51.100.2".parse().unwrap();
        recent.touch(dropped, now);
        {
            let state = recent.mu.lock().unwrap();
            assert_eq!(state.addresses.len(), RECENT_CAP);
            assert!(!state.addresses.contains_key(&dropped));
        }
        assert_eq!(recent.overflow.load(Ordering::Relaxed), now);

        recent
            .mu
            .lock()
            .unwrap()
            .addresses
            .insert(extra, now - RECENT_WINDOW - 5);
        let third: IpAddr = "198.51.100.3".parse().unwrap();
        recent.touch(third, now);
        assert!(!recent.mu.lock().unwrap().addresses.contains_key(&third));
        recent.touch(third, now + 1);
        assert!(recent.mu.lock().unwrap().addresses.contains_key(&third));

        assert!(recent.each(now + 1, |_, _| {}));
        assert!(!recent.each(now + RECENT_WINDOW + 1, |_, _| {}));
    }
}
