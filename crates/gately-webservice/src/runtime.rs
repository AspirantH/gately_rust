//! Web 服务运行时的纯函数部分：域名/路径匹配、后端选择与健康检查状态机、
//! 访问控制决策、流量统计、nginx 配置解析。真实监听、TLS 终止与字节转发不在此实现。

use crate::config::{Listener, Location, PathRule, Settings, Site};
use gately_iplist::{self as iplist, KnockGate, Prefix, Registry};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashSet, VecDeque};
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
    fn from_topology(value: &Value) -> Self {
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

fn utc_stamp() -> String {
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

fn html_escape(value: &str) -> String {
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

/// 解析错误页状态码列表：`404`、`500-599`、`4xx`、`5xx`，最多 50 项。
pub fn parse_error_codes(codes: &str) -> HashSet<u16> {
    let mut out = HashSet::new();
    for token in codes
        .split(|character: char| character == ',' || character.is_whitespace())
        .filter(|token| !token.is_empty())
        .take(50)
    {
        let token = token.trim();
        if token.eq_ignore_ascii_case("4xx") {
            out.extend(400..500);
            continue;
        }
        if token.eq_ignore_ascii_case("5xx") {
            out.extend(500..600);
            continue;
        }
        if let Some((start, end)) = token.split_once('-') {
            let Ok(start) = start.trim().parse::<u16>() else {
                continue;
            };
            let Ok(end) = end.trim().parse::<u16>() else {
                continue;
            };
            if start <= end {
                out.extend(start..=end);
            }
            continue;
        }
        if let Ok(code) = token.parse::<u16>() {
            out.insert(code);
        }
    }
    out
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
        408 => "Request Timeout",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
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
    if !site.error_page.intercept
        || !parse_error_codes(&site.error_page.codes).contains(&status)
        || !wants_html(request_headers)
    {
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
        let codes = parse_error_codes("404, 500-502, 4xx");
        assert!(codes.contains(&404));
        assert!(codes.contains(&500));
        assert!(codes.contains(&502));
        assert!(codes.contains(&499));
        assert!(!codes.contains(&503));
    }
}
