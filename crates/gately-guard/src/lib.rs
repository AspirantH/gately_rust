//! Go 版 `internal/modules/guard` 的运行时规则层与模块契约。
//!
//! 这里实现全局设置、白名单、规则计数、Web/TLS 探测 handler 生命周期与模块路由描述符，
//! 封禁写入注入的 `gately_banlist::Store`，以及 guard.json / bans.json 持久化。
//! 防火墙同步、真实 HTTP 处理器、诱饵端口与扫描检测留给后续切片。

pub mod firewall;
pub mod handshake;
pub mod iptables;
pub mod runtime;
pub mod state;
pub mod trap;

use crate::firewall::{allow_for, FirewallStatus, PortHits};
use crate::handshake::{HandshakeEvent, HandshakeListener};
use crate::state::{
    effective_trusted, import_ban_batch, listening_ports, port_sets, BanBatch, Firewall,
    FirewallInput, LoopInput, LoopScheduler, PollInput,
};
use crate::trap::{user_trap_ports, UserTrap};
use gately_banlist::{
    default_store, key_for, key_prefix, parse_key, prefixes_overlap, BanError, Change, Entry,
    Offense, Options, Store, Subscription, SOURCE_JAIL_PREFIX, SOURCE_MANUAL, SOURCE_TRAP,
};
use gately_config::Store as ConfigStore;
use gately_guardrules::{
    new_matcher, split_lines, Jail, LogMatcher, Matcher, TLSMatcher, WebMatcher, SOURCE_EVENT,
    SOURCE_TLS, SOURCE_WEB,
};
use gately_iplist::{unmap, Prefix};
use gately_module::{Env, Module as ModuleTrait, ModuleError, Route, Runtime as ModuleRuntime};
use gately_webprobe::{classify_tls, set_handler, set_tls_handler, Hit, TLSFail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

pub const ID: &str = "guard";
pub const TITLE: &str = "入侵防护";

const SCOPE_READ: &str = "guard:read";
const SCOPE_WRITE: &str = "guard:write";

pub const DEFAULT_BAN_SECONDS: i32 = 3600;
pub const DEFAULT_MAX_BAN_SECONDS: i32 = 7 * 24 * 3600;
pub const MAX_BAN_SECONDS: i32 = 365 * 24 * 3600;
pub const DEFAULT_SCAN_THRESHOLD: i32 = 12;
pub const DEFAULT_TRAP_PORTS: &str = "23,135,1433,1521,3389,5900,6379,11211";

#[cfg(test)]
const SAVE_DELAY: Duration = Duration::from_millis(20);
#[cfg(not(test))]
const SAVE_DELAY: Duration = Duration::from_secs(2);

pub const AUTH_FAILED: &str = "auth.failed";
pub const WAF_BLOCKED: &str = "waf.blocked";
pub const KNOCK_FAILED: &str = "knock.failed";
pub const FILE_AUTH_FAILED: &str = "fileauth.failed";
pub const LOGIN_SUCCESSFUL: &str = "login.successful";

const MAX_TRACKED: usize = 50_000;
const CLIP_LIMIT: usize = 200;
const MAX_TEST_LINES: usize = 1000;

/// 闭区间端口范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRange {
    pub lo: u16,
    pub hi: u16,
}

pub fn parse_port_ranges(value: &str) -> Result<Vec<PortRange>, String> {
    let mut out = Vec::new();
    for token in value
        .split(|c: char| c == ',' || c == '，' || c.is_whitespace())
        .filter(|part| !part.is_empty())
    {
        let (lo, hi) = match token.split_once('-') {
            Some((lo, hi)) => (lo, hi),
            None => (token, token),
        };
        let lo: u16 = lo
            .trim()
            .parse()
            .map_err(|_| format!("端口 {token:?} 无效"))?;
        let hi: u16 = hi
            .trim()
            .parse()
            .map_err(|_| format!("端口 {token:?} 无效"))?;
        if lo == 0 || hi == 0 || lo > hi {
            return Err(format!("端口 {token:?} 无效"));
        }
        out.push(PortRange { lo, hi });
    }
    Ok(merge_port_ranges(out))
}

/// 排序并合并重叠或相邻的端口区间，与 Go 的 `mergePorts` 一致。
pub fn merge_port_ranges(mut ranges: Vec<PortRange>) -> Vec<PortRange> {
    ranges.sort_by_key(|range| range.lo);
    let mut merged: Vec<PortRange> = Vec::new();
    for range in ranges {
        if let Some(last) = merged.last_mut() {
            if u32::from(range.lo) <= u32::from(last.hi) + 1 {
                last.hi = last.hi.max(range.hi);
                continue;
            }
        }
        merged.push(range);
    }
    merged
}

fn format_port_ranges(ranges: &[PortRange]) -> String {
    ranges
        .iter()
        .map(|range| {
            if range.lo == range.hi {
                range.lo.to_string()
            } else {
                format!("{}-{}", range.lo, range.hi)
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// 诱饵端口设置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct TrapSettings {
    pub enable: bool,
    pub ports: String,
    /// `0` 沿用默认时长，`-1` 永久封禁。
    pub ban_seconds: i32,
}

impl Default for TrapSettings {
    fn default() -> Self {
        Self {
            enable: false,
            ports: DEFAULT_TRAP_PORTS.to_owned(),
            ban_seconds: 0,
        }
    }
}

/// 端口扫描检测设置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ScanSettings {
    pub enable: bool,
    pub threshold: i32,
    pub exclude_ports: String,
    /// `0` 沿用默认时长，`-1` 永久封禁。
    pub ban_seconds: i32,
    pub ipv6_strict: bool,
}

impl Default for ScanSettings {
    fn default() -> Self {
        Self {
            enable: false,
            threshold: DEFAULT_SCAN_THRESHOLD,
            exclude_ports: String::new(),
            ban_seconds: 0,
            ipv6_strict: false,
        }
    }
}

/// guard 模块全局设置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub firewall: bool,
    pub ban_seconds: i32,
    pub increment: bool,
    pub max_ban_seconds: i32,
    pub ignore_private: bool,
    pub ignore_list: Vec<String>,
    pub trap: TrapSettings,
    pub scan: ScanSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            firewall: true,
            ban_seconds: DEFAULT_BAN_SECONDS,
            increment: true,
            max_ban_seconds: DEFAULT_MAX_BAN_SECONDS,
            ignore_private: true,
            ignore_list: Vec::new(),
            trap: TrapSettings::default(),
            scan: ScanSettings::default(),
        }
    }
}

/// 把 IP 或 CIDR 规范化为网段，IPv4 映射形式按 IPv4 处理。
fn parse_prefix(value: &str) -> Result<Prefix, String> {
    let value = value.trim();
    if let Ok(addr) = value.parse::<IpAddr>() {
        return Ok(Prefix::from_addr(unmap(addr)));
    }
    let prefix = Prefix::parse(value).map_err(|_| "需为 IP 地址或 CIDR 网段".to_owned())?;
    let addr = prefix.addr();
    if let IpAddr::V6(v6) = addr {
        let Some(mapped) = v6.to_ipv4_mapped() else {
            return Ok(prefix.masked());
        };
        if prefix.bits() < 96 {
            return Err("需为 IP 地址或 CIDR 网段".to_owned());
        }
        return Ok(Prefix::from_parts(IpAddr::V4(mapped), prefix.bits() - 96).masked());
    }
    Ok(prefix.masked())
}

fn private_prefixes() -> Vec<Prefix> {
    [
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ]
    .iter()
    .map(|value| Prefix::parse(value).expect("内置网段应可解析"))
    .collect()
}

impl Settings {
    /// 校验并规范化设置。
    pub fn validate(&mut self) -> Result<(), String> {
        if self.ban_seconds == 0 {
            self.ban_seconds = DEFAULT_BAN_SECONDS;
        }
        if !(60..=MAX_BAN_SECONDS).contains(&self.ban_seconds) {
            return Err("默认封禁时长应在 1 分钟到 365 天之间".to_owned());
        }
        if self.max_ban_seconds == 0 {
            self.max_ban_seconds = DEFAULT_MAX_BAN_SECONDS;
        }
        if self.max_ban_seconds < self.ban_seconds || self.max_ban_seconds > MAX_BAN_SECONDS {
            return Err("最长封禁时长应不小于默认时长，且不超过 365 天".to_owned());
        }

        let mut list = Vec::new();
        for value in &self.ignore_list {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            parse_prefix(value).map_err(|err| format!("白名单 {value:?} 无效: {err}"))?;
            list.push(value.to_owned());
        }
        self.ignore_list = list;

        for seconds in [self.trap.ban_seconds, self.scan.ban_seconds] {
            if seconds != 0 && seconds != -1 && !(60..=MAX_BAN_SECONDS).contains(&seconds) {
                return Err("封禁时长应在 1 分钟到 365 天之间".to_owned());
            }
        }
        let trap_ports =
            parse_port_ranges(&self.trap.ports).map_err(|err| format!("诱饵端口: {err}"))?;
        if self.trap.enable && trap_ports.is_empty() {
            return Err("启用诱饵端口时至少填写一个端口".to_owned());
        }
        self.trap.ports = format_port_ranges(&trap_ports);
        let excluded = parse_port_ranges(&self.scan.exclude_ports)
            .map_err(|err| format!("排除端口: {err}"))?;
        self.scan.exclude_ports = format_port_ranges(&excluded);
        if self.scan.threshold == 0 {
            self.scan.threshold = DEFAULT_SCAN_THRESHOLD;
        }
        if !(3..=1000).contains(&self.scan.threshold) {
            return Err("扫描检测阈值应为每分钟 3~1000 次".to_owned());
        }
        Ok(())
    }

    /// 返回一次自动封禁的参数：`seconds` 为 `0` 时沿用默认时长，负数表示永久。
    pub fn ban_options(
        &self,
        seconds: i32,
        reason: impl Into<String>,
        source: impl Into<String>,
    ) -> Options {
        let seconds = if seconds == 0 {
            self.ban_seconds
        } else {
            seconds
        };
        let mut options = Options {
            reason: reason.into(),
            source: source.into(),
            increment: self.increment,
            max_duration: Duration::from_secs(self.max_ban_seconds.max(0) as u64),
            ..Options::default()
        };
        if seconds < 0 {
            options.permanent = true;
        } else {
            options.duration = Duration::from_secs(seconds as u64);
        }
        options
    }

    /// 编译白名单；`local` 是本机网卡所在的 IPv6 网段。
    pub fn ignore_set(&self, local: &[Prefix]) -> IgnoreSet {
        let mut prefixes = Vec::new();
        if self.ignore_private {
            prefixes.extend(private_prefixes());
            prefixes.extend(local.iter().copied());
        }
        for value in &self.ignore_list {
            if let Ok(prefix) = parse_prefix(value) {
                prefixes.push(prefix);
            }
        }
        IgnoreSet { prefixes }
    }
}

/// guard.json 的文件结构。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FileConfig {
    pub settings: Settings,
    pub jails: Vec<Jail>,
}

/// bans.json 的文件结构。
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct BansFile {
    bans: Vec<Entry>,
    offenses: HashMap<String, Offense>,
}

/// 编译后的白名单。
#[derive(Debug, Clone, Default)]
pub struct IgnoreSet {
    prefixes: Vec<Prefix>,
}

impl IgnoreSet {
    /// 判断封禁网段是否与白名单重叠。
    pub fn overlaps(&self, prefix: Prefix) -> bool {
        let addr = prefix.addr();
        if addr.is_loopback() || addr.is_unspecified() {
            return true;
        }
        self.prefixes
            .iter()
            .any(|other| prefixes_overlap(*other, prefix))
    }

    /// 按封禁粒度判断地址是否在白名单中。
    pub fn contains(&self, addr: IpAddr) -> bool {
        let key = key_for(addr);
        key_prefix(&key).is_some_and(|prefix| self.overlaps(prefix))
    }
}

/// 手动封禁的校验失败原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManualBanError {
    InvalidKey(BanError),
    RequesterAddress,
    LoopbackOrUnspecified,
    InvalidDuration,
    Ban(BanError),
}

impl std::fmt::Display for ManualBanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidKey(err) => err.fmt(f),
            Self::RequesterAddress => f.write_str("不能封禁你当前使用的地址"),
            Self::LoopbackOrUnspecified => f.write_str(
                "不能封禁回环地址或未指定地址：经本机转发进来的连接都显示为回环地址，封禁会拦截全部这类访客",
            ),
            Self::InvalidDuration => f.write_str("封禁时长应在 1 分钟到 365 天之间"),
            Self::Ban(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for ManualBanError {}

/// 封禁列表中的一项，`jail` 为触发封禁的规则名称。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanView {
    pub entry: Entry,
    pub jail: String,
}

/// 校验并执行一次手动封禁；手动封禁不受白名单限制，也不按累计次数递增时长。
pub fn manual_ban(
    store: &Store,
    input: &str,
    seconds: i32,
    reason: &str,
    requester: &str,
    settings: &Settings,
) -> Result<Entry, ManualBanError> {
    let key = parse_key(input).map_err(ManualBanError::InvalidKey)?;
    if let Some(prefix) = key_prefix(&key) {
        if let Ok(addr) = requester.trim().parse::<IpAddr>() {
            if prefix.contains(unmap(addr)) {
                return Err(ManualBanError::RequesterAddress);
            }
        }
        let loopback4 = Prefix::parse("127.0.0.0/8").expect("内置网段应可解析");
        let loopback6 = Prefix::parse("::1/128").expect("内置网段应可解析");
        if prefixes_overlap(prefix, loopback4)
            || prefixes_overlap(prefix, loopback6)
            || prefix.addr().is_unspecified()
        {
            return Err(ManualBanError::LoopbackOrUnspecified);
        }
    }
    if seconds != -1 && seconds != 0 && !(60..=MAX_BAN_SECONDS).contains(&seconds) {
        return Err(ManualBanError::InvalidDuration);
    }
    let reason = reason.trim();
    let reason = if reason.is_empty() {
        "手动封禁"
    } else {
        reason
    };
    let mut options = settings.ban_options(seconds, reason, SOURCE_MANUAL);
    options.force = true;
    options.increment = false;
    let (entry, _) = store.ban(&key, options).map_err(ManualBanError::Ban)?;
    Ok(entry)
}

/// 规则测试请求，对应 Go 的 `testRequest`。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestRequest {
    pub source: String,
    pub filter: String,
    pub ignore: String,
    pub lines: String,
}

/// 一行日志的测试结果，对应 Go 的 `TestResult`。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestResult {
    pub line: String,
    pub matched: bool,
    pub host: String,
    pub kind: &'static str,
    pub ignored: bool,
}

/// 按来源测试规则；最多检查前 1000 行。
pub fn test_jail(
    req: &TestRequest,
    settings: &Settings,
    local: &[Prefix],
) -> Result<Vec<TestResult>, String> {
    let lines: Vec<String> = split_lines(&req.lines)
        .into_iter()
        .take(MAX_TEST_LINES)
        .collect();
    let mut out = Vec::with_capacity(lines.len());
    match req.source.as_str() {
        SOURCE_WEB => {
            let matcher = WebMatcher::new(&Jail {
                filter: req.filter.clone(),
                ignore: req.ignore.clone(),
                ..Jail::default()
            })?;
            for line in lines {
                out.push(TestResult {
                    matched: matcher.path_matches(&line),
                    line,
                    ..TestResult::default()
                });
            }
        }
        SOURCE_TLS => {
            let matcher = TLSMatcher::new(&Jail {
                filter: req.filter.clone(),
                ..Jail::default()
            })?;
            for line in lines {
                let kind = classify_tls(&line);
                out.push(TestResult {
                    matched: matcher.matches_kind(kind),
                    kind,
                    line,
                    ..TestResult::default()
                });
            }
        }
        _ => {
            let matcher = LogMatcher::new(&Jail {
                filter: req.filter.clone(),
                ignore: req.ignore.clone(),
                ..Jail::default()
            })?;
            if matcher.filter_count() == 0 {
                return Err("至少填写一条过滤规则".to_owned());
            }
            let ignore = settings.ignore_set(local);
            for line in lines {
                let mut result = TestResult {
                    line,
                    ..TestResult::default()
                };
                if let Some(addr) = matcher.match_line(&result.line) {
                    result.matched = true;
                    result.host = addr.to_string();
                    result.ignored = ignore.contains(addr);
                }
                out.push(result);
            }
        }
    }
    Ok(out)
}

/// 交给事件规则的最小事件表示。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Event {
    pub event_type: String,
    pub message: String,
    pub fields: HashMap<String, String>,
}

impl Event {
    pub fn new(event_type: impl Into<String>, ip: impl Into<String>) -> Self {
        let mut fields = HashMap::new();
        fields.insert("ip".to_owned(), ip.into());
        Self {
            event_type: event_type.into(),
            fields,
            ..Self::default()
        }
    }
}

fn parse_addr(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    if let Ok(addr) = value.parse::<IpAddr>() {
        return Some(unmap(addr));
    }
    value
        .parse::<SocketAddr>()
        .ok()
        .map(|peer| unmap(peer.ip()))
}

#[derive(Debug, Default)]
struct AttemptState {
    attempts: HashMap<String, Vec<Instant>>,
    last_seen: Option<SystemTime>,
}

/// 一条规则的运行统计；用 Mutex 以兼容没有 64 位原子的目标。
#[derive(Debug)]
pub struct JailStats {
    matches: Mutex<i64>,
    bans: Mutex<i64>,
}

impl Default for JailStats {
    fn default() -> Self {
        Self {
            matches: Mutex::new(0),
            bans: Mutex::new(0),
        }
    }
}

impl JailStats {
    pub fn matches(&self) -> i64 {
        *self.matches.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn bans(&self) -> i64 {
        *self.bans.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn record_match(&self) {
        let mut matches = self.matches.lock().unwrap_or_else(|e| e.into_inner());
        *matches = matches.wrapping_add(1);
    }

    fn record_ban(&self) {
        let mut bans = self.bans.lock().unwrap_or_else(|e| e.into_inner());
        *bans = bans.wrapping_add(1);
    }
}

fn clip_text(value: &str, limit: usize) -> String {
    let mut chars = value.chars();
    let head: String = chars.by_ref().take(limit).collect();
    if chars.next().is_none() {
        value.to_owned()
    } else {
        format!("{head}\u{2026}")
    }
}

/// 一条运行中的规则。
pub struct JailRunner {
    jail: Jail,
    matcher: Option<Matcher>,
    active: bool,
    error: Option<String>,
    stats: Arc<JailStats>,
    state: Mutex<AttemptState>,
    store: Arc<Store>,
    settings: Arc<RwLock<Settings>>,
}

impl JailRunner {
    fn new(
        jail: Jail,
        store: Arc<Store>,
        settings: Arc<RwLock<Settings>>,
        compile: bool,
        stats: Arc<JailStats>,
    ) -> Self {
        let (matcher, error) = if compile {
            match new_matcher(&jail) {
                Ok(matcher) => (Some(matcher), None),
                Err(err) => (None, Some(err)),
            }
        } else {
            (None, None)
        };
        Self {
            active: matcher.is_some(),
            jail,
            matcher,
            error,
            stats,
            state: Mutex::new(AttemptState::default()),
            store,
            settings,
        }
    }

    /// 规则是否处于可计数状态。
    pub fn active(&self) -> bool {
        self.active
    }

    pub fn stats(&self) -> &Arc<JailStats> {
        &self.stats
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn last_seen(&self) -> Option<SystemTime> {
        self.state.lock().unwrap().last_seen
    }

    pub fn is_web(&self) -> bool {
        matches!(&self.matcher, Some(Matcher::Web(_)))
    }

    pub fn is_tls(&self) -> bool {
        matches!(&self.matcher, Some(Matcher::Tls(_)))
    }

    pub fn matches_web(&self, hit: &Hit) -> bool {
        matches!(&self.matcher, Some(Matcher::Web(matcher)) if matcher.matches(hit))
    }

    pub fn matches_tls(&self, fail: &TLSFail) -> bool {
        matches!(&self.matcher, Some(Matcher::Tls(matcher)) if matcher.matches(fail))
    }

    pub fn matches_line(&self, line: &str) -> Option<IpAddr> {
        match &self.matcher {
            Some(Matcher::Log(matcher)) => matcher.match_line(line),
            _ => None,
        }
    }

    /// 处理一行日志；命中过滤规则时计数。
    pub fn line(&self, text: &str) {
        let Some(addr) = self.matches_line(text) else {
            return;
        };
        self.record(addr, &|| text.to_owned());
    }

    /// 记录一次命中；`line` 只在触发封禁时调用。
    pub fn record(&self, addr: IpAddr, line: &dyn Fn() -> String) {
        self.stats.record_match();
        if self.store.ignored(addr) {
            return;
        }
        let key = key_for(addr);
        if self.store.get(&key).is_some() {
            return;
        }
        let now = Instant::now();
        let window = Duration::from_secs(self.jail.find_time.max(0) as u64);
        let mut state = self.state.lock().unwrap();
        state.last_seen = Some(SystemTime::now());
        let count = {
            let attempts = state.attempts.entry(key.clone()).or_default();
            let keep_from = attempts
                .iter()
                .position(|time| now.duration_since(*time) <= window)
                .unwrap_or(attempts.len());
            attempts.drain(0..keep_from);
            attempts.push(now);
            attempts.len()
        };
        if count < self.jail.max_retry.max(0) as usize {
            if state.attempts.len() >= MAX_TRACKED {
                Self::prune_locked(&mut state, now, window);
            }
            return;
        }
        state.attempts.remove(&key);
        drop(state);
        self.stats.record_ban();

        let reason = match self.jail.source.as_str() {
            SOURCE_TLS => format!(
                "{} 秒内 TLS 握手失败 {} 次，最近一次：{}",
                self.jail.find_time,
                count,
                clip_text(&line(), CLIP_LIMIT)
            ),
            SOURCE_WEB => format!(
                "{} 秒内路径探测 {} 次，最近一次：{}",
                self.jail.find_time,
                count,
                clip_text(&line(), CLIP_LIMIT)
            ),
            _ => format!("{} 秒内失败 {} 次", self.jail.find_time, count),
        };
        self.ban(addr, &reason);
    }

    fn prune_locked(state: &mut AttemptState, now: Instant, window: Duration) {
        state.attempts.retain(|_, attempts| {
            attempts
                .last()
                .is_some_and(|last| now.duration_since(*last) <= window)
        });
        if state.attempts.len() >= MAX_TRACKED {
            state.attempts.clear();
        }
    }

    fn ban(&self, addr: IpAddr, reason: &str) {
        let source = format!("{SOURCE_JAIL_PREFIX}{}", self.jail.key);
        let options = self
            .settings
            .read()
            .unwrap()
            .ban_options(self.jail.ban_time, reason, source);
        let _ = self.store.ban(&key_for(addr), options);
    }
}

/// 带运行状态的规则。
#[derive(Debug, Clone, Default)]
pub struct JailView {
    pub jail: Jail,
    pub running: bool,
    pub matches: i64,
    pub bans: i64,
    pub active: usize,
    pub error: Option<String>,
    pub last_seen: Option<SystemTime>,
}

#[derive(Clone)]
struct RunnerEntry {
    jail: Jail,
    runner: Arc<JailRunner>,
}

#[derive(Default)]
struct SaveSignal {
    dirty: bool,
    generation: u64,
    stopped: bool,
}

/// 合并短时间内的多次封禁变化，2 秒内没有新变化才写文件。
struct SaveScheduler {
    signal: Mutex<SaveSignal>,
    wake: Condvar,
    delay: Duration,
}

impl SaveScheduler {
    fn new(delay: Duration) -> Self {
        Self {
            signal: Mutex::new(SaveSignal::default()),
            wake: Condvar::new(),
            delay,
        }
    }

    fn schedule(&self) {
        let mut signal = self.signal.lock().unwrap();
        signal.dirty = true;
        signal.generation += 1;
        self.wake.notify_one();
    }

    fn stop(&self) {
        let mut signal = self.signal.lock().unwrap();
        signal.stopped = true;
        self.wake.notify_all();
    }

    fn run<F: Fn()>(&self, save: F) {
        loop {
            let mut signal = self.signal.lock().unwrap();
            while !signal.dirty && !signal.stopped {
                signal = self.wake.wait(signal).unwrap();
            }
            if signal.stopped {
                return;
            }
            let mut target = signal.generation;
            loop {
                let (next, timeout) = self.wake.wait_timeout(signal, self.delay).unwrap();
                signal = next;
                if signal.stopped {
                    return;
                }
                if signal.generation != target {
                    target = signal.generation;
                    continue;
                }
                if timeout.timed_out() {
                    break;
                }
            }
            signal.dirty = false;
            drop(signal);
            save();
        }
    }
}

/// 防火墙运行时句柄；封禁表变化通过 `kick` 唤醒驱动线程。
struct FirewallRuntime {
    firewall: Arc<Mutex<Firewall>>,
    cancel: Arc<AtomicBool>,
    kick: Arc<AtomicBool>,
}

#[derive(Default)]
struct State {
    started: bool,
    config: Vec<Jail>,
    runners: HashMap<String, RunnerEntry>,
    subscription: Option<Subscription>,
    save_thread: Option<JoinHandle<()>>,
    firewall: Option<Arc<FirewallRuntime>>,
    handshake: Option<HandshakeListener>,
    user_trap: Option<UserTrap>,
    firewall_thread: Option<JoinHandle<()>>,
}

/// guard 规则运行时。可克隆实例共享同一状态与封禁表。
#[derive(Clone)]
pub struct Module {
    store: Arc<Store>,
    config_store: Arc<RwLock<Option<ConfigStore>>>,
    bans_store: Arc<RwLock<Option<ConfigStore>>>,
    saver: Arc<SaveScheduler>,
    settings: Arc<RwLock<Settings>>,
    local: Arc<RwLock<Vec<Prefix>>>,
    state: Arc<Mutex<State>>,
    web_jails: Arc<RwLock<Vec<Arc<JailRunner>>>>,
    tls_jails: Arc<RwLock<Vec<Arc<JailRunner>>>>,
    registered: Arc<RwLock<Vec<PortRange>>>,
    ports_ready: Arc<AtomicBool>,
    ports_dirty: Arc<AtomicBool>,
}

impl Module {
    pub fn new(store: Arc<Store>) -> Self {
        Self {
            store,
            config_store: Arc::new(RwLock::new(None)),
            bans_store: Arc::new(RwLock::new(None)),
            saver: Arc::new(SaveScheduler::new(SAVE_DELAY)),
            settings: Arc::new(RwLock::new(Settings::default())),
            local: Arc::new(RwLock::new(Vec::new())),
            state: Arc::new(Mutex::new(State::default())),
            web_jails: Arc::new(RwLock::new(Vec::new())),
            tls_jails: Arc::new(RwLock::new(Vec::new())),
            registered: Arc::new(RwLock::new(Vec::new())),
            ports_ready: Arc::new(AtomicBool::new(true)),
            ports_dirty: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_default_store() -> Self {
        Self::new(default_store())
    }

    pub fn settings(&self) -> Settings {
        self.settings.read().unwrap().clone()
    }

    /// 当前内存配置。
    pub fn config(&self) -> FileConfig {
        FileConfig {
            settings: self.settings(),
            jails: self.state.lock().unwrap().config.clone(),
        }
    }

    /// 用已加载的配置替换当前设置与规则；运行中的规则会按新配置重建。
    pub fn apply_config(&self, config: FileConfig) {
        self.set_settings(config.settings);
        {
            let mut state = self.state.lock().unwrap();
            state.config = config.jails;
            state.runners.clear();
        }
        self.refresh_snapshots();
    }

    /// 从配置 store 加载 guard.json；设置无效时回退默认值，规则补全零值参数。
    pub fn load_config(&self, store: &ConfigStore) -> Result<(), String> {
        let raw = store.load_or_empty(ID).map_err(|err| err.to_string())?;
        let mut config: FileConfig =
            serde_json::from_slice(&raw).map_err(|err| format!("配置文件格式无效: {err}"))?;
        if config.settings.validate().is_err() {
            config.settings = Settings::default();
        }
        for jail in &mut config.jails {
            jail.fill_defaults();
        }
        let bans = ConfigStore::open(store.dir().join(ID)).map_err(|err| err.to_string())?;
        *self.config_store.write().unwrap() = Some(store.clone());
        *self.bans_store.write().unwrap() = Some(bans);
        self.apply_config(config);
        Ok(())
    }

    /// 保存当前配置到指定 store。
    pub fn save_config_to(&self, store: &ConfigStore) -> Result<(), String> {
        let mut bytes = serde_json::to_vec_pretty(&self.config()).map_err(|err| err.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|err| err.to_string())
    }

    /// 保存当前配置到加载时的 store。
    pub fn save_config(&self) -> Result<(), String> {
        let store = self
            .config_store
            .read()
            .unwrap()
            .clone()
            .ok_or_else(|| "配置 store 尚未初始化".to_owned())?;
        self.save_config_to(&store)
    }

    /// 加载 bans.json；缺失或损坏时保持当前封禁表不变。
    pub fn load_bans(&self) {
        let Some(store) = self.bans_store.read().unwrap().clone() else {
            return;
        };
        let Ok(Some(raw)) = store.load_raw("bans") else {
            return;
        };
        let Ok(file) = serde_json::from_slice::<BansFile>(&raw) else {
            return;
        };
        self.store.import(file.bans, file.offenses);
    }

    /// 以紧凑 JSON 原子保存当前封禁表。
    pub fn save_bans(&self) {
        let Some(store) = self.bans_store.read().unwrap().clone() else {
            return;
        };
        let (bans, offenses) = self.store.export();
        let Ok(bytes) = serde_json::to_vec(&BansFile { bans, offenses }) else {
            return;
        };
        let _ = store.write_raw("bans", &bytes);
    }

    fn on_ban_change(&self, change: Change) {
        let runtime = self.state.lock().unwrap().firewall.clone();
        if let Some(runtime) = runtime {
            runtime.firewall.lock().unwrap().change();
            runtime.kick.store(true, Ordering::Release);
        }
        if change.expired && change.added.is_empty() {
            return;
        }
        self.saver.schedule();
    }

    /// 校验、应用并保存设置。
    pub fn update_settings(&self, mut settings: Settings) -> Result<(), String> {
        settings.validate()?;
        let previous = self.settings();
        self.set_settings(settings);
        if let Err(err) = self.save_config() {
            self.set_settings(previous);
            return Err(err);
        }
        Ok(())
    }

    pub fn set_settings(&self, settings: Settings) {
        *self.settings.write().unwrap() = settings;
        if self.is_started() {
            self.apply_ignore();
            self.apply_firewall();
        }
    }

    pub fn is_started(&self) -> bool {
        self.state.lock().unwrap().started
    }

    /// 当前防火墙状态快照；模块未启动时为空状态。
    pub fn firewall_status(&self) -> FirewallStatus {
        let runtime = self.state.lock().unwrap().firewall.clone();
        runtime
            .map(|runtime| runtime.firewall.lock().unwrap().snapshot())
            .unwrap_or_default()
    }

    /// 更新模块登记的端口范围；对应 Go 的 `openports.Set`。
    pub fn set_registered_ports(&self, ranges: Vec<PortRange>) {
        *self.registered.write().unwrap() = merge_port_ranges(ranges);
        self.ports_dirty.store(true, Ordering::Release);
        self.kick_firewall();
    }

    /// 模块端口登记是否完成；对应 Go 的 `openports.Ready`。
    pub fn set_ports_ready(&self, ready: bool) {
        self.ports_ready.store(ready, Ordering::Release);
        self.ports_dirty.store(true, Ordering::Release);
        self.kick_firewall();
    }

    fn kick_firewall(&self) {
        let runtime = self.state.lock().unwrap().firewall.clone();
        if let Some(runtime) = runtime {
            runtime.kick.store(true, Ordering::Release);
        }
    }

    /// 从全局 openports 同步已登记端口与启动状态。
    fn sync_openports(&self) {
        let (ranges, _) = gately_openports::all();
        let ranges = ranges
            .into_iter()
            .map(|range| PortRange {
                lo: range.lo,
                hi: range.hi,
            })
            .collect();
        *self.registered.write().unwrap() = merge_port_ranges(ranges);
        self.ports_ready
            .store(gately_openports::ready(), Ordering::Release);
        self.ports_dirty.store(true, Ordering::Release);
    }

    fn start_handshake(&self, runtime: &FirewallRuntime) -> Option<HandshakeListener> {
        let settings = self.settings();
        if !settings.trap.enable && !settings.scan.enable {
            return None;
        }
        let firewall = Arc::clone(&runtime.firewall);
        HandshakeListener::start(move |event: HandshakeEvent| {
            let mut firewall = firewall.lock().unwrap();
            firewall.on_handshake(event.kind, event.addr, event.port, SystemTime::now());
        })
        .ok()
    }

    fn trusted_prefixes(&self, now: SystemTime) -> Vec<Prefix> {
        let sources = gately_trustsrc::all();
        effective_trusted(&sources, now, &HashMap::new(), &HashMap::new(), false).0
    }

    /// 按当前设置、白名单、端口与可信来源重建防火墙规则。
    fn apply_firewall(&self) {
        let runtime = {
            let state = self.state.lock().unwrap();
            state.firewall.clone()
        };
        let Some(runtime) = runtime else {
            return;
        };
        let now = SystemTime::now();
        let settings = self.settings();
        let need_handshake = settings.trap.enable || settings.scan.enable;
        let redir = {
            let mut state = self.state.lock().unwrap();
            let mut handshake = state.handshake.take();
            if !need_handshake {
                handshake = None;
            } else if handshake.is_none() {
                handshake = self.start_handshake(&runtime);
            }
            let redir = handshake
                .as_ref()
                .map(HandshakeListener::ports)
                .unwrap_or_default();
            state.handshake = handshake;
            redir
        };
        let local = self.local.read().unwrap().clone();
        let trusted = self.trusted_prefixes(now);
        let allow = allow_for(&settings, &local, &trusted);
        let listening = listening_ports().unwrap_or_default();
        let registered = self.registered.read().unwrap().clone();
        let ready = self.ports_ready.load(Ordering::Acquire);
        let sets = port_sets(&settings, &listening, &registered, ready);
        let input = FirewallInput {
            settings,
            entries: self.store.list(),
            allow,
            open: sets.open,
            trap: sets.trap,
            redir,
            skipped: sets.skipped,
            registered,
            ports_ready: ready,
            now,
        };
        runtime.firewall.lock().unwrap().apply(&input);
        self.refresh_user_trap(&runtime);
    }

    /// 防火墙重定向生效时停止用户态诱饵；端口表变化时按 Go 的 64 端口上限重建。
    fn refresh_user_trap(&self, runtime: &FirewallRuntime) {
        let kernel_trap = runtime.firewall.lock().unwrap().kernel_trap();
        let settings = self.settings();
        let ready = self.ports_ready.load(Ordering::Acquire);
        let registered = self.registered.read().unwrap().clone();
        let listening = listening_ports().unwrap_or_default();
        let current = {
            let state = self.state.lock().unwrap();
            state
                .user_trap
                .as_ref()
                .map(|trap| trap.wanted().to_vec())
                .unwrap_or_default()
        };
        let wanted = if self.is_started() && settings.trap.enable && !kernel_trap {
            user_trap_ports(&settings, &listening, &registered, ready, &current)
        } else {
            Vec::new()
        };
        if wanted == current {
            return;
        }

        let store = Arc::clone(&self.store);
        let trap_settings = settings.clone();
        let trap = UserTrap::start(&wanted, move |addr, port| {
            let mut ports = PortHits::new();
            ports.add(addr, port);
            let batch = BanBatch {
                source: SOURCE_TRAP,
                addrs: vec![addr],
                ports,
            };
            let _ = import_ban_batch(&store, &trap_settings, &batch);
        });
        let own = trap.listening().to_vec();
        let old = {
            let mut state = self.state.lock().unwrap();
            state.user_trap.replace(trap)
        };
        runtime.firewall.lock().unwrap().set_own_ports(&own);
        if let Some(old) = old {
            old.stop();
            old.wait();
        }
    }

    /// 手动驱动的防火墙循环在后台线程上按注入时间推进，封禁变化通过 `kick` 唤醒。
    fn firewall_loop(&self, runtime: Arc<FirewallRuntime>) {
        let mut scheduler = LoopScheduler::new(SystemTime::now());
        while !runtime.cancel.load(Ordering::Acquire) {
            let now = SystemTime::now();
            let kick = runtime.kick.swap(false, Ordering::AcqRel);
            let trust_changed = gately_trustsrc::take_notice();
            let openports_changed = gately_openports::take_notice();
            if openports_changed {
                self.sync_openports();
            }
            let ports_changed = self.ports_dirty.swap(false, Ordering::AcqRel);
            let poll = PollInput {
                now,
                listening: None,
                trusted: gately_trustsrc::all(),
                established: None,
            };
            let entries = self.store.list();
            let (actions, batches, trap_changed) = {
                let mut firewall = runtime.firewall.lock().unwrap();
                let before = firewall.kernel_trap();
                let actions = firewall.drive_loop(
                    &mut scheduler,
                    LoopInput {
                        now,
                        ports_changed,
                        trust_changed,
                        kick,
                    },
                    &poll,
                    &entries,
                );
                let batches = firewall.flush_pending(now);
                (actions, batches, before != firewall.kernel_trap())
            };
            if !batches.is_empty() {
                let settings = self.settings();
                for batch in batches {
                    let _ = import_ban_batch(&self.store, &settings, &batch);
                }
            }
            if actions.ports_changed || trap_changed || kick || ports_changed || trust_changed {
                self.refresh_user_trap(&runtime);
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn start_firewall(&self) {
        let runtime = Arc::new(FirewallRuntime {
            firewall: Arc::new(Mutex::new(Firewall::with_system())),
            cancel: Arc::new(AtomicBool::new(false)),
            kick: Arc::new(AtomicBool::new(false)),
        });
        self.state.lock().unwrap().firewall = Some(Arc::clone(&runtime));
        self.sync_openports();
        self.apply_firewall();
        let module = self.clone();
        let thread = thread::spawn(move || module.firewall_loop(runtime));
        self.state.lock().unwrap().firewall_thread = Some(thread);
    }

    fn stop_firewall(&self) {
        let (runtime, handshake, user_trap, thread) = {
            let mut state = self.state.lock().unwrap();
            (
                state.firewall.take(),
                state.handshake.take(),
                state.user_trap.take(),
                state.firewall_thread.take(),
            )
        };
        if let Some(runtime) = &runtime {
            runtime.cancel.store(true, Ordering::Release);
            runtime.kick.store(true, Ordering::Release);
        }
        if let Some(thread) = thread {
            let _ = thread.join();
        }
        if let Some(handshake) = handshake {
            handshake.stop();
            handshake.wait();
        }
        if let Some(trap) = user_trap {
            trap.stop();
            trap.wait();
        }
        if let Some(runtime) = runtime {
            runtime.firewall.lock().unwrap().stop();
        }
    }

    /// 启动模块：安装白名单、重建规则并注册 Web handler。
    pub fn start(&self) {
        let module = self.clone();
        let store = Arc::clone(&self.store);
        let settings = Arc::clone(&self.settings);
        {
            let mut state = self.state.lock().unwrap();
            if state.started {
                return;
            }
            state.started = true;
            let local = self.local.read().unwrap().clone();
            let ignore = self.settings.read().unwrap().ignore_set(&local);
            self.store
                .set_ignore(Some(Arc::new(move |prefix| ignore.overlaps(prefix))));
            for jail in state.config.clone() {
                let compile = jail.enable;
                state.runners.insert(
                    jail.key.clone(),
                    RunnerEntry {
                        jail: jail.clone(),
                        runner: Arc::new(JailRunner::new(
                            jail,
                            Arc::clone(&store),
                            Arc::clone(&settings),
                            compile,
                            Arc::new(JailStats::default()),
                        )),
                    },
                );
            }
        }
        self.load_bans();
        let change_module = self.clone();
        let subscription = self
            .store
            .subscribe(move |change| change_module.on_ban_change(change));
        let save_module = self.clone();
        let scheduler = Arc::clone(&self.saver);
        let save_thread = std::thread::spawn(move || {
            scheduler.run(move || save_module.save_bans());
        });
        {
            let mut state = self.state.lock().unwrap();
            state.subscription = Some(subscription);
            state.save_thread = Some(save_thread);
        }
        self.start_firewall();
        self.refresh_snapshots();
        set_handler(Some(Arc::new(move |hit| module.on_web_hit(hit))));
    }

    /// 停止模块：清空运行中的规则、注销 handler 并写入最新封禁表。
    pub fn stop(&self) {
        let (subscription, save_thread) = {
            let mut state = self.state.lock().unwrap();
            if !state.started {
                return;
            }
            state.started = false;
            state.runners.clear();
            (state.subscription.take(), state.save_thread.take())
        };
        self.stop_firewall();
        set_handler(None);
        set_tls_handler(None);
        self.store.set_ignore(None);
        *self.web_jails.write().unwrap() = Vec::new();
        *self.tls_jails.write().unwrap() = Vec::new();
        if let Some(subscription) = subscription {
            subscription.unsubscribe();
        }
        self.saver.stop();
        self.save_bans();
        if let Some(save_thread) = save_thread {
            let _ = save_thread.join();
        }
    }

    /// 新增或更新规则；已存在 key 时保留统计。
    pub fn upsert_jail(&self, jail: Jail) {
        let store = Arc::clone(&self.store);
        let settings = Arc::clone(&self.settings);
        let mut state = self.state.lock().unwrap();
        let stats = state
            .runners
            .get(&jail.key)
            .map(|entry| Arc::clone(entry.runner.stats()))
            .unwrap_or_default();
        if let Some(old) = state.config.iter_mut().find(|old| old.key == jail.key) {
            *old = jail.clone();
        } else {
            state.config.push(jail.clone());
        }
        let compile = state.started && jail.enable;
        state.runners.insert(
            jail.key.clone(),
            RunnerEntry {
                jail: jail.clone(),
                runner: Arc::new(JailRunner::new(jail, store, settings, compile, stats)),
            },
        );
        drop(state);
        self.refresh_snapshots();
    }

    /// 删除规则；已产生的封禁保留到期满。
    pub fn remove_jail(&self, key: &str) {
        {
            let mut state = self.state.lock().unwrap();
            state.config.retain(|jail| jail.key != key);
            state.runners.remove(key);
        }
        self.refresh_snapshots();
    }

    pub fn web_jail_count(&self) -> usize {
        self.web_jails.read().unwrap().len()
    }

    pub fn tls_jail_count(&self) -> usize {
        self.tls_jails.read().unwrap().len()
    }

    /// 使用模块当前设置与本机网段测试规则。
    pub fn test_jail(&self, req: &TestRequest) -> Result<Vec<TestResult>, String> {
        let settings = self.settings.read().unwrap().clone();
        let local = self.local.read().unwrap().clone();
        test_jail(req, &settings, &local)
    }

    /// 使用模块当前设置执行手动封禁。
    pub fn manual_ban(
        &self,
        input: &str,
        seconds: i32,
        reason: &str,
        requester: &str,
    ) -> Result<Entry, ManualBanError> {
        let settings = self.settings.read().unwrap().clone();
        manual_ban(&self.store, input, seconds, reason, requester, &settings)
    }

    /// 解除封禁；同时接受未规范化的输入，例如 IPv6 单个地址。
    pub fn remove_ban(&self, input: &str) -> bool {
        let key = input.trim();
        if self.store.unban(key) {
            return true;
        }
        match parse_key(key) {
            Ok(key) => self.store.unban(&key),
            Err(_) => false,
        }
    }

    /// 返回当前封禁及其触发规则名称。
    pub fn ban_views(&self) -> Vec<BanView> {
        let names: HashMap<String, String> = self
            .state
            .lock()
            .unwrap()
            .config
            .iter()
            .map(|jail| {
                (
                    format!("{SOURCE_JAIL_PREFIX}{}", jail.key),
                    jail.name.clone(),
                )
            })
            .collect();
        self.store
            .list()
            .into_iter()
            .map(|entry| BanView {
                jail: names.get(&entry.source).cloned().unwrap_or_default(),
                entry,
            })
            .collect()
    }

    pub fn jail_views(&self) -> Vec<JailView> {
        let config = self.state.lock().unwrap().config.clone();
        config.iter().map(|jail| self.jail_view(jail)).collect()
    }

    pub fn jail_view(&self, jail: &Jail) -> JailView {
        let entry = self.state.lock().unwrap().runners.get(&jail.key).cloned();
        let source = format!("{SOURCE_JAIL_PREFIX}{}", jail.key);
        let active = self
            .store
            .list()
            .iter()
            .filter(|ban| ban.source == source)
            .count();
        let Some(entry) = entry else {
            return JailView {
                jail: jail.clone(),
                active,
                ..JailView::default()
            };
        };
        JailView {
            jail: entry.jail,
            running: entry.runner.active(),
            matches: entry.runner.stats().matches(),
            bans: entry.runner.stats().bans(),
            active,
            error: entry.runner.error().map(str::to_owned),
            last_seen: entry.runner.last_seen(),
        }
    }

    /// 按当前设置重新安装白名单。
    pub fn apply_ignore(&self) {
        if !self.is_started() {
            return;
        }
        let local = self.local.read().unwrap().clone();
        let ignore = self.settings.read().unwrap().ignore_set(&local);
        self.store
            .set_ignore(Some(Arc::new(move |prefix| ignore.overlaps(prefix))));
    }

    fn refresh_snapshots(&self) {
        let mut web = Vec::new();
        let mut tls = Vec::new();
        let started = {
            let state = self.state.lock().unwrap();
            if state.started {
                for jail in &state.config {
                    let Some(entry) = state.runners.get(&jail.key) else {
                        continue;
                    };
                    if !jail.enable || !entry.runner.active() {
                        continue;
                    }
                    if entry.runner.is_web() {
                        web.push(Arc::clone(&entry.runner));
                    }
                    if entry.runner.is_tls() {
                        tls.push(Arc::clone(&entry.runner));
                    }
                }
            }
            state.started
        };
        *self.web_jails.write().unwrap() = web;
        *self.tls_jails.write().unwrap() = tls.clone();
        if started && !tls.is_empty() {
            let module = self.clone();
            set_tls_handler(Some(Arc::new(move |fail| module.on_tls_fail(fail))));
        } else {
            set_tls_handler(None);
        }
    }

    /// 把一行日志交给指定规则；事件、Web 与 TLS 规则不参与日志计数。
    pub fn on_log_line(&self, key: &str, line: &str) {
        let runners: Vec<Arc<JailRunner>> = {
            let state = self.state.lock().unwrap();
            state
                .config
                .iter()
                .filter(|jail| jail.key == key)
                .filter(|jail| {
                    !matches!(jail.source.as_str(), SOURCE_EVENT | SOURCE_WEB | SOURCE_TLS)
                })
                .filter_map(|jail| state.runners.get(&jail.key))
                .filter(|entry| entry.runner.active())
                .map(|entry| Arc::clone(&entry.runner))
                .collect()
        };
        for runner in runners {
            runner.line(line);
        }
    }

    /// 处理内部事件中的来源地址。
    pub fn on_event(&self, event: Event) {
        let Some(ip) = event.fields.get("ip").and_then(|value| parse_addr(value)) else {
            return;
        };
        if event.event_type == LOGIN_SUCCESSFUL {
            return;
        }
        let runners: Vec<Arc<JailRunner>> = {
            let state = self.state.lock().unwrap();
            state
                .config
                .iter()
                .filter(|jail| jail.source == SOURCE_EVENT && jail.target == event.event_type)
                .filter_map(|jail| state.runners.get(&jail.key))
                .filter(|entry| entry.runner.active())
                .map(|entry| Arc::clone(&entry.runner))
                .collect()
        };
        let line = || event.message.clone();
        for runner in runners {
            runner.record(ip, &line);
        }
    }

    /// 处理一次 Web 请求结果。
    pub fn on_web_hit(&self, hit: Hit) {
        let runners = self.web_jails.read().unwrap().clone();
        let Some(addr) = hit.addr else {
            return;
        };
        let addr = unmap(addr);
        let line = || {
            format!(
                "{} {:?} {}",
                hit.method,
                format!("{}{}", hit.host, hit.path),
                hit.status
            )
        };
        for runner in runners {
            if runner.matches_web(&hit) {
                runner.record(addr, &line);
            }
        }
    }

    /// 处理一次 TLS 握手失败。
    pub fn on_tls_fail(&self, fail: TLSFail) {
        let runners = self.tls_jails.read().unwrap().clone();
        let Some(addr) = fail.addr else {
            return;
        };
        let addr = unmap(addr);
        let line = || format!("{} {:?}", fail.kind, fail.reason);
        for runner in runners {
            if runner.matches_tls(&fail) {
                runner.record(addr, &line);
            }
        }
    }
}

/// 与 Go `Module.Routes` 对应的路由描述符，顺序与注册顺序一致。
pub fn routes() -> Vec<Route> {
    vec![
        Route::new("GET", "jails").scoped(SCOPE_READ),
        Route::new("POST", "jails").scoped(SCOPE_WRITE),
        Route::new("POST", "jails/{key}/copy").scoped(SCOPE_WRITE),
        Route::new("PUT", "jails/{key}").scoped(SCOPE_WRITE),
        Route::new("DELETE", "jails/{key}").scoped(SCOPE_WRITE),
        Route::new("PUT", "jails/{key}/enable").scoped(SCOPE_WRITE),
        Route::new("PUT", "jails-order").scoped(SCOPE_WRITE),
        Route::new("PUT", "jails-enable").scoped(SCOPE_WRITE),
        Route::new("POST", "jails-delete").scoped(SCOPE_WRITE),
        Route::new("PUT", "jails-group").scoped(SCOPE_WRITE),
        Route::new("GET", "presets").scoped(SCOPE_READ),
        Route::new("POST", "jails/test").scoped(SCOPE_WRITE),
        Route::new("GET", "status").scoped(SCOPE_READ),
        Route::new("GET", "settings").scoped(SCOPE_READ),
        Route::new("PUT", "settings").scoped(SCOPE_WRITE),
        Route::new("GET", "bans").scoped(SCOPE_READ),
        Route::new("POST", "bans").scoped(SCOPE_WRITE),
        Route::new("DELETE", "bans").scoped(SCOPE_WRITE),
        Route::new("GET", "firewall/rules").scoped(SCOPE_READ),
    ]
}

/// 实现 `gately_module::Module` 的 guard 模块外壳。
pub struct GuardModule {
    runtime: Module,
    config_dir: PathBuf,
    initialized: bool,
    started: bool,
}

impl Default for GuardModule {
    fn default() -> Self {
        Self::new()
    }
}

impl GuardModule {
    pub fn new() -> Self {
        Self {
            runtime: Module::with_default_store(),
            config_dir: PathBuf::new(),
            initialized: false,
            started: false,
        }
    }

    pub fn runtime(&self) -> &Module {
        &self.runtime
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }
}

impl ModuleTrait for GuardModule {
    fn id(&self) -> &'static str {
        ID
    }

    fn title(&self) -> &'static str {
        TITLE
    }

    fn init(&mut self, env: &Env) -> Result<(), ModuleError> {
        self.config_dir = env.config_dir.clone();
        let store = ConfigStore::open(env.config_dir.clone())
            .map_err(|err| ModuleError(err.to_string()))?;
        self.runtime.load_config(&store).map_err(ModuleError)?;
        self.initialized = true;
        Ok(())
    }

    fn start(&mut self, runtime: &ModuleRuntime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".to_owned()));
        }
        if !self.initialized {
            return Err(ModuleError("guard 模块尚未初始化".to_owned()));
        }
        self.runtime.start();
        self.started = true;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        if self.started {
            self.runtime.stop();
            self.started = false;
        }
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        routes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gately_guardrules::{DEFAULT_FIND_TIME, DEFAULT_MAX_RETRY, SOURCE_FILE};
    use gately_webprobe::{
        report, report_tls, tls_enabled, TLS_ALERT, TLS_EOF, TLS_NO_CERT, TLS_PROTOCOL, TLS_RESET,
    };
    use std::sync::atomic::AtomicUsize;
    use std::sync::MutexGuard;

    fn addr(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn test_lock() -> MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|error| error.into_inner())
    }

    struct ResetHandlers;

    impl Drop for ResetHandlers {
        fn drop(&mut self) {
            set_handler(None);
            set_tls_handler(None);
        }
    }

    #[test]
    fn firewall_runtime_starts_and_stops_with_module() {
        let _guard = test_lock();
        let _reset = ResetHandlers;
        let module = Module::new(Arc::new(Store::new()));

        module.start();
        {
            let state = module.state.lock().unwrap();
            assert!(state.firewall.is_some());
            assert!(state.firewall_thread.is_some());
            assert!(state.handshake.is_none());
        }
        assert!(module.firewall_status().enabled);

        module.stop();
        let state = module.state.lock().unwrap();
        assert!(state.firewall.is_none());
        assert!(state.firewall_thread.is_none());
        assert!(state.handshake.is_none());
        assert!(state.user_trap.is_none());
    }

    #[test]
    fn enabling_trap_starts_handshake_listener() {
        use std::net::TcpListener;

        let _guard = test_lock();
        let _reset = ResetHandlers;

        let module = Module::new(Arc::new(Store::new()));
        for _ in 0..8 {
            let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let port = probe.local_addr().unwrap().port();
            drop(probe);
            let mut settings = Settings::default();
            settings.trap.enable = true;
            settings.trap.ports = port.to_string();
            settings.scan.enable = true;
            module.set_settings(settings);
            module.start();
            let ready = {
                let state = module.state.lock().unwrap();
                state.handshake.is_some() && state.user_trap.is_some()
            };
            if ready {
                break;
            }
            module.stop();
        }
        {
            let state = module.state.lock().unwrap();
            assert!(state.handshake.is_some());
            assert!(state.user_trap.is_some());
        }

        module.stop();
        let state = module.state.lock().unwrap();
        assert!(state.handshake.is_none());
        assert!(state.user_trap.is_none());
    }

    #[test]
    fn parse_port_ranges_normalize() {
        let ranges = parse_port_ranges("3389, 23，5900-5902\n5901-5905 24").unwrap();
        assert_eq!(format_port_ranges(&ranges), "23-24,3389,5900-5905");
        assert_eq!(
            ranges
                .iter()
                .map(|range| usize::from(range.hi) - usize::from(range.lo) + 1)
                .sum::<usize>(),
            9
        );
        for bad in ["0", "70000", "10-5", "a", "1-"] {
            assert!(parse_port_ranges(bad).is_err(), "{bad} 应校验失败");
        }
    }

    #[test]
    fn settings_validate() {
        let mut settings = Settings::default();
        settings.validate().unwrap();
        assert_eq!(settings.trap.ports, DEFAULT_TRAP_PORTS);
        settings.ignore_list = vec![
            " 203.0.113.0/24 ".to_owned(),
            String::new(),
            "2001:db8::1".to_owned(),
        ];
        settings.trap.ports = "3389 23".to_owned();
        settings.validate().unwrap();
        assert_eq!(settings.ignore_list, vec!["203.0.113.0/24", "2001:db8::1"]);
        assert_eq!(settings.trap.ports, "23,3389");

        let local = [Prefix::parse("2001:db8:aa:bb::/64").unwrap()];
        let ignore = settings.ignore_set(&local);
        for (value, want) in [
            ("192.168.1.1", true),
            ("100.100.1.1", true),
            ("203.0.113.9", true),
            ("2001:db8::1", true),
            ("2001:db8::77", true),
            ("2001:db8:0:1::1", false),
            ("2001:db8:aa:bb::9", true),
            ("8.8.8.8", false),
            ("127.0.0.1", true),
        ] {
            assert_eq!(ignore.contains(addr(value)), want, "白名单判断 {value}");
        }

        for seconds in [-1, 0, 60, MAX_BAN_SECONDS] {
            let mut ok = Settings::default();
            ok.trap.ban_seconds = seconds;
            ok.scan.ban_seconds = seconds;
            assert!(ok.validate().is_ok(), "封禁时长 {seconds} 应合法");
        }
        for seconds in [-2, 59, MAX_BAN_SECONDS + 1] {
            let mut bad = Settings::default();
            bad.trap.ban_seconds = seconds;
            assert!(bad.validate().is_err(), "诱饵封禁时长 {seconds} 应报错");
            let mut bad = Settings::default();
            bad.scan.ban_seconds = seconds;
            assert!(bad.validate().is_err(), "扫描封禁时长 {seconds} 应报错");
        }

        let mut bad = Settings {
            ignore_list: vec!["x".to_owned()],
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
        let mut bad = Settings {
            max_ban_seconds: 100,
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
        let mut bad = Settings {
            trap: TrapSettings {
                enable: true,
                ports: String::new(),
                ..TrapSettings::default()
            },
            ..Settings::default()
        };
        assert!(bad.validate().is_err());

        let permanent = settings.ban_options(-1, "reason", "source");
        assert!(permanent.permanent);
        assert_eq!(permanent.reason, "reason");
        let default = settings.ban_options(0, "reason", "source");
        assert_eq!(
            default.duration,
            Duration::from_secs(settings.ban_seconds as u64)
        );
        assert!(default.increment);
        assert_eq!(
            default.max_duration,
            Duration::from_secs(settings.max_ban_seconds as u64)
        );
    }

    #[test]
    fn event_jail_bans() {
        let _guard = test_lock();
        let _reset = ResetHandlers;
        let store = Arc::new(Store::new());
        let module = Module::new(Arc::clone(&store));
        module.start();

        let mut jail = Jail {
            key: "j1".to_owned(),
            name: "admin".to_owned(),
            enable: true,
            source: SOURCE_EVENT.to_owned(),
            target: AUTH_FAILED.to_owned(),
            max_retry: 3,
            find_time: 60,
            ..Jail::default()
        };
        jail.validate().unwrap();
        module.upsert_jail(jail.clone());

        let event = |kind: &str, ip: &str| module.on_event(Event::new(kind, ip));
        for _ in 0..5 {
            event(AUTH_FAILED, "192.168.1.9");
        }
        event(AUTH_FAILED, "203.0.113.7:5555");
        event(AUTH_FAILED, "203.0.113.7");
        assert!(!store.banned(addr("203.0.113.7")));
        event(AUTH_FAILED, "203.0.113.7");

        let ban = store.get("203.0.113.7").unwrap();
        assert_eq!(ban.source, format!("{SOURCE_JAIL_PREFIX}j1"));
        assert!(!ban.permanent());
        assert!(!store.banned(addr("192.168.1.9")));
        for _ in 0..5 {
            event(WAF_BLOCKED, "198.51.100.1:443");
        }
        assert!(!store.banned(addr("198.51.100.1")));

        let view = module.jail_view(&jail);
        assert_eq!(view.matches, 8);
        assert_eq!(view.bans, 1);
        assert_eq!(view.active, 1);
        assert!(view.running);
        module.stop();
    }

    #[test]
    fn web_jail_bans() {
        let _guard = test_lock();
        let _reset = ResetHandlers;
        let store = Arc::new(Store::new());
        let module = Module::new(Arc::clone(&store));
        module.start();

        let mut jail = Jail {
            key: "w1".to_owned(),
            name: "probe".to_owned(),
            enable: true,
            source: SOURCE_WEB.to_owned(),
            target: "l1".to_owned(),
            filter: "/x/*".to_owned(),
            max_retry: 3,
            find_time: 60,
            ..Jail::default()
        };
        jail.validate().unwrap();
        module.upsert_jail(jail.clone());

        let hit = |ip: &str, listener: &str, path: &str, status: i32| {
            report(Hit {
                addr: Some(addr(ip)),
                listener: listener.to_owned(),
                method: "GET".to_owned(),
                host: "a.example.com".to_owned(),
                path: path.to_owned(),
                status,
                ..Hit::default()
            });
        };
        for _ in 0..5 {
            hit("203.0.113.9", "l2", "/x/1", 404);
            hit("203.0.113.9", "l1", "/y", 404);
            hit("203.0.113.9", "l1", "/x/1", 200);
        }
        assert!(!store.banned(addr("203.0.113.9")));
        hit("203.0.113.9", "l1", "/x/1", 404);
        hit("203.0.113.9", "l1", "/x/2", 444);
        assert!(!store.banned(addr("203.0.113.9")));
        hit("::ffff:203.0.113.9", "l1", "/x/3", 404);
        let ban = store.get("203.0.113.9").unwrap();
        assert_eq!(ban.source, format!("{SOURCE_JAIL_PREFIX}w1"));
        assert!(ban.reason.contains("/x/3"));

        for _ in 0..5 {
            hit("192.168.1.5", "l1", "/x/1", 404);
        }
        assert!(!store.banned(addr("192.168.1.5")));

        jail.enable = false;
        module.upsert_jail(jail);
        for _ in 0..5 {
            hit("198.51.100.3", "l1", "/x/1", 404);
        }
        assert!(!store.banned(addr("198.51.100.3")));
        module.remove_jail("w1");
        assert_eq!(module.web_jail_count(), 0);

        let mut decoy = Jail {
            key: "w2".to_owned(),
            name: "decoy".to_owned(),
            enable: true,
            source: SOURCE_WEB.to_owned(),
            filter: "*/.env".to_owned(),
            max_retry: 1,
            find_time: 60,
            any_status: true,
            ..Jail::default()
        };
        decoy.validate().unwrap();
        module.upsert_jail(decoy);
        hit("198.51.100.4", "any", "//.env", 200);
        assert!(store.banned(addr("198.51.100.4")));

        module.stop();
        hit("198.51.100.5", "any", "/.env", 200);
        assert!(!store.banned(addr("198.51.100.5")));
        assert_eq!(module.web_jail_count(), 0);
    }

    #[test]
    fn tls_jail_bans() {
        let _guard = test_lock();
        let _reset = ResetHandlers;
        let store = Arc::new(Store::new());
        let module = Module::new(Arc::clone(&store));
        module.start();
        assert!(!tls_enabled());

        let mut jail = Jail {
            key: "t1".to_owned(),
            name: "tls".to_owned(),
            enable: true,
            source: SOURCE_TLS.to_owned(),
            target: "l1".to_owned(),
            filter: "eof\nreset".to_owned(),
            max_retry: 3,
            find_time: 60,
            ..Jail::default()
        };
        jail.validate().unwrap();
        module.upsert_jail(jail.clone());
        assert!(tls_enabled());

        let fail = |ip: &str, listener: &str, kind: &'static str| {
            report_tls(TLSFail {
                addr: Some(addr(ip)),
                listener: listener.to_owned(),
                kind,
                reason: format!("reason {kind}"),
            });
        };
        for _ in 0..6 {
            fail("203.0.113.20", "l2", TLS_EOF);
            fail("203.0.113.20", "l1", TLS_PROTOCOL);
            fail("203.0.113.20", "l1", TLS_ALERT);
        }
        assert!(!store.banned(addr("203.0.113.20")));
        fail("203.0.113.20", "l1", TLS_EOF);
        fail("::ffff:203.0.113.20", "l1", TLS_RESET);
        assert!(!store.banned(addr("203.0.113.20")));
        fail("203.0.113.20", "l1", TLS_EOF);
        let ban = store.get("203.0.113.20").unwrap();
        assert_eq!(ban.source, format!("{SOURCE_JAIL_PREFIX}t1"));
        assert!(ban.reason.contains("TLS 握手失败"));

        for _ in 0..5 {
            fail("192.168.1.9", "l1", TLS_EOF);
        }
        assert!(!store.banned(addr("192.168.1.9")));

        let mut nocert = Jail {
            key: "t2".to_owned(),
            name: "tls2".to_owned(),
            enable: true,
            source: SOURCE_TLS.to_owned(),
            filter: "nocert".to_owned(),
            max_retry: 1,
            find_time: 60,
            ..Jail::default()
        };
        nocert.validate().unwrap();
        module.upsert_jail(nocert);
        report_tls(TLSFail {
            addr: Some(addr("198.51.100.8")),
            kind: TLS_NO_CERT,
            reason: "x\nfake".to_owned(),
            ..TLSFail::default()
        });
        let ban = store.get("198.51.100.8").unwrap();
        assert!(!ban.reason.contains('\n'));

        jail.enable = false;
        module.upsert_jail(jail);
        for _ in 0..5 {
            fail("198.51.100.3", "l1", TLS_EOF);
        }
        assert!(!store.banned(addr("198.51.100.3")));
        module.remove_jail("t1");
        module.remove_jail("t2");
        assert_eq!(module.tls_jail_count(), 0);
        assert!(!tls_enabled());

        module.stop();
        assert!(!tls_enabled());
    }

    #[test]
    fn module_routes_match_go_contract() {
        let all = routes();
        assert_eq!(all.len(), 19);
        assert_eq!(all[0], Route::new("GET", "jails").scoped(SCOPE_READ));
        assert_eq!(all[9], Route::new("PUT", "jails-group").scoped(SCOPE_WRITE));
        assert_eq!(
            all[11],
            Route::new("POST", "jails/test").scoped(SCOPE_WRITE)
        );
        assert_eq!(
            all[18],
            Route::new("GET", "firewall/rules").scoped(SCOPE_READ)
        );
        assert!(all.iter().all(|route| route.scope.is_some()));
        assert_eq!(
            all.iter()
                .filter(|route| route.scope == Some(SCOPE_WRITE))
                .count(),
            13
        );
    }

    #[test]
    fn manual_ban_validates_like_go() {
        let store = Store::new();
        let settings = Settings::default();
        let entry =
            manual_ban(&store, "198.51.100.0/24", -1, "", "203.0.113.1", &settings).unwrap();
        assert!(entry.permanent());
        assert_eq!(entry.reason, "手动封禁");
        assert_eq!(entry.source, SOURCE_MANUAL);
        assert!(store.banned(addr("198.51.100.77")));

        assert_eq!(
            manual_ban(&store, "203.0.113.1", 0, "", "203.0.113.1", &settings),
            Err(ManualBanError::RequesterAddress)
        );
        let private = manual_ban(&store, "10.0.0.1", 60, "", "203.0.113.1", &settings).unwrap();
        assert_eq!(private.key, "10.0.0.1");
        for key in ["127.0.0.1", "::1", "0.0.0.0/8"] {
            assert_eq!(
                manual_ban(&store, key, 60, "", "203.0.113.1", &settings),
                Err(ManualBanError::LoopbackOrUnspecified),
                "{key} 应被拒绝"
            );
        }
        for seconds in [-2, 59, MAX_BAN_SECONDS + 1] {
            assert_eq!(
                manual_ban(
                    &store,
                    "198.51.100.1",
                    seconds,
                    "",
                    "203.0.113.1",
                    &settings
                ),
                Err(ManualBanError::InvalidDuration)
            );
        }
        assert_eq!(
            manual_ban(&store, "x", 60, "", "203.0.113.1", &settings),
            Err(ManualBanError::InvalidKey(BanError::InvalidKey))
        );

        let entry = manual_ban(
            &store,
            "198.51.100.5",
            60,
            "  x  ",
            "203.0.113.1",
            &settings,
        )
        .unwrap();
        assert_eq!(entry.reason, "x");
        store.unban("198.51.100.5");
        let again = manual_ban(&store, "198.51.100.5", 60, "", "203.0.113.1", &settings).unwrap();
        assert_eq!(
            again.until.unwrap().duration_since(again.created).unwrap(),
            Duration::from_secs(60)
        );
    }

    #[test]
    fn ban_views_and_remove_ban() {
        let store = Arc::new(Store::new());
        let module = Module::new(Arc::clone(&store));
        module.upsert_jail(Jail {
            key: "j1".to_owned(),
            name: "admin".to_owned(),
            source: SOURCE_EVENT.to_owned(),
            target: AUTH_FAILED.to_owned(),
            ..Jail::default()
        });
        store
            .ban(
                "203.0.113.9",
                Options {
                    duration: Duration::from_secs(3600),
                    source: format!("{SOURCE_JAIL_PREFIX}j1"),
                    ..Options::default()
                },
            )
            .unwrap();
        let views = module.ban_views();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].entry.key, "203.0.113.9");
        assert_eq!(views[0].jail, "admin");

        let entry = module
            .manual_ban("2001:db8::1", 60, "", "203.0.113.1")
            .unwrap();
        assert_eq!(entry.key, "2001:db8::/64");
        assert!(module.remove_ban("2001:db8::1"));
        assert!(!store.banned(addr("2001:db8::1")));
        assert!(!module.remove_ban("2001:db8::1"));
    }

    #[test]
    fn log_lines_count_and_ban() {
        let _guard = test_lock();
        let _reset = ResetHandlers;
        let store = Arc::new(Store::new());
        let module = Module::new(Arc::clone(&store));
        module.start();

        let mut jail = Jail {
            key: "l1".to_owned(),
            name: "ssh".to_owned(),
            enable: true,
            source: SOURCE_FILE.to_owned(),
            target: "/var/log/auth.log".to_owned(),
            filter: "from <HOST> port".to_owned(),
            max_retry: 3,
            find_time: 60,
            ..Jail::default()
        };
        jail.validate().unwrap();
        module.upsert_jail(jail.clone());

        let line = |ip: &str| format!("auth failure from {ip} port 22");
        for _ in 0..5 {
            module.on_log_line("l1", &line("192.168.1.5"));
        }
        assert!(!store.banned(addr("192.168.1.5")));
        module.on_log_line("other", &line("203.0.113.5"));
        assert!(!store.banned(addr("203.0.113.5")));
        module.on_log_line("l1", &line("203.0.113.5"));
        module.on_log_line("l1", &line("203.0.113.5"));
        assert!(!store.banned(addr("203.0.113.5")));
        module.on_log_line("l1", &line("203.0.113.5"));
        let ban = store.get("203.0.113.5").unwrap();
        assert_eq!(ban.source, format!("{SOURCE_JAIL_PREFIX}l1"));
        assert!(ban.reason.contains("失败 3 次"));
        assert_eq!(module.jail_view(&jail).matches, 8);

        jail.enable = false;
        module.upsert_jail(jail);
        for _ in 0..5 {
            module.on_log_line("l1", &line("198.51.100.5"));
        }
        assert!(!store.banned(addr("198.51.100.5")));
        module.stop();
    }

    fn request(source: &str, filter: &str, ignore: &str, lines: &str) -> TestRequest {
        TestRequest {
            source: source.to_owned(),
            filter: filter.to_owned(),
            ignore: ignore.to_owned(),
            lines: lines.to_owned(),
        }
    }

    #[test]
    fn tests_web_and_tls_rules() {
        let settings = Settings::default();
        let web = test_jail(
            &request(SOURCE_WEB, "/x/*", "", "/x/1\n/y\n/x/2"),
            &settings,
            &[],
        )
        .unwrap();
        assert_eq!(web.len(), 3);
        assert_eq!(web[0].line, "/x/1");
        assert!(web[0].matched);
        assert!(!web[1].matched);
        assert!(web[2].matched);

        let tls = test_jail(
            &request(
                SOURCE_TLS,
                "eof\nprotocol",
                "",
                "EOF\nclient sent an HTTP request to an HTTPS server\nremote error: tls: bad certificate",
            ),
            &settings,
            &[],
        )
        .unwrap();
        assert_eq!(tls.len(), 3);
        assert_eq!(tls[0].kind, TLS_EOF);
        assert!(tls[0].matched);
        assert_eq!(tls[1].kind, TLS_PROTOCOL);
        assert!(tls[1].matched);
        assert_eq!(tls[2].kind, TLS_ALERT);
        assert!(!tls[2].matched);
    }

    #[test]
    fn tests_log_rules_and_limits() {
        let module = Module::new(Arc::new(Store::new()));
        let got = module
            .test_jail(&request(
                SOURCE_FILE,
                "from <HOST>",
                "trusted",
                "fail from 1.2.3.4 port 22\nfail from 192.168.1.5 port 22 trusted\nfail from 192.168.1.9 port 22",
            ))
            .unwrap();
        assert_eq!(got.len(), 3);
        assert!(got[0].matched);
        assert_eq!(got[0].host, "1.2.3.4");
        assert!(!got[0].ignored);
        assert!(!got[1].matched);
        assert!(got[2].matched);
        assert!(got[2].ignored);

        let lines = (0..1001)
            .map(|index| format!("/x/{index}"))
            .collect::<Vec<_>>()
            .join("\n");
        let got = module
            .test_jail(&request(SOURCE_WEB, "/x/*", "", &lines))
            .unwrap();
        assert_eq!(got.len(), 1000);
        assert!(module
            .test_jail(&request(SOURCE_FILE, "", "", "from <HOST>"))
            .is_err());
    }

    #[test]
    fn save_scheduler_debounces() {
        let scheduler = Arc::new(SaveScheduler::new(SAVE_DELAY));
        let calls = Arc::new(AtomicUsize::new(0));
        let sink = Arc::clone(&calls);
        let runner = Arc::clone(&scheduler);
        let handle = std::thread::spawn(move || {
            runner.run(move || {
                sink.fetch_add(1, Ordering::SeqCst);
            });
        });
        scheduler.schedule();
        std::thread::sleep(SAVE_DELAY * 4);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        scheduler.schedule();
        scheduler.schedule();
        std::thread::sleep(SAVE_DELAY * 4);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        scheduler.stop();
        handle.join().unwrap();
    }

    fn temp_config_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-guard-{label}-{nanos}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn wait_for_bans(path: &Path, predicate: impl Fn(&[String]) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = std::fs::read_to_string(path).unwrap_or_default();
            let keys = bans_json_keys(&text);
            if predicate(&keys) {
                return;
            }
            assert!(Instant::now() < deadline, "等待封禁表写入超时: {text}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn bans_json_keys(text: &str) -> Vec<String> {
        let value: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
        value
            .get("bans")
            .and_then(serde_json::Value::as_array)
            .map(|entries| {
                entries
                    .iter()
                    .filter_map(|entry| entry.get("key").and_then(serde_json::Value::as_str))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn config_load_save_and_fallback() {
        let dir = temp_config_dir("config");
        let store = ConfigStore::open(dir.clone()).unwrap();
        let settings = Settings {
            ignore_list: vec!["203.0.113.0/24".to_owned()],
            trap: TrapSettings {
                ports: "3389 23".to_owned(),
                ..TrapSettings::default()
            },
            ..Settings::default()
        };
        let config = FileConfig {
            settings,
            jails: vec![Jail {
                key: "j1".to_owned(),
                name: "probe".to_owned(),
                enable: true,
                source: SOURCE_FILE.to_owned(),
                target: "/var/log/x".to_owned(),
                filter: "from <HOST>".to_owned(),
                ..Jail::default()
            }],
        };
        let bytes = serde_json::to_vec(&config).unwrap();
        store.save_raw(ID, &bytes).unwrap();

        let module = Module::new(Arc::new(Store::new()));
        module.load_config(&store).unwrap();
        assert_eq!(module.settings().trap.ports, "23,3389");
        let loaded = module.config();
        assert_eq!(loaded.jails[0].max_retry, DEFAULT_MAX_RETRY);
        assert_eq!(loaded.jails[0].find_time, DEFAULT_FIND_TIME);
        module.save_config().unwrap();
        let saved = store.load_raw(ID).unwrap().unwrap();
        let text = String::from_utf8(saved).unwrap();
        assert!(text.starts_with("{\n  \"settings\": {"));
        assert!(text.ends_with('\n'));
        assert_eq!(serde_json::from_str::<FileConfig>(&text).unwrap(), loaded);

        let again = Module::new(Arc::new(Store::new()));
        again.load_config(&store).unwrap();
        assert_eq!(again.config(), loaded);

        let invalid = serde_json::json!({"settings": {"banSeconds": 5}, "jails": []});
        store.save_raw(ID, invalid.to_string().as_bytes()).unwrap();
        module.load_config(&store).unwrap();
        assert_eq!(module.settings().ban_seconds, DEFAULT_BAN_SECONDS);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn config_missing_file_uses_defaults() {
        let dir = temp_config_dir("missing");
        let store = ConfigStore::open(dir.clone()).unwrap();
        let module = Module::new(Arc::new(Store::new()));
        module.load_config(&store).unwrap();
        assert_eq!(module.config(), FileConfig::default());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn update_settings_rolls_back_on_save_failure() {
        let dir = temp_config_dir("rollback");
        let store = ConfigStore::open(dir.clone()).unwrap();
        let module = Module::new(Arc::new(Store::new()));
        module.load_config(&store).unwrap();
        std::fs::create_dir(store.path(ID).unwrap()).unwrap();
        let before = module.settings();

        let settings = Settings {
            ban_seconds: 3600,
            ..Settings::default()
        };
        assert!(module.update_settings(settings).is_err());
        assert_eq!(module.settings(), before);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bans_json_round_trip() {
        let dir = temp_config_dir("bans");
        let store = ConfigStore::open(dir.clone()).unwrap();
        let module = Module::new(Arc::new(Store::new()));
        module.load_config(&store).unwrap();
        module
            .store
            .ban(
                "198.51.100.77",
                Options {
                    duration: Duration::from_secs(3600),
                    reason: "r".to_owned(),
                    source: "trap".to_owned(),
                    force: true,
                    ..Options::default()
                },
            )
            .unwrap();
        module.save_bans();

        let path = dir.join(ID).join("bans.json");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains('\n'));
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["bans"][0]["key"], "198.51.100.77");
        assert!(value["bans"][0]["until"].is_string());
        assert!(value.get("offenses").is_some());

        let restored = Module::new(Arc::new(Store::new()));
        restored.load_config(&store).unwrap();
        restored.load_bans();
        assert!(restored.store.banned("198.51.100.77".parse().unwrap()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bans_save_debounce_and_expiry() {
        let _guard = test_lock();
        let _reset = ResetHandlers;
        let dir = temp_config_dir("bans-delay");
        let store = ConfigStore::open(dir.clone()).unwrap();
        let module = Module::new(Arc::new(Store::new()));
        module.load_config(&store).unwrap();
        module.start();
        let path = dir.join(ID).join("bans.json");
        let ban = |key: &str, duration: Duration| {
            module
                .store
                .ban(
                    key,
                    Options {
                        duration,
                        source: "trap".to_owned(),
                        force: true,
                        ..Options::default()
                    },
                )
                .unwrap();
        };

        ban("198.51.100.9", Duration::from_millis(50));
        ban("203.0.113.50", Duration::from_secs(3600));
        assert_eq!(module.store.export().0.len(), 2);
        wait_for_bans(&path, |keys| {
            keys.iter().any(|key| key == "198.51.100.9")
                && keys.iter().any(|key| key == "203.0.113.50")
        });
        let first = std::fs::read_to_string(&path).unwrap();
        assert!(!first.contains('\n'));

        std::thread::sleep(Duration::from_millis(80));
        let expired = module.store.prune();
        assert!(expired.iter().any(|entry| entry.key == "198.51.100.9"));
        std::thread::sleep(SAVE_DELAY * 4);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), first);

        module.store.unban("203.0.113.50");
        wait_for_bans(&path, |keys| !keys.iter().any(|key| key == "203.0.113.50"));
        let keys = bans_json_keys(&std::fs::read_to_string(&path).unwrap());
        assert!(!keys.iter().any(|key| key == "198.51.100.9"));

        ban("198.51.100.10", Duration::from_millis(50));
        wait_for_bans(&path, |keys| keys.iter().any(|key| key == "198.51.100.10"));
        std::thread::sleep(Duration::from_millis(80));
        module.store.prune();
        module.stop();
        let keys = bans_json_keys(&std::fs::read_to_string(&path).unwrap());
        assert!(!keys.iter().any(|key| key == "198.51.100.10"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
