//! Go 版 `internal/banlist` 的进程内 IP 封禁表核心。
//!
//! 这里实现键规范化、封禁/解封、过期清理、递增封禁、忽略名单、导入导出与双堆淘汰。
//! 依赖 socket 的 `Listener` 包装延后到网络层迁移时实现。

use gately_iplist::{unmap, Prefix};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SOURCE_MANUAL: &str = "manual";
pub const SOURCE_WEB: &str = "webservice";
pub const SOURCE_TRAP: &str = "trap";
pub const SOURCE_SCAN: &str = "scan";
pub const SOURCE_JAIL_PREFIX: &str = "jail:";

pub const DEFAULT_LIMIT: usize = 32_768;

const OFFENSE_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const DEFAULT_MAX_DURATION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const EVICT_COMPACT_SLACK: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BanError {
    InvalidKey,
    ZoneNotAllowed,
    AllAddresses,
    Ignored,
    Full,
}

impl fmt::Display for BanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidKey => "IP 地址或网段格式无效",
            Self::ZoneNotAllowed => "IP 地址不能带区域标识",
            Self::AllAddresses => "不能封禁全部地址",
            Self::Ignored => "该地址在白名单中，不会被封禁",
            Self::Full => "封禁表已满（全部为永久或手动封禁），未加入新的自动封禁",
        };
        f.write_str(message)
    }
}

impl std::error::Error for BanError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    #[serde(default)]
    pub key: String,
    /// `None` 表示永久封禁。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "optional_rfc3339_time"
    )]
    pub until: Option<SystemTime>,
    #[serde(default = "unix_epoch", with = "rfc3339_time")]
    pub created: SystemTime,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub count: i32,
}

impl Entry {
    pub fn permanent(&self) -> bool {
        self.until.is_none()
    }

    pub fn expired(&self, now: SystemTime) -> bool {
        self.until.is_some_and(|until| now >= until)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Offense {
    pub count: i32,
    #[serde(with = "rfc3339_time")]
    pub last: SystemTime,
}

impl Default for Offense {
    fn default() -> Self {
        Self {
            count: 0,
            last: UNIX_EPOCH,
        }
    }
}

fn unix_epoch() -> SystemTime {
    UNIX_EPOCH
}

fn split_system_time(time: SystemTime) -> (i64, u32) {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => (duration.as_secs() as i64, duration.subsec_nanos()),
        Err(error) => {
            let duration = error.duration();
            let secs = duration.as_secs() as i64;
            let nanos = duration.subsec_nanos();
            if nanos == 0 {
                (-secs, 0)
            } else {
                (-(secs + 1), 1_000_000_000 - nanos)
            }
        }
    }
}

fn system_time_from_parts(secs: i64, nanos: u32) -> SystemTime {
    if secs >= 0 {
        UNIX_EPOCH + Duration::new(secs as u64, nanos)
    } else {
        UNIX_EPOCH - Duration::from_secs(secs.unsigned_abs()) + Duration::from_nanos(nanos as u64)
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    (
        year + if month <= 2 { 1 } else { 0 },
        month as u32,
        day as u32,
    )
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// 以 Go JSON 时间格式输出 UTC RFC3339 字符串。
pub fn format_rfc3339(time: SystemTime) -> Result<String, String> {
    let (secs, nanos) = split_system_time(time);
    let days = secs.div_euclid(86_400);
    let seconds_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    if !(1..=9999).contains(&year) {
        return Err(format!("时间超出 RFC3339 范围: {time:?}"));
    }
    let hour = seconds_of_day / 3600;
    let minute = seconds_of_day % 3600 / 60;
    let second = seconds_of_day % 60;
    let mut out = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    if nanos != 0 {
        let fraction = format!("{nanos:09}");
        out.push('.');
        out.push_str(fraction.trim_end_matches('0'));
    }
    out.push('Z');
    Ok(out)
}

/// 解析 UTC RFC3339 字符串，兼容 Go 的零值时间。
pub fn parse_rfc3339(value: &str) -> Result<SystemTime, String> {
    if is_go_zero_rfc3339(value) {
        return Ok(UNIX_EPOCH);
    }
    let bytes = value.as_bytes();
    let invalid = || format!("无效 RFC3339 时间: {value}");
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(invalid());
    }
    let digits = |range: std::ops::Range<usize>| -> Result<u32, String> {
        value
            .get(range)
            .filter(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|part| part.parse::<u32>().ok())
            .ok_or_else(&invalid)
    };
    let year = i64::from(digits(0..4)?);
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    let hour = digits(11..13)?;
    let minute = digits(14..16)?;
    let second = digits(17..19)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(invalid());
    }
    let mut index = 19;
    let mut nanos = 0u32;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while bytes.get(index).is_some_and(|byte| byte.is_ascii_digit()) {
            index += 1;
        }
        if index == start {
            return Err(invalid());
        }
        let fraction = &value[start..index];
        let taken = fraction.len().min(9);
        nanos = fraction[..taken].parse::<u32>().map_err(|_| invalid())?;
        for _ in taken..9 {
            nanos *= 10;
        }
    }
    let offset = match bytes.get(index) {
        Some(b'Z') => {
            index += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            if index + 6 > bytes.len() || bytes[index + 3] != b':' {
                return Err(invalid());
            }
            let hours = i64::from(digits(index + 1..index + 3)?);
            let minutes = i64::from(digits(index + 4..index + 6)?);
            index += 6;
            let offset = hours * 3600 + minutes * 60;
            if *sign == b'-' {
                -offset
            } else {
                offset
            }
        }
        _ => return Err(invalid()),
    };
    if index != bytes.len() {
        return Err(invalid());
    }
    let local = days_from_civil(year, month, day) * 86_400
        + i64::from(hour) * 3600
        + i64::from(minute) * 60
        + i64::from(second);
    Ok(system_time_from_parts(local - offset, nanos))
}

fn is_go_zero_rfc3339(value: &str) -> bool {
    if !value.starts_with("0001-01-01T00:00:00") {
        return false;
    }
    let mut rest = &value[19..];
    if let Some(stripped) = rest.strip_prefix('.') {
        let digits = stripped
            .bytes()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digits == 0 || !stripped[..digits].bytes().all(|byte| byte == b'0') {
            return false;
        }
        rest = &stripped[digits..];
    }
    matches!(rest, "Z" | "+00:00" | "-00:00")
}

mod rfc3339_time {
    use super::{format_rfc3339, parse_rfc3339, SystemTime};
    use serde::{de, ser, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(time: &SystemTime, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format_rfc3339(*time).map_err(ser::Error::custom)?)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SystemTime, D::Error> {
        let value = String::deserialize(deserializer)?;
        parse_rfc3339(&value).map_err(de::Error::custom)
    }
}

mod optional_rfc3339_time {
    use super::{is_go_zero_rfc3339, parse_rfc3339, rfc3339_time, SystemTime};
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        time: &Option<SystemTime>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match time {
            Some(time) => rfc3339_time::serialize(time, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<SystemTime>, D::Error> {
        let Some(value) = Option::<String>::deserialize(deserializer)? else {
            return Ok(None);
        };
        if is_go_zero_rfc3339(&value) {
            return Ok(None);
        }
        parse_rfc3339(&value).map(Some).map_err(de::Error::custom)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub duration: Duration,
    pub permanent: bool,
    pub reason: String,
    pub source: String,
    pub increment: bool,
    pub max_duration: Duration,
    pub force: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Change {
    pub added: Vec<Entry>,
    pub removed: Vec<Entry>,
    pub evicted: Vec<Entry>,
    pub expired: bool,
}

fn max_bits(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

/// 返回地址的封禁键：IPv4 为地址本身，IPv6 按 /64 聚合。
pub fn key_for(addr: IpAddr) -> String {
    let addr = unmap(addr);
    match addr {
        IpAddr::V4(_) => addr.to_string(),
        IpAddr::V6(_) => Prefix::from_parts(addr, 64).masked().to_string(),
    }
}

fn unmap_bits(addr: IpAddr) -> u8 {
    if matches!(addr, IpAddr::V6(_)) {
        if let IpAddr::V6(v6) = addr {
            if v6.to_ipv4_mapped().is_some() {
                return 96;
            }
        }
    }
    0
}

/// 把用户输入的 IP 或 CIDR 规范化为封禁键。
pub fn parse_key(value: &str) -> Result<String, BanError> {
    let value = value.trim();
    if value.contains('%') {
        return Err(BanError::ZoneNotAllowed);
    }
    if let Ok(addr) = value.parse::<IpAddr>() {
        return Ok(key_for(addr));
    }
    let prefix = Prefix::parse(value).map_err(|_| BanError::InvalidKey)?;
    let addr = prefix.addr();
    let bits = prefix.bits();
    let subtract = unmap_bits(addr);
    if bits < subtract {
        return Err(BanError::InvalidKey);
    }
    let addr = unmap(addr);
    let bits = bits - subtract;
    let prefix = Prefix::from_parts(addr, bits);
    if (matches!(addr, IpAddr::V4(_)) && bits == 32)
        || (matches!(addr, IpAddr::V6(_)) && bits >= 64)
    {
        return Ok(key_for(addr));
    }
    if bits == 0 {
        return Err(BanError::AllAddresses);
    }
    Ok(prefix.masked().to_string())
}

/// 把封禁键解析为网段；单个 IPv4 地址返回 /32。
pub fn key_prefix(key: &str) -> Option<Prefix> {
    if let Ok(addr) = key.parse::<IpAddr>() {
        return Some(Prefix::from_parts(addr, max_bits(addr)));
    }
    Prefix::parse(key).ok()
}

/// 判断封禁键是否代表单个来源：IPv4 地址或 IPv6 /64。
pub fn is_single(key: &str) -> bool {
    key_prefix(key).is_some_and(|prefix| {
        (matches!(prefix.addr(), IpAddr::V4(_)) && prefix.bits() == 32)
            || (matches!(prefix.addr(), IpAddr::V6(_)) && prefix.bits() == 64)
    })
}

/// 判断两个网段是否重叠。
pub fn prefixes_overlap(a: Prefix, b: Prefix) -> bool {
    let same_family = matches!(
        (a.addr(), b.addr()),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    );
    if !same_family {
        return false;
    }
    let bits = a.bits().min(b.bits());
    Prefix::from_parts(a.addr(), bits).masked() == Prefix::from_parts(b.addr(), bits).masked()
}

fn unix_nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos() as i128,
        Err(error) => -(error.duration().as_nanos() as i128),
    }
}

fn evictable(entry: &Entry) -> bool {
    !entry.permanent() && entry.source != SOURCE_MANUAL
}

type HeapItem = (i128, String);
type EvictHeap = BinaryHeap<Reverse<HeapItem>>;
type IgnoreFn = Arc<dyn Fn(Prefix) -> bool + Send + Sync>;
type ChangeFn = Arc<dyn Fn(Change) + Send + Sync>;

#[derive(Default)]
struct Inner {
    entries: HashMap<String, Entry>,
    nets: Vec<Prefix>,
    net_keys: HashMap<String, Prefix>,
    offenses: HashMap<String, Offense>,
    ignore: Option<IgnoreFn>,
    limit: usize,
    by_until: EvictHeap,
    by_created: EvictHeap,
}

impl Inner {
    fn ignored_prefix(&self, prefix: Prefix) -> bool {
        self.ignore.as_ref().is_some_and(|ignore| ignore(prefix))
    }

    fn top<F>(heap: &mut EvictHeap, entries: &HashMap<String, Entry>, valid: F) -> Option<Entry>
    where
        F: Fn(&HeapItem, &Entry) -> bool,
    {
        loop {
            let Reverse(item) = heap.peek().cloned()?;
            let Some(entry) = entries.get(&item.1) else {
                heap.pop();
                continue;
            };
            if valid(&item, entry) {
                return Some(entry.clone());
            }
            heap.pop();
        }
    }

    fn victim(&mut self, now: SystemTime) -> Option<Entry> {
        let now_nanos = unix_nanos(now);
        if let Some(entry) = Self::top(&mut self.by_until, &self.entries, |item, entry| {
            !entry.permanent() && entry.until.is_some_and(|until| unix_nanos(until) == item.0)
        }) {
            if entry
                .until
                .is_some_and(|until| unix_nanos(until) <= now_nanos)
            {
                return Some(entry);
            }
        }
        Self::top(&mut self.by_created, &self.entries, |item, entry| {
            evictable(entry) && unix_nanos(entry.created) == item.0
        })
    }

    fn index(&mut self, entry: &Entry) {
        if let Some(until) = entry.until {
            self.by_until
                .push(Reverse((unix_nanos(until), entry.key.clone())));
            if evictable(entry) {
                self.by_created
                    .push(Reverse((unix_nanos(entry.created), entry.key.clone())));
            }
        }
        if self.by_until.len() + self.by_created.len()
            > 4 * self.entries.len() + EVICT_COMPACT_SLACK
        {
            self.reindex();
        }
    }

    fn reindex(&mut self) {
        self.by_until.clear();
        self.by_created.clear();
        for entry in self.entries.values() {
            if let Some(until) = entry.until {
                self.by_until
                    .push(Reverse((unix_nanos(until), entry.key.clone())));
                if evictable(entry) {
                    self.by_created
                        .push(Reverse((unix_nanos(entry.created), entry.key.clone())));
                }
            }
        }
    }

    fn track_net(&mut self, key: &str) {
        if is_single(key) {
            return;
        }
        if let Some(prefix) = key_prefix(key) {
            if !self.net_keys.contains_key(key) {
                self.net_keys.insert(key.to_string(), prefix);
                self.rebuild_nets();
            }
        }
    }

    fn untrack_net(&mut self, key: &str) {
        if self.net_keys.remove(key).is_some() {
            self.rebuild_nets();
        }
    }

    fn rebuild_nets(&mut self) {
        self.nets = self.net_keys.values().copied().collect();
    }
}

#[derive(Default)]
struct HookState {
    hooks: HashMap<u64, ChangeFn>,
    next: u64,
}

/// 进程内共享的 IP 封禁表。
pub struct Store {
    inner: Mutex<Inner>,
    hooks: Mutex<HookState>,
}

impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

impl Store {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                limit: DEFAULT_LIMIT,
                ..Inner::default()
            }),
            hooks: Mutex::new(HookState::default()),
        }
    }

    pub fn set_limit(&self, limit: usize) {
        self.inner.lock().unwrap().limit = limit.max(1);
    }

    pub fn set_ignore(&self, ignore: Option<IgnoreFn>) {
        self.inner.lock().unwrap().ignore = ignore;
    }

    pub fn ignored(&self, addr: IpAddr) -> bool {
        let key = key_for(addr);
        let Some(prefix) = key_prefix(&key) else {
            return false;
        };
        self.inner.lock().unwrap().ignored_prefix(prefix)
    }

    pub fn subscribe(
        self: &Arc<Self>,
        hook: impl Fn(Change) + Send + Sync + 'static,
    ) -> Subscription {
        let hook: ChangeFn = Arc::new(hook);
        let mut state = self.hooks.lock().unwrap();
        let id = state.next;
        state.next += 1;
        state.hooks.insert(id, hook);
        Subscription {
            store: Arc::downgrade(self),
            id,
        }
    }

    fn unsubscribe(&self, id: u64) {
        self.hooks.lock().unwrap().hooks.remove(&id);
    }

    fn notify(&self, change: Change) {
        if change.added.is_empty() && change.removed.is_empty() {
            return;
        }
        let hooks: Vec<ChangeFn> = self.hooks.lock().unwrap().hooks.values().cloned().collect();
        for hook in hooks {
            hook(change.clone());
        }
    }

    pub fn banned(&self, addr: IpAddr) -> bool {
        let addr = unmap(addr);
        let now = SystemTime::now();
        let inner = self.inner.lock().unwrap();
        if inner.entries.is_empty() {
            return false;
        }
        if inner
            .entries
            .get(&key_for(addr))
            .is_some_and(|entry| !entry.expired(now))
        {
            return true;
        }
        for prefix in &inner.nets {
            if prefix.contains(addr)
                && inner
                    .entries
                    .get(&prefix.to_string())
                    .is_some_and(|entry| !entry.expired(now))
            {
                return true;
            }
        }
        false
    }

    pub fn banned_peer(&self, addr: Option<SocketAddr>) -> bool {
        addr.is_some_and(|addr| self.banned(addr.ip()))
    }

    /// 封禁 key；返回记录与是否发生变化。
    pub fn ban(&self, key: &str, options: Options) -> Result<(Entry, bool), BanError> {
        let Some(prefix) = key_prefix(key) else {
            return Err(BanError::InvalidKey);
        };
        if !options.force {
            let ignored = self.inner.lock().unwrap().ignored_prefix(prefix);
            if ignored {
                return Err(BanError::Ignored);
            }
        }
        let now = SystemTime::now();
        let mut inner = self.inner.lock().unwrap();
        let old = inner.entries.get(key).cloned();
        let exists = old.as_ref().is_some_and(|entry| !entry.expired(now));
        let mut offense = inner.offenses.get(key).cloned().unwrap_or_default();
        if now.duration_since(offense.last).unwrap_or(Duration::ZERO) > OFFENSE_TTL {
            offense = Offense::default();
        }
        let mut count = offense.count;
        if !exists {
            count += 1;
        }
        let mut evicted = Vec::new();
        if !inner.entries.contains_key(key) && inner.entries.len() >= inner.limit {
            if let Some(victim) = inner.victim(now) {
                inner.entries.remove(&victim.key);
                inner.untrack_net(&victim.key);
                evicted.push(victim);
            } else if !options.force {
                return Err(BanError::Full);
            }
        }
        let mut entry = Entry {
            key: key.to_string(),
            until: None,
            created: now,
            reason: options.reason,
            source: options.source,
            count,
        };
        if !options.permanent {
            let mut duration = options.duration;
            if options.increment && count > 1 {
                let limit = if options.max_duration.is_zero() {
                    DEFAULT_MAX_DURATION
                } else {
                    options.max_duration
                };
                let mut index = 1;
                while index < count && duration < limit {
                    duration = duration.saturating_mul(2);
                    index += 1;
                }
                duration = duration.min(limit);
            }
            entry.until = now.checked_add(duration).or(Some(now));
        }
        if exists {
            let old = old.unwrap();
            let keep = old.permanent()
                || (!entry.permanent()
                    && entry.until.is_some_and(|until| {
                        old.until
                            .is_none_or(|old_until| until <= old_until + Duration::from_secs(60))
                    }));
            if keep {
                return Ok((old, false));
            }
            entry.created = old.created;
        }
        inner.entries.insert(key.to_string(), entry.clone());
        inner
            .offenses
            .insert(key.to_string(), Offense { count, last: now });
        inner.track_net(key);
        inner.index(&entry);
        drop(inner);
        self.notify(Change {
            added: vec![entry.clone()],
            removed: evicted.clone(),
            evicted,
            expired: false,
        });
        Ok((entry, true))
    }

    pub fn unban(&self, key: &str) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let Some(entry) = inner.entries.remove(key) else {
            return false;
        };
        inner.untrack_net(key);
        drop(inner);
        self.notify(Change {
            added: Vec::new(),
            removed: vec![entry],
            evicted: Vec::new(),
            expired: false,
        });
        true
    }

    pub fn get(&self, key: &str) -> Option<Entry> {
        let now = SystemTime::now();
        let inner = self.inner.lock().unwrap();
        let entry = inner.entries.get(key)?;
        (!entry.expired(now)).then(|| entry.clone())
    }

    pub fn prune(&self) -> Vec<Entry> {
        let now = SystemTime::now();
        let mut inner = self.inner.lock().unwrap();
        let expired: Vec<String> = inner
            .entries
            .iter()
            .filter(|(_, entry)| entry.expired(now))
            .map(|(key, _)| key.clone())
            .collect();
        let mut removed = Vec::new();
        for key in expired {
            if let Some(entry) = inner.entries.remove(&key) {
                inner.untrack_net(&key);
                removed.push(entry);
            }
        }
        let stale: Vec<String> = inner
            .offenses
            .iter()
            .filter(|(key, offense)| {
                !inner.entries.contains_key(*key)
                    && now.duration_since(offense.last).unwrap_or(Duration::ZERO) > OFFENSE_TTL
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in stale {
            inner.offenses.remove(&key);
        }
        drop(inner);
        if !removed.is_empty() {
            self.notify(Change {
                added: Vec::new(),
                removed: removed.clone(),
                evicted: Vec::new(),
                expired: true,
            });
        }
        removed
    }

    pub fn list(&self) -> Vec<Entry> {
        let now = SystemTime::now();
        let inner = self.inner.lock().unwrap();
        let mut out: Vec<Entry> = inner
            .entries
            .values()
            .filter(|entry| !entry.expired(now))
            .cloned()
            .collect();
        out.sort_by(|a, b| b.created.cmp(&a.created).then_with(|| a.key.cmp(&b.key)));
        out
    }

    pub fn len(&self) -> usize {
        let now = SystemTime::now();
        self.inner
            .lock()
            .unwrap()
            .entries
            .values()
            .filter(|entry| !entry.expired(now))
            .count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn export(&self) -> (Vec<Entry>, HashMap<String, Offense>) {
        let inner = self.inner.lock().unwrap();
        let mut entries: Vec<Entry> = inner.entries.values().cloned().collect();
        entries.sort_by(|a, b| a.key.cmp(&b.key));
        (entries, inner.offenses.clone())
    }

    pub fn import(&self, entries: Vec<Entry>, offenses: HashMap<String, Offense>) {
        let now = SystemTime::now();
        let mut inner = self.inner.lock().unwrap();
        let mut added = Vec::new();
        for entry in entries {
            if entry.expired(now) || key_prefix(&entry.key).is_none() {
                continue;
            }
            if inner.entries.contains_key(&entry.key) {
                continue;
            }
            inner.entries.insert(entry.key.clone(), entry.clone());
            inner.track_net(&entry.key);
            inner.index(&entry);
            added.push(entry);
        }
        for (key, offense) in offenses {
            let replace = inner
                .offenses
                .get(&key)
                .is_none_or(|current| offense.last > current.last);
            if replace {
                inner.offenses.insert(key, offense);
            }
        }
        drop(inner);
        self.notify(Change {
            added,
            removed: Vec::new(),
            evicted: Vec::new(),
            expired: false,
        });
    }
}

pub struct Subscription {
    store: Weak<Store>,
    id: u64,
}

impl Subscription {
    pub fn unsubscribe(&self) {
        if let Some(store) = self.store.upgrade() {
            store.unsubscribe(self.id);
        }
    }
}

static DEFAULT: OnceLock<Arc<Store>> = OnceLock::new();

pub fn default_store() -> Arc<Store> {
    DEFAULT.get_or_init(|| Arc::new(Store::new())).clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::thread::sleep;

    fn addr(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn peer(value: &str) -> Option<SocketAddr> {
        Some(value.parse().unwrap())
    }

    fn sleep_ms(millis: u64) {
        sleep(Duration::from_millis(millis));
    }

    #[test]
    fn parse_keys() {
        for (input, want) in [
            ("1.2.3.4", "1.2.3.4"),
            (" ::ffff:1.2.3.4 ", "1.2.3.4"),
            ("2001:db8::1", "2001:db8::/64"),
            ("2001:db8:0:0:5::/80", "2001:db8::/64"),
            ("1.2.3.4/32", "1.2.3.4"),
            ("1.2.3.9/24", "1.2.3.0/24"),
            ("2001:db8::/48", "2001:db8::/48"),
            ("::ffff:10.0.0.0/104", "10.0.0.0/8"),
            ("2001:db8:1:2:3:4:5:6/1", "::/1"),
        ] {
            assert_eq!(parse_key(input).as_deref(), Ok(want), "ParseKey({input})");
        }
        for input in ["", "abc", "0.0.0.0/0", "::/0", "fe80::1%eth0", "1.2.3.4/33"] {
            assert!(parse_key(input).is_err(), "ParseKey({input}) 应报错");
        }
        assert_eq!(parse_key("fe80::1%eth0"), Err(BanError::ZoneNotAllowed));
        assert_eq!(parse_key("0.0.0.0/0"), Err(BanError::AllAddresses));
    }

    #[test]
    fn ban_lookup_unban_and_changes() {
        let store = Arc::new(Store::new());
        let changes = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&changes);
        let _subscription = store.subscribe(move |change| sink.lock().unwrap().push(change));
        let (_, added) = store
            .ban(
                "1.2.3.4",
                Options {
                    duration: Duration::from_secs(3600),
                    source: SOURCE_MANUAL.to_string(),
                    ..Options::default()
                },
            )
            .unwrap();
        assert!(added);
        store
            .ban(
                "2001:db8::/64",
                Options {
                    duration: Duration::from_secs(3600),
                    ..Options::default()
                },
            )
            .unwrap();
        store
            .ban(
                "10.1.0.0/16",
                Options {
                    permanent: true,
                    ..Options::default()
                },
            )
            .unwrap();
        for (value, want) in [
            ("1.2.3.4", true),
            ("::ffff:1.2.3.4", true),
            ("1.2.3.5", false),
            ("2001:db8::ffff", true),
            ("2001:db8:0:1::1", false),
            ("10.1.200.3", true),
            ("10.2.0.1", false),
        ] {
            assert_eq!(store.banned(addr(value)), want, "Banned({value})");
        }
        assert!(store.banned_peer(peer("1.2.3.4:80")));
        assert!(!store.banned_peer(peer("8.8.8.8:53")));
        assert_eq!(store.len(), 3);
        assert_eq!(changes.lock().unwrap().len(), 3);
        assert!(store.unban("10.1.0.0/16"));
        assert!(!store.banned(addr("10.1.200.3")));
        let changes = changes.lock().unwrap();
        assert_eq!(changes.len(), 4);
        assert_eq!(changes[3].removed.len(), 1);
        assert!(!changes[3].expired);
    }

    #[test]
    fn prune_marks_expired() {
        let store = Arc::new(Store::new());
        let changes = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&changes);
        let _subscription = store.subscribe(move |change| sink.lock().unwrap().push(change));
        store
            .ban(
                "1.2.3.4",
                Options {
                    duration: Duration::from_millis(20),
                    ..Options::default()
                },
            )
            .unwrap();
        store
            .ban(
                "5.6.7.8",
                Options {
                    duration: Duration::from_secs(3600),
                    ..Options::default()
                },
            )
            .unwrap();
        assert_eq!(changes.lock().unwrap().len(), 2);
        assert!(changes.lock().unwrap().iter().all(|change| !change.expired));
        assert!(store.prune().is_empty());
        assert_eq!(changes.lock().unwrap().len(), 2);
        sleep_ms(40);
        let removed = store.prune();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].key, "1.2.3.4");
        {
            let changes = changes.lock().unwrap();
            assert_eq!(changes.len(), 3);
            assert!(changes[2].expired);
            assert_eq!(changes[2].removed.len(), 1);
            assert!(changes[2].added.is_empty());
        }
        assert!(store.unban("5.6.7.8"));
        assert!(!changes.lock().unwrap()[3].expired);
    }

    #[test]
    fn increment_and_extend() {
        let store = Store::new();
        let options = Options {
            duration: Duration::from_secs(3600),
            increment: true,
            max_duration: Duration::from_secs(3 * 3600),
            ..Options::default()
        };
        let (first, _) = store.ban("5.5.5.5", options.clone()).unwrap();
        assert_eq!(first.count, 1);
        assert!(
            first.until.unwrap().duration_since(first.created).unwrap()
                <= Duration::from_secs(3601)
        );
        let (again, added) = store.ban("5.5.5.5", options.clone()).unwrap();
        assert!(!added);
        assert_eq!(again.count, 1);
        store.unban("5.5.5.5");
        let (second, _) = store.ban("5.5.5.5", options.clone()).unwrap();
        assert_eq!(second.count, 2);
        assert!(
            second
                .until
                .unwrap()
                .duration_since(second.created)
                .unwrap()
                >= Duration::from_secs(7200 - 1)
        );
        store.unban("5.5.5.5");
        store.unban("5.5.5.5");
        let (third, _) = store.ban("5.5.5.5", options).unwrap();
        assert_eq!(third.count, 3);
        assert!(
            third.until.unwrap().duration_since(third.created).unwrap()
                <= Duration::from_secs(3 * 3600 + 1)
        );
        let (permanent, added) = store
            .ban(
                "5.5.5.5",
                Options {
                    permanent: true,
                    ..Options::default()
                },
            )
            .unwrap();
        assert!(added);
        assert!(permanent.permanent());
        assert_eq!(permanent.created, third.created);
        let (_, added) = store
            .ban(
                "5.5.5.5",
                Options {
                    duration: Duration::from_secs(60),
                    ..Options::default()
                },
            )
            .unwrap();
        assert!(!added);
    }

    #[test]
    fn ignore_and_prune() {
        let store = Store::new();
        let white = [
            Prefix::parse("192.168.0.0/16").unwrap(),
            Prefix::parse("2001:db8:1:2::5/128").unwrap(),
        ];
        store.set_ignore(Some(Arc::new(move |prefix| {
            white.iter().any(|item| prefixes_overlap(*item, prefix))
        })));
        let result = store.ban(
            "192.168.1.2",
            Options {
                duration: Duration::from_secs(3600),
                ..Options::default()
            },
        );
        assert_eq!(result.err(), Some(BanError::Ignored));
        let key = key_for(addr("2001:db8:1:2::99"));
        let result = store.ban(
            &key,
            Options {
                duration: Duration::from_secs(3600),
                ..Options::default()
            },
        );
        assert_eq!(result.err(), Some(BanError::Ignored));
        assert!(store.ignored(addr("2001:db8:1:2::99")));
        assert!(!store.ignored(addr("2001:db8:1:3::1")));
        store
            .ban(
                "192.168.1.2",
                Options {
                    duration: Duration::from_secs(3600),
                    force: true,
                    ..Options::default()
                },
            )
            .unwrap();
        store
            .ban(
                "7.7.7.7",
                Options {
                    duration: Duration::from_millis(1),
                    ..Options::default()
                },
            )
            .unwrap();
        sleep_ms(5);
        assert!(!store.banned(addr("7.7.7.7")));
        let removed = store.prune();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].key, "7.7.7.7");
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn export_import() {
        let store = Store::new();
        store
            .ban(
                "1.1.1.1",
                Options {
                    duration: Duration::from_secs(3600),
                    reason: "r".into(),
                    ..Options::default()
                },
            )
            .unwrap();
        store
            .ban(
                "2.2.2.2",
                Options {
                    duration: Duration::from_millis(1),
                    ..Options::default()
                },
            )
            .unwrap();
        sleep_ms(5);
        let (entries, offenses) = store.export();
        let restored = Store::new();
        restored.import(entries, offenses);
        assert_eq!(restored.len(), 1);
        assert!(restored.banned(addr("1.1.1.1")));
        restored.unban("1.1.1.1");
        let (entry, _) = restored
            .ban(
                "1.1.1.1",
                Options {
                    duration: Duration::from_secs(3600),
                    increment: true,
                    ..Options::default()
                },
            )
            .unwrap();
        assert_eq!(entry.count, 2);
    }

    #[test]
    fn limit_evicts_oldest_temporary() {
        let store = Arc::new(Store::new());
        store.set_limit(4);
        let changes = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&changes);
        let _subscription = store.subscribe(move |change| sink.lock().unwrap().push(change));
        let ban = |key: &str, options: Options| {
            let result = store.ban(key, options);
            sleep_ms(2);
            result.map(|_| ())
        };
        let hour = || Options {
            duration: Duration::from_secs(3600),
            source: SOURCE_SCAN.to_string(),
            ..Options::default()
        };
        ban(
            "10.0.0.1",
            Options {
                duration: Duration::from_secs(3600),
                source: SOURCE_MANUAL.to_string(),
                force: true,
                ..Options::default()
            },
        )
        .unwrap();
        ban(
            "10.0.0.2",
            Options {
                permanent: true,
                source: SOURCE_TRAP.to_string(),
                ..Options::default()
            },
        )
        .unwrap();
        ban("10.0.0.3", hour()).unwrap();
        ban("10.0.0.4", hour()).unwrap();
        assert_eq!(store.len(), 4);
        ban("10.0.0.5", hour()).unwrap();
        assert!(store.get("10.0.0.3").is_none());
        let changes = changes.lock().unwrap();
        let last = changes.last().unwrap();
        assert_eq!(last.evicted.len(), 1);
        assert_eq!(last.evicted[0].key, "10.0.0.3");
        assert_eq!(last.removed.len(), 1);
        assert_eq!(last.added.len(), 1);
        drop(changes);
        let (_, added) = store
            .ban(
                "10.0.0.5",
                Options {
                    duration: Duration::from_secs(5 * 3600),
                    source: SOURCE_SCAN.to_string(),
                    ..Options::default()
                },
            )
            .unwrap();
        assert!(added);
        assert_eq!(store.len(), 4);
        ban("10.0.0.6", hour()).unwrap();
        for key in ["10.0.0.1", "10.0.0.2", "10.0.0.5", "10.0.0.6"] {
            assert!(store.get(key).is_some(), "{key}");
        }

        let full = Store::new();
        full.set_limit(2);
        full.ban(
            "10.1.0.1",
            Options {
                permanent: true,
                ..Options::default()
            },
        )
        .unwrap();
        full.ban(
            "10.1.0.2",
            Options {
                duration: Duration::from_secs(3600),
                source: SOURCE_MANUAL.to_string(),
                force: true,
                ..Options::default()
            },
        )
        .unwrap();
        assert_eq!(full.ban("10.1.0.3", hour()).err(), Some(BanError::Full));
        full.ban(
            "10.1.0.4",
            Options {
                duration: Duration::from_secs(3600),
                source: SOURCE_MANUAL.to_string(),
                force: true,
                ..Options::default()
            },
        )
        .unwrap();
        assert_eq!(full.len(), 3);

        let expired = Store::new();
        expired.set_limit(2);
        expired
            .ban(
                "10.2.0.1",
                Options {
                    duration: Duration::from_millis(1),
                    source: SOURCE_SCAN.to_string(),
                    ..Options::default()
                },
            )
            .unwrap();
        expired
            .ban(
                "10.2.0.2",
                Options {
                    permanent: true,
                    ..Options::default()
                },
            )
            .unwrap();
        sleep_ms(5);
        expired.ban("10.2.0.3", hour()).unwrap();
        assert!(expired.get("10.2.0.3").is_some());
        assert_eq!(expired.len(), 2);
    }

    #[test]
    fn nets_tracking() {
        let store = Store::new();
        store
            .ban(
                "10.0.0.0/8",
                Options {
                    duration: Duration::from_secs(3600),
                    ..Options::default()
                },
            )
            .unwrap();
        assert!(store.banned(addr("10.1.2.3")));
        assert_eq!(store.inner.lock().unwrap().nets.len(), 1);
        store.unban("10.0.0.0/8");
        assert!(!store.banned(addr("10.1.2.3")));
        assert!(store.inner.lock().unwrap().nets.is_empty());
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    fn scan_victim(entries: &HashMap<String, Entry>, now: SystemTime) -> Option<(Entry, bool)> {
        let mut expired = None;
        for entry in entries.values() {
            if entry.expired(now) {
                expired = Some((entry.clone(), true));
                break;
            }
        }
        if expired.is_some() {
            return expired;
        }
        let mut victim: Option<Entry> = None;
        for entry in entries.values() {
            if !evictable(entry) {
                continue;
            }
            let better = victim.as_ref().is_none_or(|current| {
                entry.created < current.created
                    || (entry.created == current.created && entry.key < current.key)
            });
            if better {
                victim = Some(entry.clone());
            }
        }
        victim.map(|entry| (entry, false))
    }

    #[test]
    fn victim_matches_scan() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        let store = Store::new();
        let base = SystemTime::now();
        for step in 0..20_000u64 {
            let now = base + Duration::from_secs(step);
            let mut inner = store.inner.lock().unwrap();
            match rng.below(10) {
                0..=4 => {
                    let address = Ipv4Addr::new(10, 0, rng.below(4) as u8, rng.below(64) as u8);
                    let key = key_for(IpAddr::V4(address));
                    let mut entry = Entry {
                        key: key.clone(),
                        until: None,
                        created: now - Duration::from_secs(rng.below(100)),
                        reason: String::new(),
                        source: SOURCE_SCAN.to_string(),
                        count: 1,
                    };
                    if let Some(old) = inner.entries.get(&key) {
                        if rng.below(2) == 0 {
                            entry.created = old.created;
                        }
                    }
                    if rng.below(5) == 0 {
                        entry.source = SOURCE_MANUAL.to_string();
                    }
                    if rng.below(8) != 0 {
                        let offset = rng.below(600) as i64 - 60;
                        entry.until = Some(now + Duration::from_secs(offset.max(0) as u64));
                    }
                    inner.entries.insert(key, entry.clone());
                    inner.index(&entry);
                }
                5..=6 => {
                    let address = Ipv4Addr::new(10, 0, rng.below(4) as u8, rng.below(64) as u8);
                    inner.entries.remove(&key_for(IpAddr::V4(address)));
                }
                7 => {
                    let stale: Vec<String> = inner
                        .entries
                        .iter()
                        .filter(|(_, entry)| entry.expired(now))
                        .map(|(key, _)| key.clone())
                        .collect();
                    for key in stale {
                        inner.entries.remove(&key);
                    }
                }
                _ => {}
            }
            let want = scan_victim(&inner.entries, now);
            let got = inner.victim(now);
            drop(inner);
            assert_eq!(
                got.is_some(),
                want.is_some(),
                "step {step}: 是否找到淘汰记录"
            );
            if let (Some(got), Some((want, want_expired))) = (got, want) {
                if want_expired {
                    assert!(got.expired(now), "step {step}: 应淘汰到期记录");
                } else {
                    assert_eq!(got.key, want.key, "step {step}: 淘汰记录不一致");
                }
            }
        }
        let inner = store.inner.lock().unwrap();
        assert!(
            inner.by_until.len() + inner.by_created.len()
                <= 4 * inner.entries.len() + EVICT_COMPACT_SLACK
        );
    }

    #[test]
    fn key_prefix_and_is_single() {
        let prefix = key_prefix("1.2.3.4").unwrap();
        assert_eq!(prefix.to_string(), "1.2.3.4/32");
        assert!(is_single("1.2.3.4"));
        assert!(is_single("2001:db8::/64"));
        assert!(!is_single("10.0.0.0/8"));
        assert!(key_prefix("bad").is_none());
        let _ = Ipv6Addr::LOCALHOST;
    }

    #[test]
    fn entry_json_matches_go_time_format() {
        let created = UNIX_EPOCH + Duration::new(1_735_689_600, 123_456_000);
        let entry = Entry {
            key: "198.51.100.1".to_owned(),
            until: Some(created + Duration::from_secs(60)),
            created,
            reason: "r".to_owned(),
            source: SOURCE_TRAP.to_owned(),
            count: 2,
        };
        let value = serde_json::to_value(&entry).unwrap();
        assert_eq!(value["created"], "2025-01-01T00:00:00.123456Z");
        assert_eq!(value["until"], "2025-01-01T00:01:00.123456Z");
        let decoded: Entry = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, entry);
    }

    #[test]
    fn entry_json_handles_permanent_and_offsets() {
        let permanent: Entry = serde_json::from_str(
            r#"{"key":"198.51.100.1","until":"0001-01-01T00:00:00Z","created":"2025-01-01T00:00:00Z","reason":"r","source":"manual","count":1}"#,
        )
        .unwrap();
        assert!(permanent.until.is_none());
        let value = serde_json::to_value(&permanent).unwrap();
        assert!(value.get("until").is_none());

        let offset: Entry = serde_json::from_str(
            r#"{"key":"198.51.100.2","until":"2025-01-01T08:00:00+08:00","created":"2025-01-01T00:00:00Z","reason":"r","source":"trap","count":2}"#,
        )
        .unwrap();
        assert_eq!(
            offset.until,
            Some(UNIX_EPOCH + Duration::from_secs(1_735_689_600))
        );
    }
}
