#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub domain: String,
    pub write: bool,
}

impl Scope {
    pub fn parse(value: &str) -> Option<Self> {
        let (domain, access) = value.rsplit_once(':')?;
        match access {
            "read" => Some(Self {
                domain: domain.into(),
                write: false,
            }),
            "write" => Some(Self {
                domain: domain.into(),
                write: true,
            }),
            _ => None,
        }
    }

    pub fn matches(&self, method: &str, path: &str) -> bool {
        if required(method, path).forbidden || required(method, path).session_only {
            return false;
        }
        let write = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
        if write && !self.write {
            return false;
        }
        if self.domain == "*" {
            return true;
        }
        match path_domain(path) {
            Some(domain) => self.domain == domain,
            None => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Required {
    pub forbidden: bool,
    pub session_only: bool,
    pub domains: Vec<String>,
}

pub fn required(_method: &str, path: &str) -> Required {
    let forbidden = path.starts_with("/api/system/security/ack")
        || path.starts_with("/api/tokens")
        || path.starts_with("/api/account");
    let session_only = path.starts_with("/api/account")
        || path.starts_with("/api/login")
        || path.starts_with("/api/system/confirm");
    let domain = path_domain(path);
    Required {
        forbidden,
        session_only,
        domains: domain.into_iter().map(str::to_string).collect(),
    }
}

pub fn path_domain(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/api/")?;
    let domain = rest.split('/').next()?;
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

pub const PREFIX: &str = "gtl_";
pub const LEVEL_READ: &str = "read";
pub const LEVEL_WRITE: &str = "write";
pub const ANY: &str = "";
pub const DENIED: &str = "!denied";
pub const DOMAIN_STATUS: &str = "status";
pub const DOMAIN_LOGS: &str = "logs";
pub const DOMAIN_IMPORT: &str = "import";
pub const DOMAIN_METRICS: &str = "metrics";
pub const DOMAIN_FILE_USERS: &str = "fileusers";

const SHARED_FILE_USER_SCOPE: &str = "webdav:write,ftp:write,smb:write";

const FORBIDDEN_PREFIXES: &[&str] = &[
    "/api/account",
    "/api/audit",
    "/api/history",
    "/api/tokens",
    "/api/system/settings",
    "/api/system/token",
    "/api/system/backup",
    "/api/system/diagnostics",
    "/api/system/restore",
    "/api/system/restart",
    "/api/system/security/ack",
    "/api/system/confirm",
    "/api/system/changeset",
    "/api/system/access-path",
    "/api/system/upgrade",
    "/api/system/selfcheck",
    "/api/system/onboarding",
    "/api/system/probe",
    "/api/webterminal/security",
    "/api/backup/local",
    "/api/login",
    "/api/logout",
];

const SESSION_ONLY: &[(&str, &str)] = &[
    ("PUT", "/api/easytier/settings"),
    ("PUT", "/api/tailscale/settings"),
    ("PUT", "/api/netbird/settings"),
    ("GET", "/api/backup/secrets"),
    ("POST", "/api/system/public-ip"),
    ("DELETE", "/api/system/nettraffic"),
    ("PUT", "/api/system/server-name"),
];

const SENSITIVE_GET_SEGMENTS: &[&str] = &[
    "ws",
    "exec",
    "download",
    "export",
    "read",
    "config",
    "preview-archive",
    "secrets",
    "files",
    "sftp",
];

/// 明文令牌只返回一次，磁盘上保存的为其 SHA-256 十六进制摘要。
pub fn hash_of(raw: &str) -> String {
    gately_core::crypto::sha256_hex(raw.as_bytes())
}

/// 用于列表辨认的令牌提示串，保留前缀后的 4 位与末 4 位。
pub fn hint_of(raw: &str) -> String {
    if raw.len() <= 10 {
        return format!("{}…", &raw[..raw.len().min(4)]);
    }
    format!("{}…{}", &raw[..PREFIX.len() + 4], &raw[raw.len() - 4..])
}

/// 判断单个权限字符串是否合法。
pub fn valid_scope(value: &str, domains: &std::collections::HashSet<String>) -> bool {
    if value == "*" {
        return true;
    }
    let Some((module, level)) = value.split_once(':') else {
        return false;
    };
    (level == LEVEL_READ || level == LEVEL_WRITE) && (module == "*" || domains.contains(module))
}

/// 返回访问 method+path 所需的权限；多权限用逗号分隔，须全部具备。
pub fn required_scope(method: &str, path: &str) -> String {
    if !path.starts_with("/api/") {
        return DENIED.to_string();
    }
    for prefix in FORBIDDEN_PREFIXES {
        if path == *prefix || path.starts_with(&format!("{prefix}/")) {
            return DENIED.to_string();
        }
    }
    if SESSION_ONLY.iter().any(|(m, p)| *m == method && *p == path) {
        return DENIED.to_string();
    }

    let level = if method == "GET" || method == "HEAD" {
        LEVEL_READ
    } else {
        LEVEL_WRITE
    };
    match path {
        "/api/session" | "/api/openapi.json" | "/api/geoip/lookup" => return ANY.to_string(),
        "/api/status"
        | "/api/system/info"
        | "/api/system/update"
        | "/api/system/update/state"
        | "/api/system/public-ip"
        | "/api/system/nettraffic" => return format!("{DOMAIN_STATUS}:{LEVEL_READ}"),
        "/api/logs" => return format!("{DOMAIN_LOGS}:{level}"),
        "/api/logs/sources" | "/api/logs/export" => return format!("{DOMAIN_LOGS}:{LEVEL_READ}"),
        "/api/import/lucky" => return format!("{DOMAIN_IMPORT}:{LEVEL_WRITE}"),
        _ => {}
    }

    let rest = &path[5..];
    let (module, tail) = rest.split_once('/').unwrap_or((rest, ""));
    if module.is_empty() {
        return DENIED.to_string();
    }
    if level == LEVEL_WRITE && tail == "shared-users" && matches!(module, "webdav" | "ftp" | "smb")
    {
        return SHARED_FILE_USER_SCOPE.to_string();
    }
    if module == "wol" {
        let need = wol_terminal_scope(method, tail);
        if !need.is_empty() {
            return need.to_string();
        }
    }
    if level == LEVEL_READ && (tail == "logs/export" || tail == "logs/sources") {
        return format!("{module}:{LEVEL_READ}");
    }
    if level == LEVEL_READ
        && tail
            .split('/')
            .any(|seg| SENSITIVE_GET_SEGMENTS.contains(&seg))
    {
        return format!("{module}:{LEVEL_WRITE}");
    }
    format!("{module}:{level}")
}

fn wol_terminal_scope(method: &str, tail: &str) -> &'static str {
    let parts: Vec<&str> = tail.split('/').collect();
    if method == "GET" && tail == "ssh-targets" {
        return "wol:read,webterminal:read";
    }
    if (method == "POST" && tail == "devices")
        || (method == "PUT" && parts.len() == 2 && parts[0] == "devices")
        || (method == "POST"
            && parts.len() == 3
            && parts[0] == "devices"
            && (parts[2] == "copy" || parts[2] == "shutdown"))
    {
        return "wol:write,webterminal:write";
    }
    ""
}

/// 判断令牌权限列表是否满足所需权限。
pub fn matches_scopes(scopes: &[String], need: &str) -> bool {
    if need == ANY {
        return true;
    }
    if need == DENIED {
        return false;
    }
    if need.contains(',') {
        return need.split(',').all(|one| matches_scopes(scopes, one));
    }
    let (module, level) = need.split_once(':').unwrap_or((need, ""));
    scopes.iter().any(|scope| {
        if scope == "*" {
            return true;
        }
        let Some((scope_module, scope_level)) = scope.split_once(':') else {
            return false;
        };
        (scope_module == "*" || scope_module == module)
            && (scope_level == LEVEL_WRITE || scope_level == level)
    })
}

// ---- 有状态令牌管理 ----

use gately_config::{ConfigError, Store};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::HashSet;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

pub const STORE_NAME: &str = "tokens";
pub const MAX_TOKENS: usize = 100;
pub const MAX_NAME_LEN: usize = 64;
const FLUSH_PERIOD_SECS: i64 = 60;
const LEGACY_NAME: &str = "遗留令牌（由旧版迁移）";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    Invalid,
    NotFound,
    InvalidInput(String),
    Limit(String),
    Config(String),
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid => f.write_str("API 令牌无效或已过期"),
            Self::NotFound => f.write_str("令牌不存在"),
            Self::InvalidInput(text) | Self::Limit(text) | Self::Config(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for TokenError {}

impl From<ConfigError> for TokenError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error.0)
    }
}

/// 与 Go `time.Time` 的 RFC3339Nano JSON 形态互操作的时间戳。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time {
    secs: i64,
    nanos: u32,
}

impl Time {
    pub fn now() -> Self {
        let value = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self {
            secs: value.as_secs() as i64,
            nanos: value.subsec_nanos(),
        }
    }

    pub fn from_secs(secs: i64) -> Self {
        Self { secs, nanos: 0 }
    }

    pub fn unix_secs(self) -> i64 {
        self.secs
    }

    fn elapsed_since(self, other: Self) -> i64 {
        self.secs.saturating_sub(other.secs)
    }
}

impl Serialize for Time {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&to_rfc3339(*self))
    }
}

impl<'de> Deserialize<'de> for Time {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        from_rfc3339(&value)
            .ok_or_else(|| serde::de::Error::custom(format!("invalid RFC3339 time: {value}")))
    }
}

fn to_rfc3339(time: Time) -> String {
    let days = time.secs.div_euclid(86_400);
    let second_of_day = time.secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = second_of_day / 3600;
    let minute = (second_of_day % 3600) / 60;
    let second = second_of_day % 60;
    let mut out = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    if time.nanos > 0 {
        let fraction = format!("{:09}", time.nanos);
        out.push('.');
        out.push_str(fraction.trim_end_matches('0'));
    }
    out.push('Z');
    out
}

fn from_rfc3339(value: &str) -> Option<Time> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = value[0..4].parse().ok()?;
    let month: u32 = value[5..7].parse().ok()?;
    let day: u32 = value[8..10].parse().ok()?;
    let hour: i64 = value[11..13].parse().ok()?;
    let minute: i64 = value[14..16].parse().ok()?;
    let second: i64 = value[17..19].parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let mut index = 19;
    let mut nanos = 0u32;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start || index - start > 9 {
            return None;
        }
        let mut fraction = value[start..index].to_owned();
        fraction.push_str(&"0".repeat(9 - (index - start)));
        nanos = fraction.parse().ok()?;
    }
    if bytes.get(index) != Some(&b'Z') || index + 1 != bytes.len() {
        return None;
    }
    let secs = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    Some(Time { secs, nanos })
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
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (year + i64::from(month <= 2), month as u32, day as u32)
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

/// 持久化的令牌记录，字段名与 Go `apitoken.Token` 完全一致。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Token {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    pub hash: String,
    pub hint: String,
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub legacy: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
    pub created_at: Time,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<Time>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Time>,
    #[serde(
        default,
        rename = "lastUsedIP",
        skip_serializing_if = "String::is_empty"
    )]
    pub last_used_ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub id: String,
    pub name: String,
    pub group: String,
    pub hint: String,
    pub scopes: Vec<String>,
    pub legacy: bool,
    pub disabled: bool,
    pub expired: bool,
    pub created_at: Time,
    pub expires_at: Option<Time>,
    pub last_used_at: Option<Time>,
    #[serde(rename = "lastUsedIP")]
    pub last_used_ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Input {
    pub name: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<Time>,
    pub disabled: bool,
    pub group: Option<String>,
}

impl Input {
    pub fn new(name: impl Into<String>, scopes: Vec<String>) -> Self {
        Self {
            name: name.into(),
            scopes,
            expires_at: None,
            disabled: false,
            group: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FileData {
    #[serde(default)]
    pub tokens: Vec<Token>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub ordered: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

type NowFn = Box<dyn Fn() -> Time + Send + Sync>;
type RngFn = Box<dyn Fn(usize) -> Vec<u8> + Send + Sync>;

pub struct Manager {
    store: Store,
    data: FileData,
    domains: HashSet<String>,
    now: NowFn,
    rng: RngFn,
    dirty: bool,
    last_flush: Time,
}

impl Manager {
    pub fn open(store: Store, domains: &[String]) -> Result<Self, TokenError> {
        Self::open_with(store, domains, Time::now, |len| {
            let mut bytes = vec![0u8; len];
            getrandom::getrandom(&mut bytes).expect("system random source unavailable");
            bytes
        })
    }

    pub fn open_with(
        store: Store,
        domains: &[String],
        now: impl Fn() -> Time + Send + Sync + 'static,
        rng: impl Fn(usize) -> Vec<u8> + Send + Sync + 'static,
    ) -> Result<Self, TokenError> {
        let bytes = store.load_or_empty(STORE_NAME)?;
        let data: FileData = serde_json::from_slice(&bytes)
            .map_err(|error| TokenError::Config(error.to_string()))?;
        let mut manager = Self {
            store,
            data,
            domains: HashSet::new(),
            now: Box::new(now),
            rng: Box::new(rng),
            dirty: false,
            last_flush: Time::from_secs(0),
        };
        manager.set_domains(domains);
        manager.last_flush = (manager.now)();
        Ok(manager)
    }

    pub fn set_domains(&mut self, domains: &[String]) {
        self.domains = domains.iter().cloned().collect();
    }

    pub fn list(&self) -> Vec<View> {
        let mut out: Vec<View> = self
            .data
            .tokens
            .iter()
            .map(|token| self.view(token))
            .collect();
        if !self.data.ordered {
            out.sort_by_key(|view| std::cmp::Reverse(view.created_at));
        }
        out
    }

    pub fn create(&mut self, mut input: Input) -> Result<(View, String), TokenError> {
        self.normalize(&mut input, true)?;
        if self.data.tokens.len() >= MAX_TOKENS {
            return Err(TokenError::Limit(format!("令牌数量已达上限 {MAX_TOKENS}")));
        }
        let raw = self.generate();
        let token = Token {
            id: self.new_id(),
            name: input.name,
            group: input.group.unwrap_or_default(),
            hash: hash_of(&raw),
            hint: hint_of(&raw),
            scopes: input.scopes,
            legacy: false,
            disabled: input.disabled,
            created_at: (self.now)(),
            expires_at: input.expires_at,
            last_used_at: None,
            last_used_ip: String::new(),
        };
        let old = self.data.clone();
        if self.data.ordered {
            self.data.tokens.insert(0, token.clone());
        } else {
            self.data.tokens.push(token.clone());
        }
        if let Err(err) = self.save() {
            self.data = old;
            return Err(err);
        }
        Ok((self.view(&token), raw))
    }

    pub fn update(&mut self, id: &str, mut input: Input) -> Result<View, TokenError> {
        let index = self.index(id).ok_or(TokenError::NotFound)?;
        let old = self.data.tokens[index].clone();
        let unchanged = input.expires_at.is_some() && input.expires_at == old.expires_at;
        self.normalize(&mut input, !unchanged)?;
        let mut next = old.clone();
        next.name = input.name;
        next.scopes = input.scopes;
        next.expires_at = input.expires_at;
        next.disabled = input.disabled;
        if let Some(group) = input.group {
            next.group = group;
        }
        let whole = self.data.clone();
        self.data.tokens[index] = next.clone();
        if let Err(err) = self.save() {
            self.data = whole;
            return Err(err);
        }
        Ok(self.view(&next))
    }

    pub fn order(&mut self, ids: &[String]) -> Result<(), TokenError> {
        if ids.len() != self.data.tokens.len() {
            return Err(TokenError::InvalidInput("排序列表与条目数量不一致".into()));
        }
        let mut seen = HashSet::new();
        let mut next = Vec::with_capacity(ids.len());
        for id in ids {
            let index = self
                .index(id)
                .ok_or_else(|| TokenError::InvalidInput(format!("排序列表包含未知条目 {id}")))?;
            if !seen.insert(id) {
                return Err(TokenError::InvalidInput(format!(
                    "排序列表包含重复条目 {id}"
                )));
            }
            next.push(self.data.tokens[index].clone());
        }
        let old = self.data.clone();
        self.data.tokens = next;
        self.data.ordered = true;
        if let Err(err) = self.save() {
            self.data = old;
            return Err(err);
        }
        Ok(())
    }

    pub fn set_group(&mut self, ids: &[String], mut group: String) -> Result<(), TokenError> {
        if ids.is_empty() {
            return Err(TokenError::InvalidInput("请选择要设置分组的条目".into()));
        }
        normalize_group(&mut group)?;
        let mut indices = Vec::with_capacity(ids.len());
        for id in ids {
            indices.push(self.index(id).ok_or(TokenError::NotFound)?);
        }
        let old = self.data.clone();
        for index in indices {
            self.data.tokens[index].group = group.clone();
        }
        if let Err(err) = self.save() {
            self.data = old;
            return Err(err);
        }
        Ok(())
    }

    pub fn regenerate(&mut self, id: &str) -> Result<(View, String), TokenError> {
        let index = self.index(id).ok_or(TokenError::NotFound)?;
        let old = self.data.tokens[index].clone();
        let raw = self.generate();
        let mut next = old.clone();
        next.hash = hash_of(&raw);
        next.hint = hint_of(&raw);
        next.legacy = false;
        next.last_used_at = None;
        next.last_used_ip.clear();
        let whole = self.data.clone();
        self.data.tokens[index] = next.clone();
        if let Err(err) = self.save() {
            self.data = whole;
            return Err(err);
        }
        Ok((self.view(&next), raw))
    }

    pub fn delete(&mut self, id: &str) -> Result<String, TokenError> {
        let index = self.index(id).ok_or(TokenError::NotFound)?;
        let name = self.data.tokens[index].name.clone();
        let old = self.data.clone();
        self.data.tokens.remove(index);
        if let Err(err) = self.save() {
            self.data = old;
            return Err(err);
        }
        Ok(name)
    }

    pub fn import_legacy(&mut self, raw: &str) -> Result<(), TokenError> {
        let hash = hash_of(raw);
        if self.data.tokens.iter().any(|token| token.hash == hash) {
            return Ok(());
        }
        let token = Token {
            id: self.new_id(),
            name: LEGACY_NAME.into(),
            group: String::new(),
            hash,
            hint: hint_of(raw),
            scopes: vec!["*".into()],
            legacy: true,
            disabled: false,
            created_at: (self.now)(),
            expires_at: None,
            last_used_at: None,
            last_used_ip: String::new(),
        };
        let old = self.data.clone();
        self.data.tokens.push(token);
        if let Err(err) = self.save() {
            self.data = old;
            return Err(err);
        }
        Ok(())
    }

    pub fn authenticate(&mut self, raw: &str, ip: &str) -> Result<Token, TokenError> {
        if raw.is_empty() {
            return Err(TokenError::Invalid);
        }
        let hash = hash_of(raw);
        let now = (self.now)();
        let mut should_flush = false;
        let mut found = None;
        for token in &mut self.data.tokens {
            if token.hash != hash {
                continue;
            }
            if token.disabled || token.expires_at.is_some_and(|expiry| expiry <= now) {
                return Err(TokenError::Invalid);
            }
            token.last_used_at = Some(now);
            token.last_used_ip = ip.to_owned();
            self.dirty = true;
            should_flush = now.elapsed_since(self.last_flush) >= FLUSH_PERIOD_SECS;
            found = Some(token.clone());
            break;
        }
        let token = found.ok_or(TokenError::Invalid)?;
        if should_flush {
            self.flush();
        }
        Ok(token)
    }

    pub fn peek(&self, raw: &str) -> bool {
        if raw.is_empty() {
            return false;
        }
        let hash = hash_of(raw);
        let now = (self.now)();
        self.data.tokens.iter().any(|token| {
            token.hash == hash
                && !token.disabled
                && token.expires_at.is_none_or(|expiry| now < expiry)
        })
    }

    pub fn flush(&mut self) {
        if !self.dirty {
            return;
        }
        if self.save().is_ok() {
            self.dirty = false;
            self.last_flush = (self.now)();
        }
    }

    pub fn inherit_scopes(&mut self, from: &str, to: &str) -> Result<usize, TokenError> {
        let old = self.data.clone();
        let mut changed = 0;
        for token in &mut self.data.tokens {
            let mut add = Vec::new();
            for scope in &token.scopes {
                let Some((module, level)) = scope.split_once(':') else {
                    continue;
                };
                if module != from {
                    continue;
                }
                let want = format!("{to}:{level}");
                if !token.scopes.contains(&want) && !add.contains(&want) {
                    add.push(want);
                }
            }
            if !add.is_empty() {
                token.scopes.extend(add);
                token.scopes.sort();
                changed += 1;
            }
        }
        if changed == 0 {
            return Ok(0);
        }
        if let Err(error) = self.save() {
            self.data = old;
            return Err(error);
        }
        Ok(changed)
    }

    fn index(&self, id: &str) -> Option<usize> {
        self.data.tokens.iter().position(|token| token.id == id)
    }

    fn view(&self, token: &Token) -> View {
        View {
            id: token.id.clone(),
            name: token.name.clone(),
            group: token.group.clone(),
            hint: token.hint.clone(),
            scopes: token.scopes.clone(),
            legacy: token.legacy,
            disabled: token.disabled,
            expired: token
                .expires_at
                .is_some_and(|expiry| (self.now)() >= expiry),
            created_at: token.created_at,
            expires_at: token.expires_at,
            last_used_at: token.last_used_at,
            last_used_ip: token.last_used_ip.clone(),
        }
    }

    fn normalize(&self, input: &mut Input, check_expiry: bool) -> Result<(), TokenError> {
        input.name = input.name.trim().to_owned();
        if input.name.is_empty() {
            return Err(TokenError::InvalidInput("请填写令牌名称".into()));
        }
        if input.name.chars().count() > MAX_NAME_LEN {
            return Err(TokenError::InvalidInput(format!(
                "令牌名称不能超过 {MAX_NAME_LEN} 个字符"
            )));
        }
        if input.scopes.is_empty() {
            return Err(TokenError::InvalidInput("至少选择一项权限".into()));
        }
        let mut seen = HashSet::new();
        let mut scopes = Vec::new();
        for scope in &input.scopes {
            let scope = scope.trim();
            if !valid_scope(scope, &self.domains) {
                return Err(TokenError::InvalidInput(format!("权限 {scope:?} 无效")));
            }
            if seen.insert(scope.to_owned()) {
                scopes.push(scope.to_owned());
            }
        }
        scopes.sort();
        input.scopes = scopes;
        if let Some(group) = input.group.as_mut() {
            normalize_group(group)?;
        }
        if check_expiry
            && input
                .expires_at
                .is_some_and(|expiry| expiry <= (self.now)())
        {
            return Err(TokenError::InvalidInput("过期时间必须晚于当前时间".into()));
        }
        Ok(())
    }

    fn generate(&self) -> String {
        format!("{PREFIX}{}", hex(&(self.rng)(24)))
    }

    fn new_id(&self) -> String {
        hex(&(self.rng)(6))
    }

    fn save(&self) -> Result<(), TokenError> {
        let bytes = serde_json::to_vec_pretty(&self.data)
            .map_err(|error| TokenError::Config(error.to_string()))?;
        self.store
            .save_raw(STORE_NAME, &bytes)
            .map_err(TokenError::from)
    }
}

fn normalize_group(group: &mut String) -> Result<(), TokenError> {
    *group = group.trim().to_owned();
    if group.chars().count() > 64 {
        return Err(TokenError::InvalidInput("分组名称过长".into()));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scopes() {
        assert_eq!(
            Scope::parse("frp:read"),
            Some(Scope {
                domain: "frp".into(),
                write: false
            })
        );
        assert_eq!(
            Scope::parse("*:write"),
            Some(Scope {
                domain: "*".into(),
                write: true
            })
        );
        assert_eq!(Scope::parse("frp:admin"), None);
    }

    #[test]
    fn marks_sensitive_paths() {
        assert!(required("PUT", "/api/system/security/ack").forbidden);
        assert!(required("GET", "/api/account").session_only);
        assert_eq!(path_domain("/api/frp/instances"), Some("frp"));
    }

    #[test]
    fn required_scopes_match_go() {
        let cases = [
            ("GET", "/api/ddns/tasks", "ddns:read"),
            ("POST", "/api/ddns/tasks", "ddns:write"),
            ("GET", "/api/ddns/logs", "ddns:read"),
            ("DELETE", "/api/ddns/logs", "ddns:write"),
            ("GET", "/api/status", "status:read"),
            ("GET", "/api/system/update/state", "status:read"),
            ("GET", "/api/logs", "logs:read"),
            ("DELETE", "/api/logs", "logs:write"),
            ("GET", "/api/logs/sources", "logs:read"),
            ("GET", "/api/logs/export", "logs:read"),
            ("GET", "/api/webservice/logs/sources", "webservice:read"),
            ("GET", "/api/webservice/logs/export", "webservice:read"),
            ("GET", "/api/docker/images/abc/export", "docker:write"),
            ("POST", "/api/import/lucky", "import:write"),
            ("GET", "/api/session", ANY),
            ("GET", "/api/openapi.json", ANY),
            ("GET", "/api/geoip/lookup", ANY),
            ("GET", "/api/ssl/certs/abc/download", "ssl:write"),
            (
                "GET",
                "/api/webterminal/connections/abc/ws",
                "webterminal:write",
            ),
            (
                "GET",
                "/api/docker/containers/abc/files/read",
                "docker:write",
            ),
            ("GET", "/api/docker/containers/abc/logs", "docker:read"),
            ("GET", "/api/webservice/connections", "webservice:read"),
            (
                "POST",
                "/api/webservice/connections/close",
                "webservice:write",
            ),
            (
                "GET",
                "/api/docker/containers/abc/files/list",
                "docker:write",
            ),
            ("GET", "/api/storage/files/k/list", "storage:write"),
            ("GET", "/api/webterminal/sftp/k/list", "webterminal:write"),
            ("GET", "/api/docker/containers/abc", "docker:read"),
            ("GET", "/api/frp/clients/abc/secrets", "frp:write"),
            ("GET", "/api/netbird/instances/abc/status", "netbird:read"),
            ("PUT", "/api/webdav/shared-users", SHARED_FILE_USER_SCOPE),
            ("GET", "/api/ftp/shared-users", "ftp:read"),
            ("GET", "/api/wol/ssh-targets", "wol:read,webterminal:read"),
            (
                "POST",
                "/api/wol/devices/abc/shutdown",
                "wol:write,webterminal:write",
            ),
            ("GET", "/api/tokens", DENIED),
            ("PUT", "/api/account", DENIED),
            ("GET", "/api/webterminal/security/2fa/disable", DENIED),
            ("GET", "/index.html", DENIED),
        ];
        for (method, path, want) in cases {
            assert_eq!(required_scope(method, path), want, "{method} {path}");
        }
    }

    #[test]
    fn scope_matching_rules() {
        let cases: [(&[&str], &str, bool); 12] = [
            (&["ddns:read"], "ddns:read", true),
            (&["ddns:read"], "ddns:write", false),
            (&["ddns:write"], "ddns:read", true),
            (&["*:read"], "stun:read", true),
            (&["*:read"], "stun:write", false),
            (&["*"], "stun:write", true),
            (&["ddns:read"], ANY, true),
            (&["*"], DENIED, false),
            (&[], "ddns:read", false),
            (&["webdav:write"], SHARED_FILE_USER_SCOPE, false),
            (
                &["webdav:write", "ftp:write", "smb:write"],
                SHARED_FILE_USER_SCOPE,
                true,
            ),
            (&["*:write"], SHARED_FILE_USER_SCOPE, true),
        ];
        for (scopes, need, want) in cases {
            let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
            assert_eq!(matches_scopes(&scopes, need), want, "{need}");
        }
    }

    #[test]
    fn token_hash_and_hint() {
        let raw = "gtl_0123456789abcdef";
        assert_eq!(
            hash_of(raw),
            "10464d4e96da0c9661aec0c0a3c1cb92631f09c3381e47d73aedc96af6bc2a2c"
        );
        assert_eq!(hint_of(raw), "gtl_0123…cdef");
        assert_eq!(hint_of("short"), "shor…");
    }

    #[test]
    fn validates_scopes_against_domains() {
        let domains: std::collections::HashSet<String> =
            ["ddns", "status"].into_iter().map(str::to_string).collect();
        assert!(valid_scope("ddns:read", &domains));
        assert!(valid_scope("*:write", &domains));
        assert!(!valid_scope("unknown:read", &domains));
        assert!(!valid_scope("ddns:admin", &domains));
    }
}

#[cfg(test)]
mod manager_tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_store() -> Store {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Store::open(
            std::env::temp_dir().join(format!("gately-apitoken-{}-{nanos}", std::process::id())),
        )
        .unwrap()
    }

    fn domains() -> Vec<String> {
        vec!["ddns".into(), "status".into()]
    }

    fn fixed_rng(start: u64) -> impl Fn(usize) -> Vec<u8> + Send + Sync + 'static {
        let counter = Arc::new(AtomicU64::new(start));
        move |len| {
            let seed = counter.fetch_add(1, Ordering::Relaxed);
            (0..len)
                .map(|index| {
                    (seed.wrapping_shr((index % 8) as u32 * 8) ^ (index as u64 * 31)) as u8
                })
                .collect()
        }
    }

    #[test]
    fn time_roundtrips_as_go_rfc3339() {
        let time = Time::from_secs(1_735_689_600);
        let json = serde_json::to_string(&time).unwrap();
        assert_eq!(json, "\"2025-01-01T00:00:00Z\"");
        assert_eq!(serde_json::from_str::<Time>(&json).unwrap(), time);
        let with_nanos = Time {
            secs: 1_735_689_600,
            nanos: 123_400_000,
        };
        assert_eq!(
            serde_json::to_string(&with_nanos).unwrap(),
            "\"2025-01-01T00:00:00.1234Z\""
        );
    }

    #[test]
    fn manager_lifecycle_stores_only_hash() {
        let store = temp_store();
        let mut manager = Manager::open_with(
            store.clone(),
            &domains(),
            || Time::from_secs(1000),
            fixed_rng(7),
        )
        .unwrap();
        let (view, raw) = manager
            .create(Input::new("ci", vec!["ddns:read".into()]))
            .unwrap();
        assert!(raw.starts_with(PREFIX));
        assert!(manager.peek(&raw));
        assert!(!manager.peek("gtl_invalid"));

        let saved = fs::read_to_string(store.path(STORE_NAME).unwrap()).unwrap();
        assert!(!saved.contains(&raw));
        assert!(saved.contains(&hash_of(&raw)));

        let used = manager.authenticate(&raw, "1.2.3.4").unwrap();
        assert_eq!(used.last_used_ip, "1.2.3.4");
        assert_eq!(used.last_used_at, Some(Time::from_secs(1000)));

        let (_, rotated) = manager.regenerate(&view.id).unwrap();
        assert_ne!(rotated, raw);
        assert!(!manager.peek(&raw));
        assert!(manager.peek(&rotated));
        assert_eq!(manager.delete(&view.id).unwrap(), "ci");
        assert!(manager.list().is_empty());
    }

    #[test]
    fn manager_validates_input_and_keeps_expired_expiry_on_update() {
        let store = temp_store();
        let clock = Arc::new(AtomicI64::new(1000));
        let now = Arc::clone(&clock);
        let mut manager = Manager::open_with(
            store,
            &domains(),
            move || Time::from_secs(now.load(Ordering::Relaxed)),
            fixed_rng(11),
        )
        .unwrap();
        assert!(manager
            .create(Input::new("", vec!["ddns:read".into()]))
            .is_err());
        assert!(manager.create(Input::new("x", Vec::new())).is_err());
        assert!(manager
            .create(Input::new("x", vec!["missing:read".into()]))
            .is_err());
        let mut expired = Input::new("x", vec!["ddns:read".into()]);
        expired.expires_at = Some(Time::from_secs(999));
        assert!(manager.create(expired).is_err());

        let mut input = Input::new("ci", vec!["ddns:read".into(), "ddns:read".into()]);
        input.expires_at = Some(Time::from_secs(2000));
        let (view, _) = manager.create(input).unwrap();
        assert_eq!(view.scopes, vec!["ddns:read".to_owned()]);

        clock.store(3000, Ordering::Relaxed);
        let mut update = Input::new("renamed", vec!["status:read".into()]);
        update.expires_at = Some(Time::from_secs(2000));
        assert_eq!(manager.update(&view.id, update).unwrap().name, "renamed");
        let mut invalid_update = Input::new("again", vec!["status:read".into()]);
        invalid_update.expires_at = Some(Time::from_secs(4000));
        assert!(manager.update(&view.id, invalid_update).is_ok());
    }

    #[test]
    fn manager_orders_groups_and_inherits_scopes() {
        let store = temp_store();
        let clock = Arc::new(AtomicI64::new(1000));
        let now = Arc::clone(&clock);
        let mut manager = Manager::open_with(
            store.clone(),
            &domains(),
            move || Time::from_secs(now.load(Ordering::Relaxed)),
            fixed_rng(19),
        )
        .unwrap();
        let mut ids = Vec::new();
        for index in 0..3 {
            clock.store(1000 + index, Ordering::Relaxed);
            let name = format!("token-{index}");
            let (view, _) = manager
                .create(Input::new(name, vec!["ddns:read".into()]))
                .unwrap();
            ids.push(view.id);
        }
        let listed: Vec<String> = manager.list().into_iter().map(|view| view.id).collect();
        assert_eq!(listed, ids.iter().rev().cloned().collect::<Vec<_>>());

        let reversed: Vec<String> = ids.iter().rev().cloned().collect();
        manager.order(&reversed).unwrap();
        manager.set_group(&ids[..2], "  grouped  ".into()).unwrap();
        assert_eq!(manager.inherit_scopes("ddns", "status").unwrap(), 3);
        assert!(manager.list()[0].scopes.contains(&"status:read".to_owned()));

        let reopened = Manager::open(store, &domains()).unwrap();
        let views = reopened.list();
        assert!(reopened.data.ordered);
        assert_eq!(views[0].id, reversed[0]);
        assert_eq!(views[1].group, "grouped");
    }

    #[test]
    fn manager_imports_legacy_and_flushes_usage() {
        let store = temp_store();
        let raw = "gtl_legacytoken0123456789";
        let mut manager = Manager::open_with(
            store.clone(),
            &domains(),
            || Time::from_secs(1000),
            fixed_rng(23),
        )
        .unwrap();
        manager.import_legacy(raw).unwrap();
        manager.import_legacy(raw).unwrap();
        assert_eq!(manager.list().len(), 1);
        assert!(manager.list()[0].legacy);
        assert_eq!(manager.list()[0].scopes, vec!["*".to_owned()]);

        manager.authenticate(raw, "10.0.0.8").unwrap();
        manager.flush();
        let reopened = Manager::open(store, &domains()).unwrap();
        assert_eq!(reopened.list()[0].last_used_ip, "10.0.0.8");
        assert_eq!(reopened.list()[0].last_used_at, Some(Time::from_secs(1000)));
    }
}
