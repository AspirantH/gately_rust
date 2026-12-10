//! Go 版 `internal/modules/cron` 的可测试纯函数边界与模块骨架。
//!
//! 已迁移：任务字段校验、重试边界、cron 表达式解析与下次执行时间、Webhook 配置
//! 校验、URL 错误脱敏、输出摘要和模块路由表。调度器、命令执行与 HTTP 处理器
//! 将在 HTTP 服务阶段接入。

use gately_module::{Env, Module as ModuleTrait, ModuleError, Route, Runtime};
use std::fmt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const ID: &str = "cron";
pub const TITLE: &str = "计划任务";

pub const TYPE_COMMAND: &str = "command";
pub const TYPE_HTTP: &str = "http";

pub const HISTORY_SIZE: usize = 20;
pub const MAX_RETRIES: i32 = 5;
pub const MAX_RETRY_INTERVAL: i32 = 3600;
pub const DEFAULT_RETRY_INTERVAL: i32 = 10;
pub const MAX_GROUP_LEN: usize = 64;

const MONTH_NAMES: &[&str] = &[
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const DOW_NAMES: &[&str] = &["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronError(pub String);

impl CronError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for CronError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CronError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FieldSet {
    values: Vec<u32>,
    wildcard: bool,
}

impl FieldSet {
    fn parse(raw: &str, min: u32, max: u32, names: Option<&[&str]>) -> Result<Self, CronError> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Err(CronError::new("cron 表达式字段不能为空"));
        }
        let mut values = Vec::new();
        for part in raw.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(CronError::new("cron 表达式字段不能包含空项"));
            }
            let (base, step) = match part.split_once('/') {
                Some((base, step)) => {
                    let step = step
                        .parse::<u32>()
                        .map_err(|_| CronError::new(format!("cron 表达式步长无效: {}", part)))?;
                    if step == 0 {
                        return Err(CronError::new("cron 表达式步长必须大于 0"));
                    }
                    (base.trim(), step)
                }
                None => (part, 1),
            };
            let wildcard = base == "*" || base == "?";
            let (start, end) = if wildcard {
                (min, max)
            } else if let Some((left, right)) = base.split_once('-') {
                (
                    parse_field_value(left.trim(), min, max, names)?,
                    parse_field_value(right.trim(), min, max, names)?,
                )
            } else {
                let value = parse_field_value(base, min, max, names)?;
                (value, value)
            };
            if start < min || start > max || end < min || end > max || start > end {
                return Err(CronError::new(format!("cron 表达式字段超出范围: {}", part)));
            }
            let mut value = start;
            loop {
                if !values.contains(&value) {
                    values.push(value);
                }
                match value.checked_add(step) {
                    Some(next) if next <= end => value = next,
                    _ => break,
                }
            }
        }
        if values.is_empty() {
            return Err(CronError::new("cron 表达式字段无效"));
        }
        values.sort_unstable();
        Ok(Self {
            values,
            wildcard: raw == "*" || raw == "?",
        })
    }

    fn contains(&self, value: u32) -> bool {
        self.values.contains(&value)
    }

    fn first_after(&self, value: u32) -> Option<u32> {
        self.values.iter().copied().find(|item| *item >= value)
    }
}

fn parse_field_value(
    token: &str,
    min: u32,
    max: u32,
    names: Option<&[&str]>,
) -> Result<u32, CronError> {
    let value = if let Some(names) = names {
        names
            .iter()
            .position(|name| name.eq_ignore_ascii_case(token))
            .map(|index| min + index as u32)
    } else {
        None
    };
    let value = match value {
        Some(value) => value,
        None => token
            .parse::<u32>()
            .map_err(|_| CronError::new(format!("cron 表达式字段无效: {}", token)))?,
    };
    if value < min || value > max {
        return Err(CronError::new(format!(
            "cron 表达式字段超出范围: {}",
            token
        )));
    }
    Ok(value)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CronFields {
    seconds: FieldSet,
    minutes: FieldSet,
    hours: FieldSet,
    dom: FieldSet,
    month: FieldSet,
    dow: FieldSet,
}

impl CronFields {
    fn parse(parts: &[&str]) -> Result<Self, CronError> {
        if parts.len() != 5 {
            return Err(CronError::new("cron 表达式字段数量无效"));
        }
        Ok(Self {
            seconds: FieldSet::parse("0", 0, 59, None)?,
            minutes: FieldSet::parse(parts[0], 0, 59, None)?,
            hours: FieldSet::parse(parts[1], 0, 23, None)?,
            dom: FieldSet::parse(parts[2], 1, 31, None)?,
            month: FieldSet::parse(parts[3], 1, 12, Some(MONTH_NAMES))?,
            dow: FieldSet::parse(parts[4], 0, 6, Some(DOW_NAMES))?,
        })
    }

    fn with_seconds(mut self, seconds: &str) -> Result<Self, CronError> {
        self.seconds = FieldSet::parse(seconds, 0, 59, None)?;
        Ok(self)
    }

    fn next_after(&self, base: SystemTime) -> Option<SystemTime> {
        let base_secs = base.duration_since(UNIX_EPOCH).ok()?.as_secs();
        let base_minute = base_secs / 60;
        let base_second = (base_secs % 60) as u32;
        let mut minute = base_minute;
        let limit = minute.saturating_add(366 * 24 * 60);
        while minute < limit {
            let minute_secs = minute.checked_mul(60)?;
            let days = (minute_secs / 86_400) as i64;
            let (_, month, day) = civil_from_days(days);
            let dow = (days + 4).rem_euclid(7) as u32;
            let dom_ok = !self.dom.wildcard && self.dom.contains(day);
            let dow_ok = !self.dow.wildcard && self.dow.contains(dow);
            let day_ok = match (self.dom.wildcard, self.dow.wildcard) {
                (true, true) => true,
                (false, true) => dom_ok,
                (true, false) => dow_ok,
                (false, false) => dom_ok || dow_ok,
            };
            let second_of_day = minute_secs % 86_400;
            let hour = (second_of_day / 3600) as u32;
            let minute_of_hour = ((second_of_day % 3600) / 60) as u32;
            if self.month.contains(month)
                && day_ok
                && self.hours.contains(hour)
                && self.minutes.contains(minute_of_hour)
            {
                let earliest_second = if minute == base_minute {
                    base_second + 1
                } else {
                    0
                };
                if let Some(second) = self.seconds.first_after(earliest_second) {
                    return UNIX_EPOCH
                        .checked_add(Duration::from_secs(minute_secs + second as u64));
                }
            }
            minute += 1;
        }
        None
    }
}

/// 与 Go `robfig/cron/v3` 的 SecondOptional + Descriptor 解析器对应的子集。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    every: Option<Duration>,
    fields: Option<CronFields>,
}

impl Schedule {
    pub fn parse(spec: &str) -> Result<Self, CronError> {
        let spec = spec.trim();
        if let Some(rest) = spec.strip_prefix('@') {
            return Self::parse_descriptor(rest);
        }
        let parts: Vec<&str> = spec.split_whitespace().collect();
        let (seconds, fields) = match parts.len() {
            5 => ("0", CronFields::parse(&parts)?),
            6 => (parts[0], CronFields::parse(&parts[1..])?),
            _ => return Err(CronError::new("cron 表达式字段数量无效")),
        };
        Ok(Self {
            every: None,
            fields: Some(fields.with_seconds(seconds)?),
        })
    }

    fn parse_descriptor(rest: &str) -> Result<Self, CronError> {
        let mut pieces = rest.splitn(2, char::is_whitespace);
        let name = pieces.next().unwrap_or("").to_ascii_lowercase();
        let args = pieces.next().unwrap_or("").trim();
        if name == "every" {
            return Ok(Self {
                every: Some(parse_duration(args)?),
                fields: None,
            });
        }
        if !args.is_empty() {
            return Err(CronError::new("cron 描述符参数无效"));
        }
        let spec = match name.as_str() {
            "yearly" | "annually" => "0 0 1 1 *",
            "monthly" => "0 0 1 * *",
            "weekly" => "0 0 * * 0",
            "daily" | "midnight" => "0 0 * * *",
            "hourly" => "0 * * * *",
            _ => return Err(CronError::new(format!("未知的 cron 描述符 @{}", name))),
        };
        let parts: Vec<&str> = spec.split_whitespace().collect();
        Ok(Self {
            every: None,
            fields: Some(CronFields::parse(&parts)?.with_seconds("0")?),
        })
    }

    pub fn next_after(&self, base: SystemTime) -> Option<SystemTime> {
        if let Some(interval) = self.every {
            return next_every(interval, base);
        }
        self.fields.as_ref()?.next_after(base)
    }
}

fn next_every(interval: Duration, base: SystemTime) -> Option<SystemTime> {
    if interval.is_zero() {
        return None;
    }
    let elapsed = base.duration_since(UNIX_EPOCH).ok()?.as_nanos();
    let step = interval.as_nanos();
    let steps = elapsed / step + 1;
    let total = step.checked_mul(steps)?;
    if total > u64::MAX as u128 {
        return None;
    }
    UNIX_EPOCH.checked_add(Duration::from_nanos(total as u64))
}

fn parse_duration(raw: &str) -> Result<Duration, CronError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(CronError::new("@every 缺少时长"));
    }
    let bytes = raw.as_bytes();
    let mut pos = 0;
    let mut total = 0f64;
    let mut saw_unit = false;
    while pos < bytes.len() {
        let number_start = pos;
        while pos < bytes.len() && (bytes[pos].is_ascii_digit() || bytes[pos] == b'.') {
            pos += 1;
        }
        if number_start == pos {
            return Err(CronError::new(format!("无效的时长 {}", raw)));
        }
        let value = raw[number_start..pos]
            .parse::<f64>()
            .map_err(|_| CronError::new(format!("无效的时长 {}", raw)))?;
        let suffix = &raw[pos..];
        let (multiplier, width) = if suffix.starts_with("ns") {
            (1e-9, 2)
        } else if suffix.starts_with("µs") {
            (1e-6, "µs".len())
        } else if suffix.starts_with("us") {
            (1e-6, 2)
        } else if suffix.starts_with("ms") {
            (1e-3, 2)
        } else {
            match suffix.as_bytes().first() {
                Some(b's') => (1.0, 1),
                Some(b'm') => (60.0, 1),
                Some(b'h') => (3600.0, 1),
                _ => return Err(CronError::new(format!("无效的时长 {}", raw))),
            }
        };
        pos += width;
        total += value * multiplier;
        saw_unit = true;
    }
    if !saw_unit || !total.is_finite() || total < 0.0 {
        return Err(CronError::new(format!("无效的时长 {}", raw)));
    }
    Ok(Duration::from_secs_f64(total))
}

/// 从 Unix 天数换算 UTC 年月日；epoch 为 1970-01-01。
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpConfig {
    pub enable: bool,
    pub url: String,
    pub method: String,
    pub headers: Vec<String>,
    pub body: String,
    pub success_content: Vec<String>,
    pub timeout: i32,
    pub insecure_skip_verify: bool,
    pub proxy: String,
}

impl HttpConfig {
    /// 对应 Go `webhook.Config.Validate()`；未启用时不做检查。
    pub fn validate(&mut self) -> Result<(), CronError> {
        if !self.enable {
            return Ok(());
        }
        let parts = parse_url_parts(&self.url).ok_or_else(|| CronError::new("Webhook 地址无效"))?;
        if parts.scheme != "http" && parts.scheme != "https" {
            return Err(CronError::new("Webhook 地址无效"));
        }
        let method = self.method.trim().to_ascii_uppercase();
        if !matches!(
            method.as_str(),
            "" | "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
        ) {
            return Err(CronError::new(format!(
                "不支持的 Webhook 方法 {:?}",
                self.method
            )));
        }
        for header in &self.headers {
            let header = header.trim();
            if header.is_empty() {
                continue;
            }
            let (key, _) = header.split_once(':').ok_or_else(|| {
                CronError::new(format!("请求头格式应为 Key: Value，实际 {:?}", header))
            })?;
            if key.trim().is_empty() {
                return Err(CronError::new(format!(
                    "请求头格式应为 Key: Value，实际 {:?}",
                    header
                )));
            }
        }
        self.proxy = normalize_proxy(&self.proxy);
        validate_proxy(&self.proxy)
    }
}

#[derive(Debug, Clone)]
struct UrlParts {
    scheme: String,
    host: String,
    path: String,
    query: String,
    fragment: String,
}

fn parse_url_parts(raw: &str) -> Option<UrlParts> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    if scheme.is_empty()
        || scheme
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let split = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..split];
    let suffix = &rest[split..];
    if authority.is_empty() {
        return None;
    }
    let hostport = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (hostname, port) = if let Some(inside) = hostport.strip_prefix('[') {
        let close = inside.find(']')?;
        let hostname = &inside[..close];
        let remainder = &inside[close + 1..];
        let port = match remainder {
            "" => None,
            value if value.starts_with(':') => Some(parse_port(&value[1..])?),
            _ => return None,
        };
        (hostname.to_string(), port)
    } else {
        match hostport.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                (host.to_string(), Some(parse_port(port)?))
            }
            _ => (hostport.to_string(), None),
        }
    };
    if hostname.is_empty() || port == Some(0) {
        return None;
    }
    let (path, query, fragment) = match suffix.strip_prefix('/') {
        Some(rest) => {
            let path_end = rest.find(['?', '#']).unwrap_or(rest.len());
            let path = format!("/{}", &rest[..path_end]);
            let after_path = &rest[path_end..];
            let query = after_path
                .strip_prefix('?')
                .map(|value| value.split('#').next().unwrap_or(value))
                .unwrap_or("");
            let fragment = after_path
                .split_once('#')
                .map(|(_, value)| value)
                .unwrap_or("");
            (path, query.to_string(), fragment.to_string())
        }
        None => {
            let query = suffix
                .strip_prefix('?')
                .map(|value| value.split('#').next().unwrap_or(value))
                .unwrap_or("");
            let fragment = suffix.split_once('#').map(|(_, value)| value).unwrap_or("");
            (String::new(), query.to_string(), fragment.to_string())
        }
    };
    Some(UrlParts {
        scheme: scheme.to_ascii_lowercase(),
        host: hostport.to_string(),
        path,
        query,
        fragment,
    })
}

fn parse_port(raw: &str) -> Option<u16> {
    let port = raw.parse::<u32>().ok()?;
    (1..=65535).contains(&port).then_some(port as u16)
}

pub fn normalize_proxy(setting: &str) -> String {
    let setting = setting.trim();
    if setting.eq_ignore_ascii_case("direct") {
        "direct".to_string()
    } else if setting.eq_ignore_ascii_case("update") {
        "update".to_string()
    } else {
        setting.to_string()
    }
}

pub fn validate_proxy(setting: &str) -> Result<(), CronError> {
    let setting = normalize_proxy(setting);
    if matches!(setting.as_str(), "" | "direct" | "update") {
        return Ok(());
    }
    let parts = parse_url_parts(&setting).ok_or_else(|| CronError::new("代理地址无效"))?;
    if !matches!(
        parts.scheme.as_str(),
        "http" | "https" | "socks5" | "socks5h"
    ) {
        return Err(CronError::new("代理地址无效"));
    }
    if (parts.path.is_empty() || parts.path == "/")
        && parts.query.is_empty()
        && parts.fragment.is_empty()
    {
        Ok(())
    } else {
        Err(CronError::new("代理地址无效"))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Task {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub spec: String,
    pub task_type: String,
    pub command: String,
    pub http: HttpConfig,
    pub remark: String,
    pub retries: i32,
    pub retry_interval: i32,
    pub mute_fail: bool,
}

impl Task {
    pub fn validate(&mut self) -> Result<(), CronError> {
        self.group = self.group.trim().to_string();
        if self.group.chars().count() > MAX_GROUP_LEN {
            return Err(CronError::new(format!(
                "分组名称不能超过 {} 个字符",
                MAX_GROUP_LEN
            )));
        }
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err(CronError::new("名称不能为空"));
        }
        if !(0..=MAX_RETRIES).contains(&self.retries) {
            return Err(CronError::new(format!(
                "重试次数需在 0 到 {} 之间",
                MAX_RETRIES
            )));
        }
        if !(0..=MAX_RETRY_INTERVAL).contains(&self.retry_interval) {
            return Err(CronError::new(format!(
                "重试间隔需在 0 到 {} 秒之间",
                MAX_RETRY_INTERVAL
            )));
        }
        if self.retries > 0 && self.retry_interval == 0 {
            self.retry_interval = DEFAULT_RETRY_INTERVAL;
        }
        if self.retries == 0 {
            self.retry_interval = 0;
        }
        self.spec = self.spec.trim().to_string();
        Schedule::parse(&self.spec)?;
        match self.task_type.as_str() {
            "" | TYPE_COMMAND => {
                self.task_type = TYPE_COMMAND.to_string();
                if self.command.trim().is_empty() {
                    return Err(CronError::new("命令不能为空"));
                }
            }
            TYPE_HTTP => {
                self.http.enable = true;
                self.http.validate()?;
            }
            other => return Err(CronError::new(format!("未知的任务类型 {:?}", other))),
        }
        Ok(())
    }
}

/// 将连接错误中的完整 URL 收敛为 `scheme://host`，避免路径/查询串里的令牌外泄。
pub fn redact_url_in_text(text: &str) -> String {
    let mut out = String::new();
    let mut cursor = 0;
    while cursor < text.len() {
        let next = find_url_scheme(text, cursor);
        match next {
            Some(start) => {
                out.push_str(&text[cursor..start]);
                let end = text[start..]
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'))
                    .map(|offset| start + offset)
                    .unwrap_or(text.len());
                match parse_url_parts(&text[start..end]) {
                    Some(parts) => out.push_str(&format!("{}://{}", parts.scheme, parts.host)),
                    None => out.push_str("(hidden)"),
                }
                cursor = end;
            }
            None => {
                out.push_str(&text[cursor..]);
                break;
            }
        }
    }
    out
}

fn find_url_scheme(text: &str, from: usize) -> Option<usize> {
    let tail = &text[from..];
    let http = tail.find("http://").map(|offset| from + offset);
    let https = tail.find("https://").map(|offset| from + offset);
    match (http, https) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// 对应 Go `firstLine`：第一个非空行，按 rune 截断到 200 个字符。
pub fn first_line(value: &str) -> String {
    for line in value.split('\n') {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let chars: Vec<char> = line.chars().collect();
        if chars.len() > 200 {
            return format!("{}…", chars[..200].iter().collect::<String>());
        }
        return line.to_string();
    }
    String::new()
}

/// 对应 Go `script.Summarize`：按 rune 截断并追加三个点。
pub fn summarize(value: &str, limit: usize) -> String {
    let value = value.trim();
    let chars: Vec<char> = value.chars().collect();
    if chars.len() > limit {
        return format!("{}...", chars[..limit].iter().collect::<String>());
    }
    value.to_string()
}

/// 计划任务模块的 Rust 骨架；调度器与执行器在后续阶段接入。
pub struct Module {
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
            config_dir: PathBuf::new(),
            initialized: false,
            started: false,
            stopped: false,
        }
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
            Route::new("GET", "tasks"),
            Route::new("POST", "tasks"),
            Route::new("POST", "tasks/{key}/copy"),
            Route::new("PUT", "tasks/{key}"),
            Route::new("DELETE", "tasks/{key}"),
            Route::new("PUT", "tasks/{key}/enable"),
            Route::new("PUT", "tasks-order"),
            Route::new("PUT", "tasks-enable"),
            Route::new("POST", "tasks-delete"),
            Route::new("PUT", "tasks-group"),
            Route::new("POST", "tasks/{key}/run"),
            Route::new("POST", "test"),
            Route::new("POST", "parse"),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_767_225_600)
    }

    fn task(spec: &str) -> Task {
        Task {
            name: "a".into(),
            spec: spec.into(),
            command: "true".into(),
            ..Task::default()
        }
    }

    #[test]
    fn parses_go_cron_examples() {
        for spec in ["0 3 * * *", "*/5 * * * * *", "@every 10m", "@daily"] {
            assert!(Schedule::parse(spec).is_ok(), "{} 应合法", spec);
        }
        for spec in ["", "bad", "61 * * * *", "* * * 13 *", "@wrong"] {
            assert!(Schedule::parse(spec).is_err(), "{} 应非法", spec);
        }
    }

    #[test]
    fn computes_next_run_like_go() {
        let daily = Schedule::parse("0 3 * * *").unwrap();
        assert_eq!(
            daily.next_after(base()),
            Some(UNIX_EPOCH + Duration::from_secs(1_767_236_400))
        );
        let seconds = Schedule::parse("*/5 * * * * *").unwrap();
        assert_eq!(
            seconds.next_after(base()),
            Some(UNIX_EPOCH + Duration::from_secs(1_767_225_605))
        );
        let every = Schedule::parse("@every 10m").unwrap();
        assert_eq!(
            every.next_after(base()),
            Some(UNIX_EPOCH + Duration::from_secs(1_767_226_200))
        );
        let daily = Schedule::parse("@daily").unwrap();
        assert_eq!(
            daily.next_after(base()),
            Some(UNIX_EPOCH + Duration::from_secs(1_767_312_000))
        );
    }

    #[test]
    fn validates_task_and_retry_bounds() {
        for spec in ["0 3 * * *", "*/5 * * * * *", "@every 10m", "@daily"] {
            let mut item = task(spec);
            assert!(item.validate().is_ok(), "{} 应合法", spec);
            assert_eq!(item.task_type, TYPE_COMMAND);
        }
        let mut bad = task("bad");
        assert!(bad.validate().is_err());
        bad = Task {
            spec: "@daily".into(),
            command: "true".into(),
            ..Task::default()
        };
        assert!(bad.validate().is_err());
        bad = task("@daily");
        bad.command.clear();
        assert!(bad.validate().is_err());
        bad = task("@daily");
        bad.task_type = TYPE_HTTP.into();
        assert!(bad.validate().is_err());

        let mut enabled = task("@daily");
        enabled.retries = 3;
        enabled.validate().unwrap();
        assert_eq!(enabled.retry_interval, DEFAULT_RETRY_INTERVAL);
        let mut kept = task("@daily");
        kept.retries = 2;
        kept.retry_interval = 45;
        kept.validate().unwrap();
        assert_eq!(kept.retry_interval, 45);
        let mut off = task("@daily");
        off.retry_interval = 30;
        off.validate().unwrap();
        assert_eq!(off.retry_interval, 0);
        let mut edge = task("@daily");
        edge.retries = MAX_RETRIES;
        edge.retry_interval = MAX_RETRY_INTERVAL;
        assert!(edge.validate().is_ok());
        for (retries, interval) in [
            (-1, 0),
            (MAX_RETRIES + 1, 0),
            (1, -1),
            (1, MAX_RETRY_INTERVAL + 1),
        ] {
            let mut invalid = task("@daily");
            invalid.retries = retries;
            invalid.retry_interval = interval;
            assert!(invalid.validate().is_err());
        }
        let mut long_group = task("@daily");
        long_group.group = "组".repeat(MAX_GROUP_LEN + 1);
        assert!(long_group.validate().is_err());
    }

    #[test]
    fn validates_webhook_config() {
        let mut http = HttpConfig {
            enable: true,
            url: "https://example.com/hook".into(),
            method: "post".into(),
            headers: vec!["X-Token: t".into(), "".into()],
            proxy: " DIRECT ".into(),
            ..HttpConfig::default()
        };
        assert!(http.validate().is_ok());
        assert_eq!(http.proxy, "direct");

        http.method = "TRACE".into();
        assert!(http.validate().is_err());
        http.method.clear();
        http.headers = vec!["bad-header".into()];
        assert!(http.validate().is_err());
        http.headers.clear();
        http.proxy = "http://proxy.example:8080/path".into();
        assert!(http.validate().is_err());
        http.proxy.clear();
        http.url.clear();
        assert!(http.validate().is_err());
        http.enable = false;
        assert!(http.validate().is_ok());
    }

    #[test]
    fn redacts_url_credentials_in_errors() {
        let message =
            "Get \"http://127.0.0.1:1234/bot123:SECRET/sendMessage?key=SECRETKEY\": dial tcp";
        let redacted = redact_url_in_text(message);
        assert!(redacted.contains("http://127.0.0.1:1234"));
        assert!(!redacted.contains("SECRET"));
        assert!(redact_url_in_text("no url here").contains("no url here"));
    }

    #[test]
    fn first_line_and_summarize_match_go() {
        assert_eq!(first_line("\n  hello \nworld"), "hello");
        assert_eq!(first_line("  \n"), "");
        assert_eq!(first_line(&"x".repeat(201)).chars().count(), 201);
        assert!(first_line(&"x".repeat(201)).ends_with('…'));
        assert_eq!(summarize("  abc  ", 10), "abc");
        assert_eq!(summarize("abcdef", 3), "abc...");
    }
}
