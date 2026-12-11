//! Go 版 `internal/modules/cron` 的 DTO、调度运行时与 HTTP 路由。
//!
//! 任务配置持久化到 `cron.json`，执行历史只保存在内存；任务可通过 cron 表达式
//! 或手动触发执行，支持重试、webhook 与命令两种执行方式和失败事件发布。

use gately_config::Store;
use gately_events::{self, Notice};
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, Module as ModuleTrait, ModuleError, Request as HttpRequest, Response, Route, Runtime,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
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
    hostname: String,
    port: Option<u16>,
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
        hostname,
        port,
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Task {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub spec: String,
    #[serde(rename = "type")]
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct FileConfig {
    tasks: Vec<Task>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Run {
    pub start: String,
    pub duration_ms: i64,
    pub ok: bool,
    pub output: String,
    pub manual: bool,
    pub attempts: i32,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskView {
    #[serde(flatten)]
    pub task: Task,
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_run: Option<String>,
    pub history: Vec<Run>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HookVar {
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "is_false")]
    pub sample: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookTrial {
    pub ok: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub method: String,
    pub url: String,
    pub headers: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub body: String,
    #[serde(skip_serializing_if = "is_zero_u16")]
    pub status: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub response: String,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptTrial {
    pub ok: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub exit_code: i32,
    pub output: String,
    #[serde(skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub timed_out: bool,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HookResult {
    pub vars: Vec<HookVar>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_stun_rules: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook: Option<WebhookTrial>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<ScriptTrial>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_u16(value: &u16) -> bool {
    *value == 0
}

struct ModuleState {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    tasks: Vec<Task>,
    history: HashMap<String, Vec<Run>>,
    running: HashSet<String>,
    aborts: HashMap<String, Arc<AtomicBool>>,
    next_runs: HashMap<String, SystemTime>,
    seq: u64,
    cancel: Arc<AtomicBool>,
    scheduler: Option<thread::JoinHandle<()>>,
    workers: Vec<thread::JoinHandle<()>>,
    started: bool,
    stopped: bool,
}

impl Default for ModuleState {
    fn default() -> Self {
        Self {
            store: None,
            logs: None,
            tasks: Vec::new(),
            history: HashMap::new(),
            running: HashSet::new(),
            aborts: HashMap::new(),
            next_runs: HashMap::new(),
            seq: 0,
            cancel: Arc::new(AtomicBool::new(false)),
            scheduler: None,
            workers: Vec::new(),
            started: false,
            stopped: false,
        }
    }
}

pub struct Module {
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
            state: Arc::new(Mutex::new(ModuleState::default())),
        }
    }

    fn lock(state: &Arc<Mutex<ModuleState>>) -> std::sync::MutexGuard<'_, ModuleState> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn save_locked(state: &ModuleState) -> Result<(), String> {
        let store = state
            .store
            .as_ref()
            .ok_or_else(|| "配置存储未初始化".to_string())?;
        let config = FileConfig {
            tasks: state.tasks.clone(),
        };
        let text = format!(
            "{}\n",
            serde_json::to_string_pretty(&config).map_err(|error| error.to_string())?
        );
        store
            .save_raw(ID, text.as_bytes())
            .map_err(|error| error.to_string())
    }

    fn format_time(time: SystemTime) -> String {
        let seconds = time
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
        let rest = seconds.rem_euclid(86_400);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            rest / 3600,
            rest / 60 % 60,
            rest % 60
        )
    }

    fn display_time(time: SystemTime) -> String {
        let text = Self::format_time(time);
        format!("{} {}", &text[..10], &text[11..19])
    }

    fn new_key(state: &mut ModuleState) -> String {
        state.seq = state.seq.wrapping_add(1);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        format!("{:012x}", stamp ^ state.seq)
    }

    fn normalize_group(group: &str) -> Result<String, String> {
        let group = group.trim();
        if group.chars().count() > MAX_GROUP_LEN {
            return Err(format!("分组名称不能超过 {MAX_GROUP_LEN} 个字符"));
        }
        Ok(group.to_string())
    }

    fn batch_keys(keys: &[String]) -> Result<Vec<String>, String> {
        if keys.len() > 1000 {
            return Err("一次最多操作 500 个条目".to_string());
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for key in keys {
            if !key.is_empty() && seen.insert(key.clone()) {
                out.push(key.clone());
            }
        }
        if out.is_empty() {
            return Err("请选择要操作的条目".to_string());
        }
        if out.len() > 500 {
            return Err("一次最多操作 500 个条目".to_string());
        }
        Ok(out)
    }

    fn view_locked(state: &ModuleState, task: &Task) -> TaskView {
        TaskView {
            task: task.clone(),
            running: state.running.contains(&task.key),
            next_run: state
                .next_runs
                .get(&task.key)
                .copied()
                .map(Self::format_time),
            history: state.history.get(&task.key).cloned().unwrap_or_default(),
        }
    }

    fn abort_locked(state: &mut ModuleState, key: &str) {
        if let Some(abort) = state.aborts.remove(key) {
            abort.store(true, Ordering::Relaxed);
        }
    }

    fn changed_locked(state: &mut ModuleState, key: &str) {
        Self::abort_locked(state, key);
        let next = state
            .tasks
            .iter()
            .find(|task| task.key == key && task.enable)
            .and_then(|task| Schedule::parse(&task.spec).ok())
            .and_then(|schedule| schedule.next_after(SystemTime::now()));
        match next {
            Some(next) => {
                state.next_runs.insert(key.to_string(), next);
            }
            None => {
                state.next_runs.remove(key);
            }
        }
    }

    fn removed_locked(state: &mut ModuleState, key: &str) {
        Self::abort_locked(state, key);
        state.next_runs.remove(key);
        state.history.remove(key);
        state.running.remove(key);
    }

    fn execute_task(state: &Arc<Mutex<ModuleState>>, key: String, manual: bool) -> bool {
        let (task, abort, cancel, logs) = {
            let mut state = Self::lock(state);
            let Some(task) = state.tasks.iter().find(|task| task.key == key).cloned() else {
                return false;
            };
            if state.running.contains(&key) {
                return false;
            }
            let abort = Arc::new(AtomicBool::new(false));
            state.running.insert(key.clone());
            state.aborts.insert(key.clone(), Arc::clone(&abort));
            (task, abort, Arc::clone(&state.cancel), state.logs.clone())
        };
        let source = task.name.clone();
        let clone = Arc::clone(state);
        let handle = thread::spawn(move || {
            let start = SystemTime::now();
            let begun = Instant::now();
            let total = 1 + task.retries.max(0);
            let mut attempts = 0;
            let mut out = String::new();
            let mut error: Option<String> = None;
            let mut notes = Vec::new();
            let mut canceled = false;
            while attempts < total {
                attempts += 1;
                let (text, err) = Self::attempt(&task, start);
                out = text;
                error = err;
                let Some(err) = error.clone() else {
                    break;
                };
                if attempts >= total {
                    break;
                }
                let wait = Duration::from_secs(task.retry_interval.max(0) as u64);
                if let Some(logs) = &logs {
                    logs.push(
                        "error",
                        &source,
                        format!(
                            "第 {attempts} 次尝试失败: {err}，{:?} 后重试（{}/{}）",
                            wait, attempts, task.retries
                        ),
                    );
                }
                notes.push(format!(
                    "第 {} 次尝试失败：{}",
                    attempts,
                    first_line(&format!("{err}\n{out}"))
                ));
                if !Self::wait_retry(&cancel, &abort, wait) {
                    notes.push("重试已取消".to_string());
                    canceled = true;
                    break;
                }
            }
            let duration_ms = begun.elapsed().as_millis() as i64;
            let mut output = summarize(&out, 4000);
            if let Some(err) = &error {
                output = format!("{err}\n{output}");
                output = output.trim().to_string();
                if let Some(logs) = &logs {
                    logs.push(
                        "error",
                        &source,
                        format!("执行失败（{duration_ms}ms，共尝试 {attempts} 次）: {err}"),
                    );
                }
            } else if attempts > 1 {
                if let Some(logs) = &logs {
                    logs.push(
                        "info",
                        &source,
                        format!("执行完成（{duration_ms}ms，第 {attempts} 次尝试成功）"),
                    );
                }
            } else if let Some(logs) = &logs {
                logs.push("info", &source, format!("执行完成（{duration_ms}ms）"));
            }
            if !notes.is_empty() {
                notes.push(output);
                output = notes.join("\n").trim().to_string();
            }
            let run = Run {
                start: Self::format_time(start),
                duration_ms,
                ok: error.is_none(),
                output,
                manual,
                attempts,
            };
            {
                let mut state = Self::lock(&clone);
                state.running.remove(&key);
                if state
                    .aborts
                    .get(&key)
                    .is_some_and(|value| Arc::ptr_eq(value, &abort))
                {
                    state.aborts.remove(&key);
                }
                if state.tasks.iter().any(|task| task.key == key) {
                    let history = state.history.entry(key.clone()).or_default();
                    history.push(run.clone());
                    if history.len() > HISTORY_SIZE {
                        history.drain(..history.len() - HISTORY_SIZE);
                    }
                }
            }
            if error.is_some() && !manual && !canceled && !task.mute_fail {
                let mut fields = HashMap::new();
                fields.insert("task".to_string(), task.name.clone());
                fields.insert("attempts".to_string(), attempts.to_string());
                fields.insert("error".to_string(), summarize(&run.output, 500));
                gately_events::publish_notice(Notice {
                    typ: "cron.failed".to_string(),
                    source: task.name.clone(),
                    level: "error".to_string(),
                    title: format!("计划任务执行失败：{}", task.name),
                    message: format!(
                        "计划任务 {} 执行失败（共尝试 {} 次）：{}",
                        task.name,
                        attempts,
                        first_line(&run.output)
                    ),
                    fields,
                    time: run.start.clone(),
                });
            }
        });
        let mut state = Self::lock(state);
        state.workers.push(handle);
        true
    }

    fn wait_retry(cancel: &AtomicBool, abort: &AtomicBool, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if cancel.load(Ordering::Relaxed) || abort.load(Ordering::Relaxed) {
                return false;
            }
            thread::sleep(
                Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        !cancel.load(Ordering::Relaxed) && !abort.load(Ordering::Relaxed)
    }

    fn attempt(task: &Task, start: SystemTime) -> (String, Option<String>) {
        if task.task_type == TYPE_HTTP {
            let mut vars = HashMap::new();
            vars.insert("time".to_string(), Self::display_time(start));
            vars.insert("taskName".to_string(), task.name.clone());
            match Self::webhook_send(&task.http, &vars) {
                Ok((status, body)) => (format!("HTTP {status} {body}"), None),
                Err(error) => (String::new(), Some(redact_url_in_text(&error))),
            }
        } else {
            let outcome = Self::run_command(&task.command, &task.name, Duration::from_secs(120));
            (outcome.output, outcome.error)
        }
    }

    fn run_command(command: &str, task_name: &str, timeout: Duration) -> CommandOutcome {
        let mut cmd = if cfg!(windows) {
            let mut cmd = Command::new("cmd");
            cmd.arg("/C").arg(command);
            cmd
        } else {
            let mut cmd = Command::new("sh");
            cmd.arg("-c").arg(command);
            cmd
        };
        cmd.env("taskName", task_name)
            .env("GATELY_TASKNAME", task_name)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(error) => {
                return CommandOutcome {
                    output: String::new(),
                    error: Some(error.to_string()),
                    exit_code: -1,
                    timed_out: false,
                }
            }
        };
        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let out_thread = thread::spawn(move || {
            let mut text = String::new();
            if let Some(mut stream) = stdout.take() {
                let _ = stream.read_to_string(&mut text);
            }
            text
        });
        let err_thread = thread::spawn(move || {
            let mut text = String::new();
            if let Some(mut stream) = stderr.take() {
                let _ = stream.read_to_string(&mut text);
            }
            text
        });
        let deadline = Instant::now() + timeout;
        let mut timed_out = false;
        let code = loop {
            match child.try_wait() {
                Ok(Some(value)) => break value.code().unwrap_or(-1),
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break -1;
                }
                Ok(None) => thread::sleep(Duration::from_millis(20)),
                Err(error) => {
                    return CommandOutcome {
                        output: String::new(),
                        error: Some(error.to_string()),
                        exit_code: -1,
                        timed_out: false,
                    }
                }
            }
        };
        let mut output = out_thread.join().unwrap_or_default();
        output.push_str(&err_thread.join().unwrap_or_default());
        let error = if timed_out {
            Some("命令执行超时".to_string())
        } else if code != 0 {
            Some(format!("命令退出码 {code}"))
        } else {
            None
        };
        CommandOutcome {
            output,
            error,
            exit_code: code,
            timed_out,
        }
    }

    fn render(raw: &str, vars: &HashMap<String, String>, style: RenderStyle) -> String {
        let mut out = String::new();
        let mut rest = raw;
        while let Some(start) = rest.find('{') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            let Some(end) = after.find('}') else {
                out.push('{');
                rest = after;
                continue;
            };
            let key = &after[..end];
            match vars.get(key) {
                Some(value) => match style {
                    RenderStyle::Url => out.push_str(&url_escape(value)),
                    RenderStyle::Json => out.push_str(&json_escape(value)),
                    RenderStyle::Raw => out.push_str(value),
                },
                None => out.push_str(&rest[start..start + end + 2]),
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        out
    }

    fn webhook_send(
        config: &HttpConfig,
        vars: &HashMap<String, String>,
    ) -> Result<(u16, String), String> {
        let parts = parse_url_parts(&config.url).ok_or_else(|| "Webhook 地址无效".to_string())?;
        let method = if config.method.trim().is_empty() {
            "POST".to_string()
        } else {
            config.method.trim().to_ascii_uppercase()
        };
        let url = Self::render(config.url.trim(), vars, RenderStyle::Url);
        let body = Self::render(&config.body, vars, RenderStyle::Json);
        let headers = config
            .headers
            .iter()
            .map(|header| Self::render(header, vars, RenderStyle::Raw))
            .collect::<Vec<_>>();
        let timeout = Duration::from_secs(config.timeout.clamp(1, 300).max(20) as u64);
        let (status, response) = Self::http_exchange(
            &parts.scheme,
            &method,
            &url,
            &headers,
            &body,
            timeout,
            &config.proxy,
            config.insecure_skip_verify,
        )?;
        if !(200..300).contains(&status) {
            return Err(format!("HTTP {status}: {}", shorten(&response, 200)));
        }
        if !config.success_content.is_empty()
            && !config
                .success_content
                .iter()
                .any(|needle| response.contains(needle))
        {
            return Err(format!("响应中未包含成功标识: {}", shorten(&response, 200)));
        }
        Ok((status, response))
    }

    #[allow(clippy::too_many_arguments)]
    fn http_exchange(
        scheme: &str,
        method: &str,
        url: &str,
        headers: &[String],
        body: &str,
        timeout: Duration,
        proxy: &str,
        insecure: bool,
    ) -> Result<(u16, String), String> {
        if scheme == "https" || (!proxy.is_empty() && proxy != "direct" && proxy != "update") {
            let mut command = Command::new("curl");
            command
                .args(["-sS", "-i", "--max-time", &timeout.as_secs().to_string()])
                .arg("-X")
                .arg(method)
                .arg("-H")
                .arg("Connection: close");
            for header in headers {
                command.arg("-H").arg(header);
            }
            if !body.is_empty() {
                command.arg("--data-binary").arg(body);
            }
            if insecure {
                command.arg("-k");
            }
            if proxy.is_empty() || proxy == "direct" || proxy == "update" {
                command.arg("--noproxy").arg("*");
            } else {
                command.arg("--proxy").arg(proxy);
            }
            let output = command
                .arg(url)
                .output()
                .map_err(|error| format!("无法执行 curl: {error}"))?;
            return parse_http_response(&output.stdout);
        }
        let parts = parse_url_parts(url).ok_or_else(|| "Webhook 地址无效".to_string())?;
        let port = parts.port.unwrap_or(80);
        let address = (parts.hostname.as_str(), port)
            .to_socket_addrs()
            .map_err(|error| error.to_string())?
            .next()
            .ok_or_else(|| "Webhook 地址没有解析结果".to_string())?;
        let mut stream =
            TcpStream::connect_timeout(&address, timeout).map_err(|error| error.to_string())?;
        stream.set_read_timeout(Some(timeout)).ok();
        stream.set_write_timeout(Some(timeout)).ok();
        let target = match parts.query.is_empty() {
            true => parts.path.clone(),
            false => format!("{}?{}", parts.path, parts.query),
        };
        let mut request = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            method, target, parts.host
        );
        for header in headers {
            request.push_str(header.trim());
            request.push_str("\r\n");
        }
        if !body.is_empty() {
            request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        request.push_str("\r\n");
        request.push_str(body);
        stream
            .write_all(request.as_bytes())
            .map_err(|error| error.to_string())?;
        let mut response = Vec::new();
        stream
            .read_to_end(&mut response)
            .map_err(|error| error.to_string())?;
        parse_http_response(&response)
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        let views = state
            .tasks
            .iter()
            .map(|task| Self::view_locked(&state, task))
            .collect::<Vec<_>>();
        json_response(serde_json::to_value(views).unwrap_or(Value::Null))
    }

    fn handle_create(&self, request: &HttpRequest) -> Response {
        let mut task: Task = match parse_body(request) {
            Ok(task) => task,
            Err(response) => return response,
        };
        task.key.clear();
        if let Err(error) = task.validate() {
            return json_error(400, &error.0);
        }
        let mut state = Self::lock(&self.state);
        let key = Self::new_key(&mut state);
        task.key = key.clone();
        let at = state.tasks.len();
        state.tasks.push(task);
        if let Err(error) = Self::save_locked(&state) {
            state.tasks.remove(at);
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::changed_locked(&mut state, &key);
        let view = state
            .tasks
            .iter()
            .find(|task| task.key == key)
            .map(|task| Self::view_locked(&state, task))
            .unwrap_or(TaskView {
                task: Task::default(),
                running: false,
                next_run: None,
                history: Vec::new(),
            });
        json_response(serde_json::to_value(view).unwrap_or(Value::Null))
    }

    fn handle_copy(&self, request: &HttpRequest, source_key: &str) -> Response {
        let mut task: Task = match parse_body(request) {
            Ok(task) => task,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|task| task.key == source_key) else {
            return json_error(404, "条目不存在");
        };
        task.key.clear();
        if let Err(error) = task.validate() {
            return json_error(400, &error.0);
        }
        let key = Self::new_key(&mut state);
        task.key = key.clone();
        state.tasks.insert(position + 1, task);
        if let Err(error) = Self::save_locked(&state) {
            state.tasks.remove(position + 1);
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::changed_locked(&mut state, &key);
        let view = state
            .tasks
            .iter()
            .find(|task| task.key == key)
            .map(|task| Self::view_locked(&state, task))
            .unwrap_or(TaskView {
                task: Task::default(),
                running: false,
                next_run: None,
                history: Vec::new(),
            });
        json_response(serde_json::to_value(view).unwrap_or(Value::Null))
    }

    fn handle_update(&self, request: &HttpRequest, key: &str) -> Response {
        let mut task: Task = match parse_body(request) {
            Ok(task) => task,
            Err(response) => return response,
        };
        task.key = key.to_string();
        if let Err(error) = task.validate() {
            return json_error(400, &error.0);
        }
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.tasks[position].clone();
        state.tasks[position] = task;
        if let Err(error) = Self::save_locked(&state) {
            state.tasks[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::changed_locked(&mut state, key);
        let view = Self::view_locked(&state, &state.tasks[position]);
        json_response(serde_json::to_value(view).unwrap_or(Value::Null))
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.tasks.clone();
        state.tasks.remove(position);
        if let Err(error) = Self::save_locked(&state) {
            state.tasks = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::removed_locked(&mut state, key);
        json_response(json!({"ok": true}))
    }

    fn handle_enable(&self, request: &HttpRequest, key: &str) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        let previous = state.tasks[position].enable;
        state.tasks[position].enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            state.tasks[position].enable = previous;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::changed_locked(&mut state, key);
        json_response(json!({"ok": true}))
    }

    fn handle_order(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        if body.keys.len() != state.tasks.len() {
            return json_error(400, "排序列表与条目数量不一致");
        }
        let mut seen = HashSet::new();
        let mut reordered = Vec::with_capacity(body.keys.len());
        for key in &body.keys {
            let Some(task) = state.tasks.iter().find(|task| &task.key == key) else {
                return json_error(400, format!("排序列表包含未知或重复条目 {key}"));
            };
            if !seen.insert(key) {
                return json_error(400, format!("排序列表包含未知或重复条目 {key}"));
            }
            reordered.push(task.clone());
        }
        let old = state.tasks.clone();
        state.tasks = reordered;
        if let Err(error) = Self::save_locked(&state) {
            state.tasks = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_batch_enable(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
            #[serde(default)]
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let keys = match Self::batch_keys(&body.keys) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, &error),
        };
        let mut state = Self::lock(&self.state);
        let mut indexes = Vec::new();
        for key in &keys {
            let Some(index) = state.tasks.iter().position(|task| &task.key == key) else {
                return json_error(404, format!("条目 {key} 不存在"));
            };
            indexes.push(index);
        }
        let mut changed = Vec::new();
        let mut previous = Vec::new();
        for index in &indexes {
            if state.tasks[*index].enable != body.enable {
                previous.push(state.tasks[*index].enable);
                state.tasks[*index].enable = body.enable;
                changed.push(state.tasks[*index].key.clone());
            }
        }
        let old = state.tasks.clone();
        if !changed.is_empty() {
            if let Err(error) = Self::save_locked(&state) {
                state.tasks = old;
                return json_error(500, format!("保存失败: {error}"));
            }
            for key in &changed {
                Self::changed_locked(&mut state, key);
            }
        }
        let _ = previous;
        json_response(json!({"changed": changed.len()}))
    }

    fn handle_batch_delete(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let keys = match Self::batch_keys(&body.keys) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, &error),
        };
        let mut state = Self::lock(&self.state);
        let drop: HashSet<&String> = keys.iter().collect();
        for key in &keys {
            if !state.tasks.iter().any(|task| &task.key == key) {
                return json_error(404, format!("条目 {key} 不存在"));
            }
        }
        let old = state.tasks.clone();
        state.tasks.retain(|task| !drop.contains(&task.key));
        if let Err(error) = Self::save_locked(&state) {
            state.tasks = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        for key in &keys {
            Self::removed_locked(&mut state, key);
        }
        json_response(json!({"deleted": keys.len()}))
    }

    fn handle_group(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
            #[serde(default)]
            group: String,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let keys = match Self::batch_keys(&body.keys) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, &error),
        };
        let group = match Self::normalize_group(&body.group) {
            Ok(group) => group,
            Err(error) => return json_error(400, &error),
        };
        let mut state = Self::lock(&self.state);
        let mut indexes = Vec::new();
        for key in &keys {
            let Some(index) = state.tasks.iter().position(|task| &task.key == key) else {
                return json_error(404, format!("条目 {key} 不存在"));
            };
            indexes.push(index);
        }
        let old = state.tasks.clone();
        for index in indexes {
            state.tasks[index].group = group.clone();
        }
        if let Err(error) = Self::save_locked(&state) {
            state.tasks = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_run(&self, key: &str) -> Response {
        {
            let state = Self::lock(&self.state);
            if state.running.contains(key) {
                return json_error(409, "任务正在执行");
            }
        }
        Self::execute_task(&self.state, key.to_string(), true);
        json_response(json!({"ok": true}))
    }

    fn handle_test(&self, request: &HttpRequest) -> Response {
        let task: Task = match parse_body(request) {
            Ok(task) => task,
            Err(response) => return response,
        };
        let now = SystemTime::now();
        let mut result = HookResult::default();
        if task.task_type == TYPE_HTTP {
            let mut config = task.http.clone();
            config.enable = true;
            if let Err(error) = config.validate() {
                return json_error(400, &error.0);
            }
            let mut vars = HashMap::new();
            vars.insert("time".to_string(), Self::display_time(now));
            vars.insert("taskName".to_string(), task.name.clone());
            result.vars = hook_vars(&["taskName", "time"], &vars);
            let method = if config.method.trim().is_empty() {
                "POST".to_string()
            } else {
                config.method.trim().to_ascii_uppercase()
            };
            let begun = Instant::now();
            let trial = match Self::webhook_send(&config, &vars) {
                Ok((status, response)) => WebhookTrial {
                    ok: true,
                    method: method.clone(),
                    url: Self::render(&config.url, &vars, RenderStyle::Url),
                    headers: config
                        .headers
                        .iter()
                        .map(|header| Self::render(header, &vars, RenderStyle::Raw))
                        .collect(),
                    body: Self::render(&config.body, &vars, RenderStyle::Json),
                    status,
                    response,
                    duration_ms: begun.elapsed().as_millis() as i64,
                    ..WebhookTrial::default()
                },
                Err(error) => WebhookTrial {
                    ok: false,
                    error: redact_url_in_text(&error),
                    method,
                    url: Self::render(&config.url, &vars, RenderStyle::Url),
                    duration_ms: begun.elapsed().as_millis() as i64,
                    ..WebhookTrial::default()
                },
            };
            result.webhook = Some(trial);
        } else {
            if task.command.trim().is_empty() {
                return json_error(400, "命令为空");
            }
            let mut vars = HashMap::new();
            vars.insert("taskName".to_string(), task.name.clone());
            result.vars = hook_vars(&["taskName"], &vars);
            let begun = Instant::now();
            let outcome = Self::run_command(&task.command, &task.name, Duration::from_secs(60));
            let mut output = outcome.output;
            let truncated = output.len() > 64 * 1024;
            if truncated {
                output.truncate(64 * 1024);
            }
            result.script = Some(ScriptTrial {
                ok: outcome.error.is_none(),
                error: outcome.error.unwrap_or_default(),
                exit_code: outcome.exit_code,
                output,
                truncated,
                timed_out: outcome.timed_out,
                duration_ms: begun.elapsed().as_millis() as i64,
            });
        }
        json_response(serde_json::to_value(result).unwrap_or(Value::Null))
    }

    fn handle_parse(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            spec: String,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let schedule = match Schedule::parse(body.spec.trim()) {
            Ok(schedule) => schedule,
            Err(error) => return json_error(400, &error.0),
        };
        let mut current = SystemTime::now();
        let mut next = Vec::new();
        for _ in 0..5 {
            match schedule.next_after(current) {
                Some(value) => {
                    next.push(Self::format_time(value));
                    current = value;
                }
                None => break,
            }
        }
        json_response(json!({"next": next}))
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
        let store = Store::open(&env.config_dir)
            .map_err(|error| ModuleError(error.to_string()))?
            .with_history(30);
        let bytes = store
            .load_or_empty(ID)
            .map_err(|error| ModuleError(error.to_string()))?;
        let config = serde_json::from_slice::<FileConfig>(&bytes).unwrap_or_default();
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.tasks = config.tasks;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        let state = Arc::clone(&self.state);
        {
            let mut state = Self::lock(&state);
            state.cancel.store(false, Ordering::Relaxed);
            state.started = true;
            state.stopped = false;
            let now = SystemTime::now();
            let tasks = state.tasks.clone();
            for task in tasks {
                if task.enable {
                    if let Ok(schedule) = Schedule::parse(&task.spec) {
                        if let Some(next) = schedule.next_after(now) {
                            state.next_runs.insert(task.key.clone(), next);
                        }
                    }
                }
            }
        }
        let cancel = {
            let state = Self::lock(&state);
            Arc::clone(&state.cancel)
        };
        let scheduler = thread::spawn(move || loop {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            thread::sleep(Duration::from_millis(500));
            let now = SystemTime::now();
            let due = {
                let mut state = Self::lock(&state);
                let tasks = state.tasks.clone();
                let mut due = Vec::new();
                for task in tasks {
                    if !task.enable {
                        continue;
                    }
                    let Some(next) = state.next_runs.get(&task.key).copied() else {
                        continue;
                    };
                    if next <= now {
                        let schedule = Schedule::parse(&task.spec).ok();
                        let following = schedule.and_then(|value| value.next_after(now));
                        match following {
                            Some(value) => {
                                state.next_runs.insert(task.key.clone(), value);
                            }
                            None => {
                                state.next_runs.remove(&task.key);
                            }
                        }
                        due.push(task.key.clone());
                    }
                }
                due
            };
            for key in due {
                Self::execute_task(&state, key, false);
            }
        });
        let mut state = Self::lock(&self.state);
        state.scheduler = Some(scheduler);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let (scheduler, workers) = {
            let mut state = Self::lock(&self.state);
            state.cancel.store(true, Ordering::Relaxed);
            for abort in state.aborts.values() {
                abort.store(true, Ordering::Relaxed);
            }
            state.started = false;
            state.stopped = true;
            (state.scheduler.take(), std::mem::take(&mut state.workers))
        };
        if let Some(handle) = scheduler {
            let _ = handle.join();
        }
        for handle in workers {
            let _ = handle.join();
        }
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

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        let path = request.path.strip_prefix("/api/cron")?;
        let method = request.method.to_ascii_uppercase();
        match (method.as_str(), path) {
            ("GET", "/tasks") => Some(self.handle_list()),
            ("POST", "/tasks") => Some(self.handle_create(request)),
            ("PUT", "/tasks-order") => Some(self.handle_order(request)),
            ("PUT", "/tasks-enable") => Some(self.handle_batch_enable(request)),
            ("POST", "/tasks-delete") => Some(self.handle_batch_delete(request)),
            ("PUT", "/tasks-group") => Some(self.handle_group(request)),
            ("POST", "/test") => Some(self.handle_test(request)),
            ("POST", "/parse") => Some(self.handle_parse(request)),
            ("POST", path) if path.starts_with("/tasks/") && path.ends_with("/copy") => {
                let key = request.param("key").unwrap_or_default();
                Some(self.handle_copy(request, key))
            }
            ("POST", path) if path.starts_with("/tasks/") && path.ends_with("/run") => {
                let key = request.param("key").unwrap_or_default();
                Some(self.handle_run(key))
            }
            ("PUT", path) if path.starts_with("/tasks/") && path.ends_with("/enable") => {
                let key = request.param("key").unwrap_or_default();
                Some(self.handle_enable(request, key))
            }
            ("PUT", path) if path.starts_with("/tasks/") => {
                let key = request.param("key").unwrap_or_default();
                Some(self.handle_update(request, key))
            }
            ("DELETE", path) if path.starts_with("/tasks/") => {
                let key = request.param("key").unwrap_or_default();
                Some(self.handle_remove(key))
            }
            _ => None,
        }
    }
}

struct CommandOutcome {
    output: String,
    error: Option<String>,
    exit_code: i32,
    timed_out: bool,
}

enum RenderStyle {
    Url,
    Json,
    Raw,
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

fn json_error(status: u16, message: impl Into<String>) -> Response {
    Response::json(status, json!({"error": message.into()}).to_string())
}

fn parse_body<T: DeserializeOwned>(request: &HttpRequest) -> Result<T, Response> {
    if request.body.is_empty() {
        return Err(json_error(400, "请求体不能为空"));
    }
    serde_json::from_slice(&request.body).map_err(|error| json_error(400, error.to_string()))
}

fn hook_vars(order: &[&str], vars: &HashMap<String, String>) -> Vec<HookVar> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for name in order {
        if let Some(value) = vars.get(*name) {
            out.push(HookVar {
                name: (*name).to_string(),
                value: value.clone(),
                sample: false,
            });
            seen.insert(*name);
        }
    }
    let mut rest = vars
        .keys()
        .filter(|key| !seen.contains(key.as_str()))
        .collect::<Vec<_>>();
    rest.sort();
    for name in rest {
        out.push(HookVar {
            name: name.clone(),
            value: vars[name].clone(),
            sample: false,
        });
    }
    out
}

fn url_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn json_escape(value: &str) -> String {
    let text = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string());
    text[1..text.len() - 1].to_string()
}

fn shorten(value: &str, limit: usize) -> String {
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars = collapsed.chars().collect::<Vec<_>>();
    if chars.len() > limit {
        format!("{}...", chars[..limit].iter().collect::<String>())
    } else {
        collapsed
    }
}

fn parse_http_response(bytes: &[u8]) -> Result<(u16, String), String> {
    let split = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or_else(|| "测速响应无效".to_string())?;
    let head = String::from_utf8_lossy(&bytes[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let body = String::from_utf8_lossy(&bytes[split + 4..]).to_string();
    Ok((status, body))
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

    fn temp_dir() -> std::path::PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-cron-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn request(method: &str, path: &str, body: Value, params: Vec<(&str, &str)>) -> HttpRequest {
        let mut request = HttpRequest::new(method, path);
        request.body = serde_json::to_vec(&body).unwrap();
        request.params = params
            .into_iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        request
    }

    fn body(response: &Response) -> Value {
        serde_json::from_slice(&response.body).unwrap()
    }

    fn wait_history(module: &Module, key: &str) -> Vec<Run> {
        for _ in 0..60 {
            let response = module
                .handle(&request("GET", "/api/cron/tasks", json!({}), Vec::new()))
                .unwrap();
            let value = body(&response);
            let history = value
                .as_array()
                .and_then(|tasks| tasks.iter().find(|task| task["key"] == key))
                .and_then(|task| task["history"].as_array())
                .cloned()
                .unwrap_or_default();
            if !history.is_empty() {
                return history
                    .iter()
                    .map(|item| serde_json::from_value(item.clone()).unwrap())
                    .collect();
            }
            thread::sleep(Duration::from_millis(50));
        }
        Vec::new()
    }

    #[test]
    fn task_json_uses_go_field_names() {
        let task = Task {
            task_type: TYPE_HTTP.into(),
            retries: 2,
            retry_interval: 45,
            mute_fail: true,
            http: HttpConfig {
                success_content: vec!["ok".into()],
                insecure_skip_verify: true,
                ..HttpConfig::default()
            },
            ..Task::default()
        };
        let value = serde_json::to_value(&task).unwrap();
        assert_eq!(value["type"], "http");
        assert_eq!(value["retryInterval"], 45);
        assert_eq!(value["muteFail"], true);
        assert_eq!(value["http"]["successContent"][0], "ok");
        assert_eq!(value["http"]["insecureSkipVerify"], true);
        let parsed: Task = serde_json::from_value(json!({
            "name": "demo",
            "type": "http",
            "retryInterval": 7,
            "http": {"url": "http://127.0.0.1/hook", "enable": true}
        }))
        .unwrap();
        assert_eq!(parsed.task_type, TYPE_HTTP);
        assert_eq!(parsed.retry_interval, 7);
        assert!(parsed.http.enable);
    }

    #[test]
    fn module_persists_tasks_and_serves_routes() {
        let dir = temp_dir();
        let env = Env::new(&dir, Arc::new(LogBuffer::new(200)));
        let mut module = Module::new();
        module.init(&env).unwrap();
        module.start(&Runtime::default()).unwrap();

        let response = module
            .handle(&request(
                "POST",
                "/api/cron/tasks",
                json!({
                    "name": "nightly",
                    "spec": "@daily",
                    "command": "true",
                    "enable": false
                }),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let key = body(&response)["key"].as_str().unwrap().to_string();
        assert!(!key.is_empty());

        let list = module
            .handle(&request("GET", "/api/cron/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list).as_array().unwrap().len(), 1);
        assert_eq!(body(&list)[0]["name"], "nightly");

        let enabled = module
            .handle(&request(
                "PUT",
                "/api/cron/tasks/enable",
                json!({"enable": true}),
                vec![("key", &key)],
            ))
            .unwrap();
        assert_eq!(enabled.status, 200);
        let list = module
            .handle(&request("GET", "/api/cron/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list)[0]["enable"], true);
        assert!(body(&list)[0]["nextRun"].is_string());

        let ordered = module
            .handle(&request(
                "PUT",
                "/api/cron/tasks-order",
                json!({"keys": [key]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(ordered.status, 200);

        let parsed = module
            .handle(&request(
                "POST",
                "/api/cron/parse",
                json!({"spec": "@daily"}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(body(&parsed)["next"].as_array().unwrap().len(), 5);

        let text = std::fs::read_to_string(dir.join("cron.json")).unwrap();
        let persisted: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(persisted["tasks"][0]["key"], key);

        let deleted = module
            .handle(&request(
                "DELETE",
                "/api/cron/tasks/key",
                json!({}),
                vec![("key", &key)],
            ))
            .unwrap();
        assert_eq!(deleted.status, 200);
        let list = module
            .handle(&request("GET", "/api/cron/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list).as_array().unwrap().len(), 0);
        module.stop().unwrap();
    }

    #[test]
    fn manual_run_records_command_history() {
        let dir = temp_dir();
        let env = Env::new(&dir, Arc::new(LogBuffer::new(200)));
        let mut module = Module::new();
        module.init(&env).unwrap();
        module.start(&Runtime::default()).unwrap();
        let response = module
            .handle(&request(
                "POST",
                "/api/cron/tasks",
                json!({
                    "name": "echo",
                    "spec": "@daily",
                    "command": "echo cron-ok",
                    "enable": false
                }),
                Vec::new(),
            ))
            .unwrap();
        let key = body(&response)["key"].as_str().unwrap().to_string();
        let run = module
            .handle(&request(
                "POST",
                "/api/cron/tasks/key/run",
                json!({}),
                vec![("key", &key)],
            ))
            .unwrap();
        assert_eq!(run.status, 200);
        let history = wait_history(&module, &key);
        assert_eq!(history.len(), 1);
        assert!(history[0].ok);
        assert!(history[0].manual);
        assert_eq!(history[0].attempts, 1);
        assert!(history[0].output.contains("cron-ok"));
        module.stop().unwrap();
    }

    #[test]
    fn webhook_task_counts_http_response() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 1024];
            let _ = stream.read(&mut buffer);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
        });
        let dir = temp_dir();
        let env = Env::new(&dir, Arc::new(LogBuffer::new(200)));
        let mut module = Module::new();
        module.init(&env).unwrap();
        module.start(&Runtime::default()).unwrap();
        let response = module
            .handle(&request(
                "POST",
                "/api/cron/tasks",
                json!({
                    "name": "hook",
                    "spec": "@daily",
                    "type": "http",
                    "http": {
                        "enable": true,
                        "url": format!("http://127.0.0.1:{port}/hook"),
                        "method": "GET",
                        "timeout": 2,
                        "successContent": ["ok"]
                    },
                    "enable": false
                }),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let key = body(&response)["key"].as_str().unwrap().to_string();
        let run = module
            .handle(&request(
                "POST",
                "/api/cron/tasks/key/run",
                json!({}),
                vec![("key", &key)],
            ))
            .unwrap();
        assert_eq!(run.status, 200);
        let history = wait_history(&module, &key);
        assert_eq!(history.len(), 1);
        assert!(history[0].ok);
        assert!(history[0].output.contains("HTTP 200"));
        server.join().unwrap();
        module.stop().unwrap();
    }
}
