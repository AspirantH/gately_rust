//! Go 版 `internal/modules/ddns` 的配置模型、任务 CRUD、设置与测试路由。
//!
//! 本阶段实现配置持久化、校验、脱敏视图、任务增删改查、IP 来源探测与 Webhook 试运行；
//! 服务商同步协议仍保留显式未实现错误，不用假成功掩盖差异。

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, Module as ModuleTrait, ModuleError, Request as HttpRequest, Response, Route, Runtime,
};
use regex::Regex;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod netinterfaces;
mod providers;

use netinterfaces::list as list_net_interfaces;
use providers::{list as list_providers, supports_delete, DEFAULT_IPV4_URLS, DEFAULT_IPV6_URLS};

pub const ID: &str = "ddns";
pub const TITLE: &str = "动态域名";

/// API 输出中替代真实密钥的占位符，回传时沿用旧值。
pub const SECRET_MASK: &str = "********";

const MIN_INTERVAL: i32 = 30;
const DEFAULT_INTERVAL: i32 = 300;
const DEFAULT_HTTP_TIMEOUT: i32 = 20;
const MAX_GROUP_LEN: usize = 64;
const MAX_BATCH: usize = 500;

/// Go 版 `dnsprovider` 注册的全部服务商名称；静态列表避免引入 registry 依赖。
pub const PROVIDERS: &[&str] = &[
    "alidns",
    "aliesa",
    "baiducloud",
    "bunny",
    "callback",
    "cloudflare",
    "cloudns",
    "desec",
    "dnsla",
    "dnspod",
    "dnspodcom",
    "duckdns",
    "dynadot",
    "dyndns2",
    "dynv6",
    "edgeone",
    "eranet",
    "gandi",
    "gcore",
    "godaddy",
    "hipmdnsmgr",
    "huaweicloud",
    "namecheap",
    "namecom",
    "namesilo",
    "nowcn",
    "ns1",
    "ovh",
    "porkbun",
    "rainyun",
    "route53",
    "spaceship",
    "tencentcloud",
    "tnethk",
    "trafficroute",
    "vercel",
];

const VAR_IPV4: &str = "{ipv4Addr}";
const VAR_IPV6: &str = "{ipv6Addr}";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DdnsError(pub String);

impl DdnsError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for DdnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DdnsError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    pub enable: bool,
    /// 删除记录或任务时同时从服务商删除解析的默认值。
    pub delete_remote: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: true,
            delete_remote: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Source {
    pub enable: bool,
    #[serde(rename = "type")]
    pub r#type: String,
    pub urls: Vec<String>,
    pub interface: String,
    pub regex: String,
    pub command: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Credentials {
    pub id: String,
    pub secret: String,
    pub extra: HashMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WebhookConfig {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Record {
    pub key: String,
    pub enable: bool,
    pub zone: String,
    pub sub: String,
    #[serde(rename = "type")]
    pub r#type: String,
    pub value: String,
    pub ttl: i32,
    pub line: String,
    pub remark: String,
    pub group: String,
}

impl Default for Record {
    fn default() -> Self {
        Self {
            key: String::new(),
            enable: true,
            zone: String::new(),
            sub: String::new(),
            r#type: String::new(),
            value: String::new(),
            ttl: 600,
            line: String::new(),
            remark: String::new(),
            group: String::new(),
        }
    }
}

impl Record {
    fn validate_mut(&mut self) -> Result<(), DdnsError> {
        self.group = normalize_group(&self.group)?;
        self.zone = self.zone.trim().trim_matches('.').trim().to_lowercase();
        self.sub = self.sub.trim().to_lowercase();
        self.r#type = self.r#type.trim().to_uppercase();
        self.value = self.value.trim().to_string();
        if self.sub.is_empty() {
            self.sub = "@".into();
        }
        if !valid_zone(&self.zone) {
            return Err(DdnsError::new(format!("主域名 {:?} 无效", self.zone)));
        }
        if !valid_sub(&self.sub) {
            return Err(DdnsError::new(format!("主机记录 {:?} 无效", self.sub)));
        }
        if !matches!(self.r#type.as_str(), "A" | "AAAA" | "CNAME" | "TXT") {
            return Err(DdnsError::new(format!(
                "不支持的记录类型 {:?}",
                self.r#type
            )));
        }
        if self.value.is_empty() {
            self.value = match self.r#type.as_str() {
                "A" => VAR_IPV4.into(),
                "AAAA" => VAR_IPV6.into(),
                _ => return Err(DdnsError::new("记录值不能为空")),
            };
        }
        if self.ttl < 0 {
            return Err(DdnsError::new("TTL 不能为负数"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Task {
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub group: String,
    pub ipv4: Source,
    pub ipv6: Source,
    pub provider: String,
    pub credentials: Credentials,
    pub records: Vec<Record>,
    pub interval: i32,
    pub force_interval: i32,
    pub http_timeout: i32,
    pub webhook: WebhookConfig,
    pub remark: String,
}

impl Default for Task {
    fn default() -> Self {
        Self {
            key: String::new(),
            name: String::new(),
            enable: true,
            group: String::new(),
            ipv4: Source::default(),
            ipv6: Source::default(),
            provider: String::new(),
            credentials: Credentials::default(),
            records: Vec::new(),
            interval: DEFAULT_INTERVAL,
            force_interval: 0,
            http_timeout: DEFAULT_HTTP_TIMEOUT,
            webhook: WebhookConfig::default(),
            remark: String::new(),
        }
    }
}

impl Task {
    /// 校验并补全默认值；与 Go `Task.Validate` 的本阶段等价部分一致。
    pub fn validate_mut(&mut self) -> Result<(), DdnsError> {
        self.name = self.name.trim().to_string();
        self.group = normalize_group(&self.group)?;
        if !PROVIDERS.contains(&self.provider.as_str()) {
            return Err(DdnsError::new(format!(
                "不支持的 DNS 服务商 {:?}",
                self.provider
            )));
        }
        if self.interval == 0 {
            self.interval = DEFAULT_INTERVAL;
        }
        if self.interval < MIN_INTERVAL {
            return Err(DdnsError::new(format!(
                "检查周期不能小于 {MIN_INTERVAL} 秒"
            )));
        }
        if self.force_interval < 0 || self.http_timeout < 0 {
            return Err(DdnsError::new("周期与超时不能为负数"));
        }
        if self.http_timeout == 0 {
            self.http_timeout = DEFAULT_HTTP_TIMEOUT;
        }
        if self.records.is_empty() {
            return Err(DdnsError::new("至少添加一条记录"));
        }
        for record in &mut self.records {
            record.validate_mut()?;
        }
        assign_record_keys(&mut self.records);
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FileConfig {
    pub settings: Settings,
    pub tasks: Vec<Task>,
}

/// 对应 Go `TaskState`，无 runner 时各项为空或零值。
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskState {
    pub ipv4: String,
    pub ipv6: String,
    pub ip_error: String,
    pub last_run: String,
    pub next_run: String,
    pub running: bool,
    pub records: BTreeMap<String, Value>,
    pub webhook_at: String,
    pub webhook_ok: bool,
}

/// 把任务序列化为 JSON 对象，脱敏凭据并插入缺省 `state`。
pub fn task_view(task: &Task) -> Value {
    task_view_with_state(task, None)
}

fn task_view_with_state(task: &Task, state: Option<&TaskState>) -> Value {
    let mut value = serde_json::to_value(task).unwrap_or(Value::Null);
    if let Some(object) = value.as_object_mut() {
        if let Some(credentials) = object.get_mut("credentials").and_then(Value::as_object_mut) {
            if let Some(secret) = credentials.get("secret").and_then(Value::as_str) {
                if !secret.trim().is_empty() {
                    credentials.insert("secret".into(), Value::String(SECRET_MASK.into()));
                }
            }
        }
        let state = state.cloned().unwrap_or_default();
        object.insert(
            "state".into(),
            serde_json::to_value(state).unwrap_or(Value::Null),
        );
    }
    value
}

fn normalize_group(group: &str) -> Result<String, DdnsError> {
    let group = group.trim();
    if group.chars().count() > MAX_GROUP_LEN {
        return Err(DdnsError::new(format!(
            "分组名称不能超过 {MAX_GROUP_LEN} 个字符"
        )));
    }
    Ok(group.to_string())
}

fn valid_zone(zone: &str) -> bool {
    let mut parts = zone.split('.');
    let first = match parts.next() {
        Some(part) if !part.is_empty() => part,
        _ => return false,
    };
    let mut count = 1;
    let valid_label = |label: &str| {
        !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if !valid_label(first) {
        return false;
    }
    for part in parts {
        count += 1;
        if !valid_label(part) {
            return false;
        }
    }
    count >= 2
}

fn valid_sub(sub: &str) -> bool {
    if sub == "@" || sub == "*" {
        return true;
    }
    let chars: Vec<char> = sub.chars().collect();
    if chars.is_empty() {
        return false;
    }
    let valid_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '*' | '-');
    let first = chars[0];
    if !(first.is_ascii_alphanumeric() || matches!(first, '_' | '*')) {
        return false;
    }
    if chars.len() == 1 {
        return true;
    }
    let last = chars[chars.len() - 1];
    (last.is_ascii_alphanumeric() || last == '_') && chars.iter().all(|c| valid_char(*c))
}

fn assign_record_keys(records: &mut [Record]) {
    let mut used: HashSet<String> = records
        .iter()
        .filter(|record| !record.key.is_empty())
        .map(|record| record.key.clone())
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    for (index, record) in records.iter_mut().enumerate() {
        if !record.key.is_empty() && seen.insert(record.key.clone()) {
            continue;
        }
        let mut key = format!("r{}", index + 1);
        while used.contains(&key) {
            key.push('_');
        }
        used.insert(key.clone());
        seen.insert(key.clone());
        record.key = key;
    }
}

fn keep_secret(old: &str, updated: &mut String) {
    if updated == SECRET_MASK {
        *updated = old.to_string();
    }
}

fn format_rfc3339(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |value| value.as_secs());
    let days = (seconds / 86_400) as i64;
    let (year, month, day) = civil_from_days(days);
    let second_of_day = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        second_of_day / 3600,
        (second_of_day % 3600) / 60,
        second_of_day % 60,
    )
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn from_request(family: i32) -> Self {
        if family == 6 {
            Self::V6
        } else {
            Self::V4
        }
    }

    fn number(self) -> i32 {
        match self {
            Self::V4 => 4,
            Self::V6 => 6,
        }
    }

    fn curl_flag(self) -> &'static str {
        match self {
            Self::V4 => "--ipv4",
            Self::V6 => "--ipv6",
        }
    }
}

fn is_family(addr: IpAddr, family: Family) -> bool {
    matches!(
        (addr, family),
        (IpAddr::V4(_), Family::V4) | (IpAddr::V6(_), Family::V6)
    )
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct IpTestRequest {
    source: Source,
    family: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct HookTestVar {
    name: String,
    value: String,
    #[serde(skip_serializing_if = "is_false")]
    sample: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct WebhookTrial {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    method: String,
    url: String,
    headers: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response: Option<String>,
    duration_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct HookTestResult {
    vars: Vec<HookTestVar>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    missing_stun_rules: Vec<String>,
    webhook: WebhookTrial,
}

fn is_false(value: &bool) -> bool {
    !*value
}

trait IpFetcher: Send + Sync {
    fn fetch(&self, source: &Source, family: Family, deadline: Instant) -> Result<IpAddr, String>;
}

trait WebhookRunner: Send + Sync {
    fn try_call(&self, config: &WebhookConfig, vars: &BTreeMap<String, String>) -> WebhookTrial;
}

#[derive(Debug, Default)]
struct DefaultIpFetcher;

#[derive(Debug, Default)]
struct DefaultWebhookRunner;

#[derive(Debug)]
struct ParsedUrl {
    scheme: String,
    path: String,
    query: String,
    fragment: String,
}

fn parse_url(raw: &str) -> Option<ParsedUrl> {
    let raw = raw.trim();
    if raw.is_empty() || raw.chars().any(char::is_whitespace) {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    if scheme.is_empty()
        || scheme
            .bytes()
            .any(|byte| !byte.is_ascii_alphanumeric() && !matches!(byte, b'+' | b'-' | b'.'))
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
    Some(ParsedUrl {
        scheme: scheme.to_ascii_lowercase(),
        path,
        query,
        fragment,
    })
}

fn parse_port(raw: &str) -> Option<u16> {
    let port = raw.parse::<u32>().ok()?;
    (1..=65535).contains(&port).then_some(port as u16)
}

const INVALID_PROXY: &str =
    "代理地址需为 http://、https:// 或 socks5:// 开头的地址，例如 http://127.0.0.1:7890";

fn normalize_proxy(setting: &str) -> String {
    let setting = setting.trim();
    if setting.eq_ignore_ascii_case("direct") {
        "direct".to_string()
    } else if setting.eq_ignore_ascii_case("update") {
        "update".to_string()
    } else {
        setting.to_string()
    }
}

fn validate_proxy(setting: &str) -> Result<(), String> {
    let setting = normalize_proxy(setting);
    if matches!(setting.as_str(), "" | "direct" | "update") {
        return Ok(());
    }
    let parsed = parse_url(&setting).ok_or(INVALID_PROXY)?;
    if !matches!(
        parsed.scheme.as_str(),
        "http" | "https" | "socks5" | "socks5h"
    ) {
        return Err(INVALID_PROXY.into());
    }
    if (parsed.path.is_empty() || parsed.path == "/")
        && parsed.query.is_empty()
        && parsed.fragment.is_empty()
    {
        Ok(())
    } else {
        Err(INVALID_PROXY.into())
    }
}

fn validate_source_mut(source: &mut Source) -> Result<(), String> {
    source.enable = true;
    match source.r#type.as_str() {
        "url" => {
            let urls = source
                .urls
                .iter()
                .map(|url| url.trim().to_string())
                .filter(|url| !url.is_empty())
                .collect::<Vec<_>>();
            if urls.is_empty() {
                return Err("至少填写一个查询地址".into());
            }
            source.urls = urls;
        }
        "netInterface" => {
            if source.interface.trim().is_empty() {
                return Err("请选择网卡".into());
            }
        }
        "command" => {
            if source.command.trim().is_empty() {
                return Err("命令不能为空".into());
            }
        }
        other => return Err(format!("未知的获取方式 {other:?}")),
    }
    if !source.regex.is_empty() {
        Regex::new(&source.regex).map_err(|error| format!("筛选正则无效: {error}"))?;
    }
    Ok(())
}

fn extract_ips(text: &str, family: Family) -> Vec<IpAddr> {
    let pattern = match family {
        Family::V4 => r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        Family::V6 => r"[0-9a-fA-F:]*:[0-9a-fA-F:.]+",
    };
    let Ok(regex) = Regex::new(pattern) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for found in regex.find_iter(text) {
        let matched = found.as_str();
        let parsed = matched
            .trim_matches(':')
            .parse::<IpAddr>()
            .or_else(|_| matched.parse::<IpAddr>());
        let Ok(addr) = parsed else {
            continue;
        };
        if !is_family(addr, family) {
            continue;
        }
        if family == Family::V6
            && matches!(addr, IpAddr::V6(value) if value.to_ipv4_mapped().is_some())
        {
            continue;
        }
        if seen.insert(addr) {
            out.push(addr);
        }
    }
    out
}

fn is_public_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_unspecified()
                || v4.is_private()
            {
                return false;
            }
            let octets = v4.octets();
            if octets[0] == 100 && (octets[1] & 0xc0) == 64 {
                return false;
            }
            if octets[0] == 0 || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0) {
                return false;
            }
            if octets == [255, 255, 255, 255] {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() {
                return false;
            }
            let segments = v6.segments();
            !((segments[0] & 0xffc0) == 0xfe80 || (segments[0] & 0xfe00) == 0xfc00)
        }
    }
}

fn format_candidates(candidates: &[IpAddr]) -> String {
    let values = candidates
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    format!("[{values}]")
}

fn pick_ip(candidates: &[IpAddr], family: Family, pattern: &str) -> Result<IpAddr, String> {
    let filtered = candidates
        .iter()
        .copied()
        .filter(|addr| is_family(*addr, family))
        .collect::<Vec<_>>();
    if !pattern.is_empty() {
        let regex = Regex::new(pattern).map_err(|error| error.to_string())?;
        return filtered
            .iter()
            .copied()
            .find(|addr| regex.is_match(&addr.to_string()))
            .ok_or_else(|| {
                format!(
                    "没有符合正则 {pattern:?} 的地址（候选: {}）",
                    format_candidates(&filtered)
                )
            });
    }
    filtered
        .iter()
        .copied()
        .find(|addr| is_public_ip(*addr))
        .ok_or_else(|| {
            format!(
                "未找到公网 IPv{} 地址（候选: {}）",
                family.number(),
                format_candidates(&filtered)
            )
        })
}

fn http_get_ip(url: &str, family: Family, deadline: Instant) -> Result<String, String> {
    let parsed = parse_url(url).ok_or_else(|| format!("{url}: 地址无效"))?;
    if !matches!(parsed.scheme.as_str(), "http" | "https") {
        return Err(format!("{url}: 不支持的查询地址协议"));
    }
    let seconds = deadline
        .saturating_duration_since(Instant::now())
        .as_secs()
        .clamp(1, 15);
    let output = Command::new("curl")
        .args([
            "-sS",
            "-L",
            "-A",
            "curl/8.0 (Gately)",
            "--noproxy",
            "*",
            "--connect-timeout",
            "10",
            "--max-time",
            &seconds.to_string(),
            family.curl_flag(),
            url,
        ])
        .output()
        .map_err(|error| format!("{url}: 无法执行 curl: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "{url}: {}",
            if stderr.is_empty() {
                "请求失败"
            } else {
                stderr.as_str()
            }
        ));
    }
    let end = output.stdout.len().min(64 * 1024);
    Ok(String::from_utf8_lossy(&output.stdout[..end]).into_owned())
}

fn fetch_from_urls(
    urls: &[String],
    family: Family,
    pattern: &str,
    deadline: Instant,
) -> Result<IpAddr, String> {
    let mut errors = Vec::new();
    for url in urls {
        let url = url.trim();
        if url.is_empty() {
            continue;
        }
        if Instant::now() >= deadline {
            errors.push(format!("{url}: context deadline exceeded"));
            break;
        }
        let result = http_get_ip(url, family, deadline).and_then(|body| {
            let candidates = extract_ips(&body, family);
            pick_ip(&candidates, family, pattern)
        });
        match result {
            Ok(addr) => return Ok(addr),
            Err(error) => errors.push(format!("{url}: {error}")),
        }
    }
    Err(format!("所有查询地址均失败: {}", errors.join("; ")))
}

fn fetch_from_interface(source: &Source, family: Family) -> Result<IpAddr, String> {
    let name = source.interface.trim();
    let interfaces =
        list_net_interfaces().map_err(|error| format!("读取网卡 {name} 失败: {error}"))?;
    let info = interfaces
        .iter()
        .find(|info| info.name == name)
        .ok_or_else(|| format!("读取网卡 {name} 失败: 未找到网卡"))?;
    let mut candidates = Vec::new();
    for address in &info.addrs {
        let text = address.split('/').next().unwrap_or(address).trim();
        let Ok(addr) = text.parse::<IpAddr>() else {
            continue;
        };
        if is_family(addr, family) {
            candidates.push(addr);
        }
    }
    pick_ip(&candidates, family, &source.regex)
}

fn fetch_from_command(
    source: &Source,
    family: Family,
    deadline: Instant,
) -> Result<IpAddr, String> {
    let mut command = {
        #[cfg(windows)]
        {
            let mut command = Command::new("cmd");
            command.arg("/C").arg(&source.command);
            command
        }
        #[cfg(not(windows))]
        {
            let mut command = Command::new("sh");
            command.arg("-c").arg(&source.command);
            command
        }
    };
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("执行命令失败: {error}"))?;
    let timeout = Instant::now()
        .checked_add(Duration::from_secs(30))
        .unwrap_or(deadline)
        .min(deadline);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let output = child
                    .wait_with_output()
                    .map_err(|error| format!("执行命令失败: {error}"))?;
                if !output.status.success() {
                    let code = output.status.code().unwrap_or(1);
                    return Err(format!("执行命令失败: exit status {code}"));
                }
                let text = String::from_utf8_lossy(&output.stdout);
                let candidates = extract_ips(&text, family);
                return pick_ip(&candidates, family, &source.regex);
            }
            Ok(None) if Instant::now() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("执行命令失败: 命令超时".into());
            }
            Ok(None) => sleep(Duration::from_millis(25)),
            Err(error) => return Err(format!("执行命令失败: {error}")),
        }
    }
}

impl IpFetcher for DefaultIpFetcher {
    fn fetch(&self, source: &Source, family: Family, deadline: Instant) -> Result<IpAddr, String> {
        match source.r#type.as_str() {
            "url" => fetch_from_urls(&source.urls, family, &source.regex, deadline),
            "netInterface" => fetch_from_interface(source, family),
            "command" => fetch_from_command(source, family, deadline),
            other => Err(format!("未知的获取方式 {other:?}")),
        }
    }
}

#[derive(Debug)]
enum EscapeMode {
    Plain,
    Query,
    Json,
    Probe,
}

fn query_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn json_escape(value: &str) -> String {
    let encoded = serde_json::to_string(value).unwrap_or_else(|_| value.to_string());
    if encoded.len() >= 2 {
        encoded[1..encoded.len() - 1].to_string()
    } else {
        value.to_string()
    }
}

fn write_literal(text: &str, out: &mut Vec<u8>, in_string: &mut bool, escaped: &mut bool) {
    out.extend_from_slice(text.as_bytes());
    for byte in text.bytes() {
        if *escaped {
            *escaped = false;
        } else if *in_string && byte == b'\\' {
            *escaped = true;
        } else if byte == b'"' {
            *in_string = !*in_string;
        }
    }
}

fn render_template(s: &str, vars: &BTreeMap<String, String>, mode: EscapeMode) -> String {
    if !s.contains('{') {
        return s.to_string();
    }
    let mut out = Vec::with_capacity(s.len());
    let mut in_string = false;
    let mut escaped = false;
    let mut pos = 0;
    while pos < s.len() {
        let Some(start_offset) = s[pos..].find('{') else {
            write_literal(&s[pos..], &mut out, &mut in_string, &mut escaped);
            break;
        };
        let start = pos + start_offset;
        let Some(end_offset) = s[start + 1..].find('}') else {
            write_literal(&s[pos..], &mut out, &mut in_string, &mut escaped);
            break;
        };
        let end = start + 1 + end_offset;
        if let Some(inner_offset) = s[start + 1..end].find('{') {
            let inner = start + 1 + inner_offset;
            write_literal(&s[pos..inner], &mut out, &mut in_string, &mut escaped);
            pos = inner;
            continue;
        }
        let name = &s[start + 1..end];
        let Some(value) = vars.get(name) else {
            write_literal(&s[pos..=end], &mut out, &mut in_string, &mut escaped);
            pos = end + 1;
            continue;
        };
        let mut prefix = &s[pos..start];
        if prefix.ends_with('#') {
            prefix = &prefix[..prefix.len() - 1];
        }
        write_literal(prefix, &mut out, &mut in_string, &mut escaped);
        let rendered = match mode {
            EscapeMode::Plain => value.clone(),
            EscapeMode::Query => query_escape(value),
            EscapeMode::Json => {
                if in_string {
                    json_escape(value)
                } else {
                    value.clone()
                }
            }
            EscapeMode::Probe => "0".to_string(),
        };
        out.extend_from_slice(rendered.as_bytes());
        escaped = false;
        pos = end + 1;
    }
    String::from_utf8(out)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

fn is_json_template(template: &str, vars: &BTreeMap<String, String>) -> bool {
    let probe = render_template(template, vars, EscapeMode::Probe);
    let probe = probe.trim();
    if !probe.starts_with('{') && !probe.starts_with('[') {
        return false;
    }
    serde_json::from_str::<Value>(probe).is_ok()
}

fn render_webhook_body(
    template: &str,
    vars: &BTreeMap<String, String>,
    headers: &[String],
) -> String {
    if is_json_template(template, vars) && json_content(headers) {
        render_template(template, vars, EscapeMode::Json)
    } else {
        render_template(template, vars, EscapeMode::Plain)
    }
}

fn header_value(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch != '\t' && (ch < ' ' || ch == '\u{7f}') {
                ' '
            } else {
                ch
            }
        })
        .collect()
}

fn json_content(headers: &[String]) -> bool {
    for header in headers {
        let Some((key, value)) = header.split_once(':') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("content-type") {
            continue;
        }
        let media = value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        return media.is_empty()
            || media == "application/json"
            || media.ends_with("+json")
            || media.contains('{');
    }
    true
}

fn validate_webhook_config_mut(config: &mut WebhookConfig) -> Result<(), String> {
    let parsed = parse_url(&config.url).ok_or_else(|| "Webhook 地址无效".to_string())?;
    if !matches!(parsed.scheme.as_str(), "http" | "https") {
        return Err("Webhook 地址无效".into());
    }
    let method = config.method.trim().to_ascii_uppercase();
    if !matches!(
        method.as_str(),
        "" | "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
    ) {
        return Err(format!("不支持的 Webhook 方法 {:?}", config.method));
    }
    for header in &config.headers {
        let header = header.trim();
        if header.is_empty() {
            continue;
        }
        let Some((key, _)) = header.split_once(':') else {
            return Err(format!("请求头格式应为 Key: Value，实际 {header:?}"));
        };
        if key.trim().is_empty() {
            return Err(format!("请求头格式应为 Key: Value，实际 {header:?}"));
        }
    }
    config.proxy = normalize_proxy(&config.proxy);
    validate_proxy(&config.proxy)
}

#[derive(Debug)]
struct WebhookTrialRequest {
    method: String,
    url: String,
    headers: Vec<String>,
    body: String,
}

fn build_webhook_request(
    config: &WebhookConfig,
    vars: &BTreeMap<String, String>,
) -> Result<WebhookTrialRequest, String> {
    let method = config.method.trim().to_ascii_uppercase();
    let method = if method.is_empty() {
        "GET".to_string()
    } else {
        method
    };
    let url = render_template(config.url.trim(), vars, EscapeMode::Query);
    let parsed = parse_url(&url).ok_or_else(|| "Webhook 地址无效".to_string())?;
    if !matches!(parsed.scheme.as_str(), "http" | "https") {
        return Err("Webhook 地址无效".into());
    }
    let body = if method != "GET" && !config.body.is_empty() {
        render_webhook_body(&config.body, vars, &config.headers)
    } else {
        String::new()
    };
    let mut headers = Vec::new();
    for header in &config.headers {
        let Some((key, value)) = header.split_once(':') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let value = header_value(&render_template(value.trim(), vars, EscapeMode::Plain));
        headers.push(format!("{key}: {value}"));
    }
    if !body.is_empty()
        && !headers.iter().any(|header| {
            header
                .split_once(':')
                .map(|(key, _)| key.eq_ignore_ascii_case("content-type"))
                .unwrap_or(false)
        })
    {
        headers.push("Content-Type: application/json".to_string());
    }
    headers.sort();
    Ok(WebhookTrialRequest {
        method,
        url,
        headers,
        body,
    })
}

fn shorten(value: &str, limit: usize) -> String {
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars = collapsed.chars().collect::<Vec<_>>();
    if chars.len() <= limit {
        collapsed
    } else {
        format!("{}...", chars[..limit].iter().collect::<String>())
    }
}

fn parse_http_response(bytes: &[u8]) -> Result<(u16, String), String> {
    let split = bytes
        .windows(4)
        .rposition(|part| part == b"\r\n\r\n")
        .ok_or_else(|| "响应无效".to_string())?;
    let head = String::from_utf8_lossy(&bytes[..split]);
    let status = head
        .lines()
        .rev()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            let version = parts.next()?;
            if !version.starts_with("HTTP/") {
                return None;
            }
            parts.next()?.parse::<u16>().ok()
        })
        .ok_or_else(|| "响应无效".to_string())?;
    let body = &bytes[split + 4..];
    let mut end = body.len().min(64 * 1024);
    while end > 0 && std::str::from_utf8(&body[..end]).is_err() {
        end -= 1;
    }
    Ok((status, String::from_utf8_lossy(&body[..end]).into_owned()))
}

fn send_webhook(
    request: &WebhookTrialRequest,
    config: &WebhookConfig,
) -> (Option<(u16, String)>, Result<(), String>) {
    let timeout = if config.timeout > 0 {
        config.timeout as u64
    } else {
        20
    };
    let mut command = Command::new("curl");
    command
        .args(["-sS", "-i", "--max-time", &timeout.to_string()])
        .arg("-X")
        .arg(&request.method)
        .arg("-H")
        .arg("Connection: close");
    for header in &request.headers {
        command.arg("-H").arg(header);
    }
    if !request.body.is_empty() {
        command.arg("--data-binary").arg(&request.body);
    }
    if config.insecure_skip_verify {
        command.arg("-k");
    }
    match normalize_proxy(&config.proxy).as_str() {
        "" => {}
        "direct" | "update" => {
            command.arg("--noproxy").arg("*");
        }
        proxy => {
            command.arg("--proxy").arg(proxy);
        }
    }
    let output = match command.arg(&request.url).output() {
        Ok(output) => output,
        Err(error) => return (None, Err(format!("无法执行 curl: {error}"))),
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return (
            None,
            Err(if stderr.is_empty() {
                "请求失败".to_string()
            } else {
                stderr
            }),
        );
    }
    let (status, body) = match parse_http_response(&output.stdout) {
        Ok(value) => value,
        Err(error) => return (None, Err(error)),
    };
    if !(200..300).contains(&status) {
        return (
            Some((status, body.clone())),
            Err(format!("HTTP {status}: {}", shorten(&body, 200))),
        );
    }
    if !config.success_content.is_empty()
        && !config
            .success_content
            .iter()
            .any(|needle| !needle.is_empty() && body.contains(needle))
    {
        return (
            Some((status, body.clone())),
            Err(format!("响应中未包含成功标识: {}", shorten(&body, 200))),
        );
    }
    (Some((status, body)), Ok(()))
}

impl WebhookRunner for DefaultWebhookRunner {
    fn try_call(&self, config: &WebhookConfig, vars: &BTreeMap<String, String>) -> WebhookTrial {
        let started = Instant::now();
        let raw_method = config.method.trim().to_ascii_uppercase();
        let rendered_url = render_template(config.url.trim(), vars, EscapeMode::Query);
        let request = match build_webhook_request(config, vars) {
            Ok(request) => request,
            Err(error) => {
                return WebhookTrial {
                    ok: false,
                    error: Some(error),
                    method: raw_method,
                    url: rendered_url,
                    headers: Vec::new(),
                    body: None,
                    status: None,
                    response: None,
                    duration_ms: 0,
                }
            }
        };
        let (sent, result) = send_webhook(&request, config);
        let error = result.err();
        WebhookTrial {
            ok: error.is_none(),
            error,
            method: request.method,
            url: request.url,
            headers: request.headers,
            body: (!request.body.is_empty()).then_some(request.body),
            status: sent.as_ref().map(|(status, _)| i32::from(*status)),
            response: sent.and_then(|(_, body)| (!body.is_empty()).then_some(body)),
            duration_ms: started.elapsed().as_millis() as i64,
        }
    }
}

struct ModuleState {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    settings: Settings,
    tasks: Vec<Task>,
    task_states: HashMap<String, TaskState>,
    seq: u64,
    cancel: Arc<AtomicBool>,
    started: bool,
    stopped: bool,
    ip_fetcher: Arc<dyn IpFetcher>,
    webhook_runner: Arc<dyn WebhookRunner>,
}

impl Default for ModuleState {
    fn default() -> Self {
        Self {
            store: None,
            logs: None,
            settings: Settings::default(),
            tasks: Vec::new(),
            task_states: HashMap::new(),
            seq: 0,
            cancel: Arc::new(AtomicBool::new(false)),
            started: false,
            stopped: false,
            ip_fetcher: Arc::new(DefaultIpFetcher),
            webhook_runner: Arc::new(DefaultWebhookRunner),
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

    #[cfg(test)]
    fn with_hooks(ip_fetcher: Arc<dyn IpFetcher>, webhook_runner: Arc<dyn WebhookRunner>) -> Self {
        let state = ModuleState {
            ip_fetcher,
            webhook_runner,
            ..ModuleState::default()
        };
        Self {
            state: Arc::new(Mutex::new(state)),
        }
    }

    /// 供宿主查询本阶段维护的生命周期状态。
    pub fn is_started(&self) -> bool {
        Self::lock(&self.state).started
    }

    /// 供宿主查询本阶段维护的生命周期状态。
    pub fn is_stopped(&self) -> bool {
        Self::lock(&self.state).stopped
    }

    /// 返回 `init` 保存的日志缓冲。
    pub fn logs(&self) -> Option<Arc<LogBuffer>> {
        Self::lock(&self.state).logs.clone()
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
            settings: state.settings.clone(),
            tasks: state.tasks.clone(),
        };
        let value = serde_json::to_value(&config).map_err(|error| error.to_string())?;
        let text = format!(
            "{}\n",
            serde_json::to_string_pretty(&value).map_err(|error| error.to_string())?
        );
        store
            .save_raw(ID, text.as_bytes())
            .map_err(|error| error.to_string())
    }

    fn new_key(state: &mut ModuleState) -> String {
        state.seq = state.seq.wrapping_add(1);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        format!("{:012x}", stamp ^ state.seq)
    }

    fn batch_keys(keys: &[String]) -> Result<Vec<String>, String> {
        if keys.len() > MAX_BATCH * 2 {
            return Err(format!("一次最多操作 {MAX_BATCH} 个条目"));
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for key in keys {
            if !key.is_empty() && seen.insert(key.clone()) {
                out.push(key.clone());
            }
        }
        if out.is_empty() {
            return Err("请选择要操作的条目".into());
        }
        if out.len() > MAX_BATCH {
            return Err(format!("一次最多操作 {MAX_BATCH} 个条目"));
        }
        Ok(out)
    }

    fn view_locked(state: &ModuleState, task: &Task) -> Value {
        task_view_with_state(task, state.task_states.get(&task.key))
    }

    fn view_for_key(state: &ModuleState, key: &str) -> Value {
        state
            .tasks
            .iter()
            .find(|task| task.key == key)
            .map(|task| Self::view_locked(state, task))
            .unwrap_or(Value::Null)
    }

    fn handle_providers(&self) -> Response {
        json_response(json!(list_providers()))
    }

    fn handle_defaults(&self) -> Response {
        json_response(json!({
            "ipv4URLs": DEFAULT_IPV4_URLS,
            "ipv6URLs": DEFAULT_IPV6_URLS,
        }))
    }

    fn handle_netinterfaces(&self) -> Response {
        match list_net_interfaces() {
            Ok(interfaces) => json_response(json!(interfaces)),
            Err(error) => json_error(500, format!("读取网卡失败: {error}")),
        }
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        let views = state
            .tasks
            .iter()
            .map(|task| Self::view_locked(&state, task))
            .collect::<Vec<_>>();
        json_response(Value::Array(views))
    }

    fn handle_create(&self, request: &HttpRequest) -> Response {
        let mut task: Task = match parse_body(request) {
            Ok(task) => task,
            Err(response) => return response,
        };
        task.key.clear();
        if let Err(error) = task.validate_mut() {
            return json_error(400, error.0);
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
        let view = Self::view_for_key(&state, &key);
        json_response(view)
    }

    fn handle_copy(&self, request: &HttpRequest, source_key: &str) -> Response {
        let mut task: Task = match parse_body(request) {
            Ok(task) => task,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|item| item.key == source_key) else {
            return json_error(404, "条目不存在");
        };
        let source = state.tasks[position].clone();
        keep_secret(&source.credentials.secret, &mut task.credentials.secret);
        task.key.clear();
        if let Err(error) = task.validate_mut() {
            return json_error(400, error.0);
        }
        let key = Self::new_key(&mut state);
        task.key = key.clone();
        state.tasks.insert(position + 1, task);
        if let Err(error) = Self::save_locked(&state) {
            state.tasks.remove(position + 1);
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = Self::view_for_key(&state, &key);
        json_response(view)
    }

    fn handle_update(&self, request: &HttpRequest, key: &str) -> Response {
        let mut task: Task = match parse_body(request) {
            Ok(task) => task,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|item| item.key == key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.tasks[position].clone();
        keep_secret(&old.credentials.secret, &mut task.credentials.secret);
        task.key = key.to_string();
        if let Err(error) = task.validate_mut() {
            return json_error(400, error.0);
        }
        state.tasks[position] = task;
        if let Err(error) = Self::save_locked(&state) {
            state.tasks[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(Self::view_locked(&state, &state.tasks[position]))
    }

    fn handle_records_layout(&self, request: &HttpRequest, key: &str) -> Response {
        #[derive(Deserialize)]
        struct Layout {
            key: String,
            group: String,
        }
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            records: Vec<Layout>,
        }
        let mut body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        for layout in &mut body.records {
            let group = match normalize_group(&layout.group) {
                Ok(group) => group,
                Err(error) => return json_error(400, error.0),
            };
            layout.group = group;
        }

        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.tasks[position].clone();
        if body.records.len() != old.records.len() {
            return json_error(400, "排序列表与条目数量不一致");
        }
        let mut by_key: HashMap<String, Record> = old
            .records
            .iter()
            .cloned()
            .map(|record| (record.key.clone(), record))
            .collect();
        let mut records = Vec::with_capacity(body.records.len());
        for layout in body.records {
            let Some(mut record) = by_key.remove(&layout.key) else {
                return json_error(400, format!("排序列表包含未知或重复条目 {}", layout.key));
            };
            record.group = layout.group;
            records.push(record);
        }
        state.tasks[position].records = records;
        if let Err(error) = Self::save_locked(&state) {
            state.tasks[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        // 记录顺序与分组只影响展示，不重启任务，也不触发服务商同步。
        json_response(Self::view_locked(&state, &state.tasks[position]))
    }

    fn handle_delete_record(&self, rec: &str, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.tasks[position].clone();
        let mut updated = old.clone();
        updated.records.retain(|record| record.key != rec);
        if updated.records.len() == old.records.len() {
            return json_error(404, "记录不存在");
        }
        if updated.records.is_empty() {
            return json_error(400, "任务至少保留一条记录，如需全部删除请删除任务");
        }
        if let Err(error) = updated.validate_mut() {
            return json_error(400, error.0);
        }
        state.tasks[position] = updated;
        if let Err(error) = Self::save_locked(&state) {
            state.tasks[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(Self::view_locked(&state, &state.tasks[position]))
    }

    fn handle_sync(&self, request: &HttpRequest, key: &str) -> Response {
        let force = query_flag(request, "force");
        let mut state = Self::lock(&self.state);
        let Some(task) = state.tasks.iter().find(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        if !state.settings.enable || !task.enable {
            return json_error(400, "任务未运行");
        }
        let interval = task.interval;
        let label = if task.name.trim().is_empty() {
            task.provider.clone()
        } else {
            task.name.clone()
        };
        let now = SystemTime::now();
        let next = now
            .checked_add(Duration::from_secs(u64::try_from(interval).unwrap_or(0)))
            .unwrap_or(now);
        state.task_states.insert(
            key.to_string(),
            TaskState {
                last_run: format_rfc3339(now),
                next_run: format_rfc3339(next),
                running: false,
                records: BTreeMap::new(),
                ..TaskState::default()
            },
        );
        let logs = state.logs.clone();
        if let Some(logs) = logs {
            logs.push(
                "info",
                ID,
                format!(
                    "任务 {label} 请求同步（本地降级，force={}）",
                    u8::from(force)
                ),
            );
        }
        // 本地降级：不调用任何服务商网络；真实 provider 同步协议待后续任务实现。
        json_response(json!({"ok": true}))
    }

    fn handle_remote_delete(&self, request: &HttpRequest, key: &str) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            records: Vec<String>,
            task: Option<Task>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let state = Self::lock(&self.state);
        let Some(task) = state.tasks.iter().find(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        let stored = task.clone();
        if let Some(mut candidate) = body.task {
            candidate.key = key.to_string();
            keep_secret(
                &stored.credentials.secret,
                &mut candidate.credentials.secret,
            );
            if let Err(error) = candidate.validate_mut() {
                return json_error(400, error.0);
            }
        }
        if !supports_delete(&stored.provider) {
            return json_error(400, "该 DNS 服务商不支持删除解析记录");
        }
        let known: HashSet<&str> = stored
            .records
            .iter()
            .map(|record| record.key.as_str())
            .collect();
        for record in &body.records {
            if !known.contains(record.as_str()) {
                return json_error(400, format!("记录 {record} 不存在"));
            }
        }
        // Rust 尚无 provider 删除协议：此处不调用网络、不修改配置或运行状态，也不伪造删除结果。
        // 真实删除协议待后续任务实现。
        json_error(502, "DNS 服务商删除协议尚未实现")
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = state.tasks.iter().position(|item| item.key == key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.tasks.clone();
        state.tasks.remove(position);
        if let Err(error) = Self::save_locked(&state) {
            state.tasks = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        state.task_states.remove(key);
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
        let Some(task) = state.tasks.iter_mut().find(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        let previous = task.enable;
        task.enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            if let Some(task) = state.tasks.iter_mut().find(|task| task.key == key) {
                task.enable = previous;
            }
            return json_error(500, format!("保存失败: {error}"));
        }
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
            Err(error) => return json_error(400, error),
        };
        let mut state = Self::lock(&self.state);
        for key in &keys {
            if !state.tasks.iter().any(|task| &task.key == key) {
                return json_error(404, format!("条目 {key} 不存在"));
            }
        }
        let mut changed = 0usize;
        for task in &mut state.tasks {
            if keys.contains(&task.key) && task.enable != body.enable {
                task.enable = body.enable;
                changed += 1;
            }
        }
        let old = state.tasks.clone();
        if changed > 0 {
            if let Err(error) = Self::save_locked(&state) {
                state.tasks = old;
                return json_error(500, format!("保存失败: {error}"));
            }
        }
        json_response(json!({"changed": changed}))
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
            Err(error) => return json_error(400, error),
        };
        let mut state = Self::lock(&self.state);
        for key in &keys {
            if !state.tasks.iter().any(|task| &task.key == key) {
                return json_error(404, format!("条目 {key} 不存在"));
            }
        }
        let drop: HashSet<&String> = keys.iter().collect();
        let old = state.tasks.clone();
        state.tasks.retain(|task| !drop.contains(&task.key));
        if let Err(error) = Self::save_locked(&state) {
            state.tasks = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        for key in &keys {
            state.task_states.remove(key);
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
            Err(error) => return json_error(400, error),
        };
        let group = match normalize_group(&body.group) {
            Ok(group) => group,
            Err(error) => return json_error(400, error.0),
        };
        let mut state = Self::lock(&self.state);
        for key in &keys {
            if !state.tasks.iter().any(|task| &task.key == key) {
                return json_error(404, format!("条目 {key} 不存在"));
            }
        }
        let old = state.tasks.clone();
        for task in &mut state.tasks {
            if keys.contains(&task.key) {
                task.group = group.clone();
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            state.tasks = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_secrets(&self, key: &str) -> Response {
        let state = Self::lock(&self.state);
        let Some(task) = state.tasks.iter().find(|task| task.key == key) else {
            return json_error(404, "条目不存在");
        };
        json_response(json!({"secret": task.credentials.secret}))
    }

    fn handle_settings(&self, request: &HttpRequest) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let state = Self::lock(&self.state);
            return json_response(serde_json::to_value(&state.settings).unwrap_or(Value::Null));
        }
        let settings: Settings = match parse_body(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        // `deleteRemote` 只是默认值开关；`enable` 变化本阶段也只更新状态，不启动线程。
        let mut state = Self::lock(&self.state);
        let old = state.settings.clone();
        state.settings = settings.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.settings = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(serde_json::to_value(&settings).unwrap_or(Value::Null))
    }

    fn handle_iptest(&self, request: &HttpRequest) -> Response {
        let value = match parse_json_value(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        if let Err(error) = check_source_shape(&value.get("source").cloned().unwrap_or(Value::Null))
        {
            return json_error(400, format!("请求体格式错误: {error}"));
        }
        if let Err(error) = check_object_fields(&value, &["source", "family"]) {
            return json_error(400, format!("请求体格式错误: {error}"));
        }
        let mut body: IpTestRequest = match serde_json::from_value(value) {
            Ok(body) => body,
            Err(error) => return json_error(400, format!("请求体格式错误: {error}")),
        };
        if let Err(error) = validate_source_mut(&mut body.source) {
            return json_error(400, error);
        }
        let family = Family::from_request(body.family);
        let deadline = Instant::now() + Duration::from_secs(30);
        let fetcher = {
            let state = Self::lock(&self.state);
            Arc::clone(&state.ip_fetcher)
        };
        match fetcher.fetch(&body.source, family, deadline) {
            Ok(addr) => json_response(json!({"ip": addr.to_string()})),
            Err(error) => json_error(400, error),
        }
    }

    fn handle_test_webhook(&self, request: &HttpRequest) -> Response {
        let value = match parse_json_value(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        if let Err(error) = check_task_shape(&value) {
            return json_error(400, format!("请求体格式错误: {error}"));
        }
        let task: Task = match serde_json::from_value(value) {
            Ok(task) => task,
            Err(error) => return json_error(400, format!("请求体格式错误: {error}")),
        };
        let mut config = task.webhook.clone();
        config.enable = true;
        if let Err(error) = validate_webhook_config_mut(&mut config) {
            return json_error(400, error);
        }
        let timeout = if task.http_timeout > 0 {
            u64::try_from(task.http_timeout).unwrap_or(u64::MAX)
        } else {
            DEFAULT_HTTP_TIMEOUT as u64
        };
        let deadline = Instant::now()
            + Duration::from_secs(timeout.saturating_mul(2).min(u64::from(u32::MAX)));
        let (ip_fetcher, webhook_runner) = {
            let state = Self::lock(&self.state);
            (
                Arc::clone(&state.ip_fetcher),
                Arc::clone(&state.webhook_runner),
            )
        };
        let need_v4 = task
            .records
            .iter()
            .any(|record| record.enable && record.value.contains(VAR_IPV4));
        let need_v6 = task
            .records
            .iter()
            .any(|record| record.enable && record.value.contains(VAR_IPV6));
        let mut samples = HashSet::new();
        let mut fetch =
            |need: bool, source: &Source, family: Family, sample: &str, name: &str| -> String {
                if !need {
                    return String::new();
                }
                match ip_fetcher.fetch(source, family, deadline) {
                    Ok(addr) => addr.to_string(),
                    Err(_) => {
                        samples.insert(name.to_string());
                        sample.to_string()
                    }
                }
            };
        let v4 = fetch(need_v4, &task.ipv4, Family::V4, "198.51.100.7", "ipv4Addr");
        let v6 = fetch(need_v6, &task.ipv6, Family::V6, "2001:db8::7", "ipv6Addr");
        if (need_v4 && samples.contains("ipv4Addr")) || (!need_v4 && samples.contains("ipv6Addr")) {
            samples.insert("ipAddr".to_string());
        }
        let success = task
            .records
            .iter()
            .filter(|record| record.enable)
            .map(|record| {
                if record.sub.is_empty() || record.sub == "@" {
                    record.zone.clone()
                } else {
                    format!("{}.{}", record.sub, record.zone)
                }
            })
            .collect::<Vec<_>>();
        let ip_addr = if v4.is_empty() {
            v6.clone()
        } else {
            v4.clone()
        };
        let time = format_rfc3339(SystemTime::now())
            .replace('T', " ")
            .trim_end_matches('Z')
            .to_string();
        let mut vars = BTreeMap::new();
        vars.insert("ipAddr".to_string(), ip_addr);
        vars.insert("ipv4Addr".to_string(), v4);
        vars.insert("ipv6Addr".to_string(), v6);
        vars.insert("successDomains".to_string(), success.join(","));
        vars.insert("failedDomains".to_string(), String::new());
        vars.insert("successDomainsLine".to_string(), success.join("\n"));
        vars.insert("failedDomainsLine".to_string(), String::new());
        vars.insert("taskName".to_string(), task.name.clone());
        vars.insert("time".to_string(), time);
        let texts = [config.url.as_str(), config.body.as_str()]
            .into_iter()
            .chain(config.headers.iter().map(String::as_str))
            .collect::<Vec<_>>();
        let (stun_values, missing_stun_rules) = gately_stunaddr::vars(texts);
        for (name, value) in stun_values {
            vars.insert(name, value);
        }
        let order = [
            "ipAddr",
            "ipv4Addr",
            "ipv6Addr",
            "successDomains",
            "failedDomains",
            "successDomainsLine",
            "failedDomainsLine",
            "taskName",
            "time",
        ];
        let mut seen = HashSet::new();
        let mut result_vars = Vec::new();
        for name in order {
            if let Some(value) = vars.get(name) {
                seen.insert(name.to_string());
                result_vars.push(HookTestVar {
                    name: name.to_string(),
                    value: value.clone(),
                    sample: samples.contains(name),
                });
            }
        }
        let mut rest = vars
            .keys()
            .filter(|name| !seen.contains(*name))
            .cloned()
            .collect::<Vec<_>>();
        rest.sort();
        for name in rest {
            if let Some(value) = vars.get(&name) {
                result_vars.push(HookTestVar {
                    sample: samples.contains(&name),
                    name,
                    value: value.clone(),
                });
            }
        }
        let webhook = webhook_runner.try_call(&config, &vars);
        json_response(
            serde_json::to_value(HookTestResult {
                vars: result_vars,
                missing_stun_rules,
                webhook,
            })
            .unwrap_or(Value::Null),
        )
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
        let mut config = serde_json::from_slice::<FileConfig>(&bytes).unwrap_or_default();
        for task in &mut config.tasks {
            let _ = task.validate_mut();
        }
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.settings = config.settings;
        state.tasks = config.tasks;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        let mut state = Self::lock(&self.state);
        state.cancel.store(false, Ordering::Relaxed);
        state.started = true;
        state.stopped = false;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.cancel.store(true, Ordering::Relaxed);
        state.started = false;
        state.stopped = true;
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "tasks"),
            Route::new("POST", "tasks"),
            Route::new("PUT", "tasks/{key}"),
            Route::new("DELETE", "tasks/{key}"),
            Route::new("POST", "tasks/{key}/copy"),
            Route::new("PUT", "tasks/{key}/enable"),
            Route::new("PUT", "tasks-order"),
            Route::new("PUT", "tasks-enable"),
            Route::new("POST", "tasks-delete"),
            Route::new("PUT", "tasks-group"),
            Route::new("GET", "tasks/{key}/secrets"),
            Route::new("POST", "tasks/{key}/sync"),
            Route::new("DELETE", "tasks/{key}/records/{rec}"),
            Route::new("POST", "tasks/{key}/remote-delete"),
            Route::new("PUT", "tasks/{key}/records-layout"),
            Route::new("GET", "providers"),
            Route::new("GET", "netinterfaces"),
            Route::new("POST", "iptest"),
            Route::new("POST", "test-webhook"),
            Route::new("GET", "defaults"),
            Route::new("GET", "settings"),
            Route::new("PUT", "settings"),
        ]
    }

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        let path = request.path.strip_prefix("/api/ddns")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["providers"]) => Some(self.handle_providers()),
            ("GET", ["netinterfaces"]) => Some(self.handle_netinterfaces()),
            ("POST", ["iptest"]) => Some(self.handle_iptest(request)),
            ("POST", ["test-webhook"]) => Some(self.handle_test_webhook(request)),
            ("GET", ["defaults"]) => Some(self.handle_defaults()),
            ("GET", ["tasks"]) => Some(self.handle_list()),
            ("POST", ["tasks"]) => Some(self.handle_create(request)),
            ("PUT", ["tasks-order"]) => Some(self.handle_order(request)),
            ("PUT", ["tasks-enable"]) => Some(self.handle_batch_enable(request)),
            ("POST", ["tasks-delete"]) => Some(self.handle_batch_delete(request)),
            ("PUT", ["tasks-group"]) => Some(self.handle_group(request)),
            ("GET", ["settings"]) => Some(self.handle_settings(request)),
            ("PUT", ["settings"]) => Some(self.handle_settings(request)),
            ("POST", ["tasks", key, "copy"]) => {
                Some(self.handle_copy(request, key_or_param(request, key)))
            }
            ("GET", ["tasks", key, "secrets"]) => {
                Some(self.handle_secrets(key_or_param(request, key)))
            }
            ("PUT", ["tasks", key, "enable"]) => {
                Some(self.handle_enable(request, key_or_param(request, key)))
            }
            ("PUT", ["tasks", "records-layout"]) if request.param("key").is_some() => {
                Some(self.handle_records_layout(request, request.param("key").unwrap_or_default()))
            }
            ("PUT", ["tasks", key]) => {
                Some(self.handle_update(request, key_or_param(request, key)))
            }
            ("DELETE", ["tasks", key]) => Some(self.handle_remove(key_or_param(request, key))),
            ("POST", ["tasks", key, "sync"]) => {
                Some(self.handle_sync(request, key_or_param(request, key)))
            }
            ("DELETE", ["tasks", key, "records", rec]) => {
                Some(self.handle_delete_record(rec, key_or_param(request, key)))
            }
            ("POST", ["tasks", key, "remote-delete"]) => {
                Some(self.handle_remote_delete(request, key_or_param(request, key)))
            }
            ("PUT", ["tasks", key, "records-layout"]) => {
                Some(self.handle_records_layout(request, key_or_param(request, key)))
            }
            // 兼容传输层把 key 放进 params、路径中只保留动作名的调用方式。
            ("POST", ["tasks", "sync"]) if request.param("key").is_some() => {
                Some(self.handle_sync(request, request.param("key").unwrap_or_default()))
            }
            ("DELETE", ["tasks", "records", rec]) if request.param("key").is_some() => {
                Some(self.handle_delete_record(rec, request.param("key").unwrap_or_default()))
            }
            ("POST", ["tasks", "remote-delete"]) if request.param("key").is_some() => {
                Some(self.handle_remote_delete(request, request.param("key").unwrap_or_default()))
            }
            ("POST", ["tasks", "copy"]) if request.param("key").is_some() => {
                Some(self.handle_copy(request, request.param("key").unwrap_or_default()))
            }
            ("GET", ["tasks", "secrets"]) if request.param("key").is_some() => {
                Some(self.handle_secrets(request.param("key").unwrap_or_default()))
            }
            _ => None,
        }
    }
}

fn key_or_param<'a>(request: &'a HttpRequest, key: &'a str) -> &'a str {
    request
        .param("key")
        .filter(|value| !value.is_empty())
        .unwrap_or(key)
}

fn query_flag(request: &HttpRequest, name: &str) -> bool {
    request.query.split('&').any(|pair| {
        let mut parts = pair.splitn(2, '=');
        parts.next() == Some(name) && parts.next() == Some("1")
    })
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

fn json_error(status: u16, message: impl Into<String>) -> Response {
    Response::json(status, json!({"error": message.into()}).to_string())
}

const SOURCE_FIELDS: &[&str] = &["enable", "type", "urls", "interface", "regex", "command"];
const CREDENTIALS_FIELDS: &[&str] = &["id", "secret", "extra"];
const WEBHOOK_FIELDS: &[&str] = &[
    "enable",
    "url",
    "method",
    "headers",
    "body",
    "successContent",
    "timeout",
    "insecureSkipVerify",
    "proxy",
];
const RECORD_FIELDS: &[&str] = &[
    "key", "enable", "zone", "sub", "type", "value", "ttl", "line", "remark", "group",
];
const TASK_FIELDS: &[&str] = &[
    "key",
    "name",
    "enable",
    "group",
    "ipv4",
    "ipv6",
    "provider",
    "credentials",
    "records",
    "interval",
    "forceInterval",
    "httpTimeout",
    "webhook",
    "remark",
];

fn check_object_fields(value: &Value, allowed: &[&str]) -> Result<(), String> {
    let Value::Object(map) = value else {
        return Ok(());
    };
    for key in map.keys() {
        if !allowed.iter().any(|field| *field == key) {
            return Err(format!("json: unknown field {key:?}"));
        }
    }
    Ok(())
}

fn check_source_shape(value: &Value) -> Result<(), String> {
    check_object_fields(value, SOURCE_FIELDS)
}

fn check_task_shape(value: &Value) -> Result<(), String> {
    check_object_fields(value, TASK_FIELDS)?;
    for field in ["ipv4", "ipv6"] {
        if let Some(source) = value.get(field) {
            check_source_shape(source)?;
        }
    }
    if let Some(credentials) = value.get("credentials") {
        check_object_fields(credentials, CREDENTIALS_FIELDS)?;
    }
    if let Some(webhook) = value.get("webhook") {
        check_object_fields(webhook, WEBHOOK_FIELDS)?;
    }
    if let Some(Value::Array(records)) = value.get("records") {
        for record in records {
            check_object_fields(record, RECORD_FIELDS)?;
        }
    }
    Ok(())
}

fn parse_json_value(request: &HttpRequest) -> Result<Value, Response> {
    let content_type = request.header("content-type").unwrap_or("");
    if !content_type
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("application/json")
    {
        return Err(json_error(400, "Content-Type 必须为 application/json"));
    }
    if request.body.is_empty() {
        return Err(json_error(400, "请求体为空"));
    }
    if request.body.len() > 4 << 20 {
        return Err(json_error(
            400,
            "请求体格式错误: http: request body too large",
        ));
    }
    serde_json::from_slice(&request.body)
        .map_err(|error| json_error(400, format!("请求体格式错误: {error}")))
}

fn parse_body<T: DeserializeOwned>(request: &HttpRequest) -> Result<T, Response> {
    if request.body.is_empty() {
        return Err(json_error(400, "请求体不能为空"));
    }
    serde_json::from_slice(&request.body).map_err(|error| json_error(400, error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn temp_dir() -> std::path::PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-ddns-{}-{stamp}", std::process::id()));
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

    fn init_module(dir: &Path) -> Module {
        let env = Env::new(dir, Arc::new(LogBuffer::new(200)));
        let mut module = Module::new();
        module.init(&env).unwrap();
        module
    }

    fn task_body(name: &str) -> Value {
        json!({
            "name": name,
            "enable": false,
            "provider": "cloudflare",
            "credentials": {"id": "key-id", "secret": "s3cr3t"},
            "records": [{"zone": "Example.COM.", "sub": "", "type": "a", "value": ""}],
            "interval": 0,
            "forceInterval": 0,
            "httpTimeout": 0
        })
    }

    fn create_task(module: &Module, name: &str) -> String {
        create_task_with_body(module, task_body(name))
    }

    fn create_task_with_body(module: &Module, task: Value) -> String {
        let response = module
            .handle(&request("POST", "/api/ddns/tasks", task, Vec::new()))
            .unwrap();
        assert_eq!(response.status, 200);
        body(&response)["key"].as_str().unwrap().to_string()
    }

    fn task_record_keys(module: &Module, key: &str) -> Vec<String> {
        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        let task = body(&list)
            .as_array()
            .unwrap()
            .iter()
            .find(|task| task["key"] == key)
            .unwrap()
            .clone();
        task["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["key"].as_str().unwrap().to_string())
            .collect()
    }

    fn rfc3339_unix(value: &str) -> i64 {
        let value = value.strip_suffix('Z').expect("时间应为 UTC");
        let (date, time) = value.split_once('T').expect("时间格式无效");
        let mut date = date.split('-');
        let year = date.next().unwrap().parse::<i64>().unwrap();
        let month = date.next().unwrap().parse::<i64>().unwrap();
        let day = date.next().unwrap().parse::<i64>().unwrap();
        let mut time = time.split(':');
        let hour = time.next().unwrap().parse::<i64>().unwrap();
        let minute = time.next().unwrap().parse::<i64>().unwrap();
        let second = time.next().unwrap().parse::<i64>().unwrap();
        let adjusted_year = year - i64::from(month <= 2);
        let era = if adjusted_year >= 0 {
            adjusted_year
        } else {
            adjusted_year - 399
        } / 400;
        let yoe = adjusted_year - era * 400;
        let adjusted_month = month + if month > 2 { -3 } else { 9 };
        let doy = (153 * adjusted_month + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe - 719_468;
        days * 86_400 + hour * 3600 + minute * 60 + second
    }

    #[test]
    fn validate_mut_normalizes_records_and_defaults() {
        let mut task = Task {
            provider: "cloudflare".into(),
            records: vec![
                Record {
                    zone: "Example.COM.".into(),
                    r#type: "a".into(),
                    ..Record::default()
                },
                Record {
                    key: "r1".into(),
                    zone: "example.net".into(),
                    sub: "WWW".into(),
                    r#type: "txt".into(),
                    value: "hello".into(),
                    ..Record::default()
                },
            ],
            interval: 0,
            http_timeout: 0,
            ..Task::default()
        };
        task.validate_mut().unwrap();
        assert_eq!(task.interval, DEFAULT_INTERVAL);
        assert_eq!(task.http_timeout, DEFAULT_HTTP_TIMEOUT);
        assert_eq!(task.records[0].key, "r1_");
        assert_eq!(task.records[0].zone, "example.com");
        assert_eq!(task.records[0].sub, "@");
        assert_eq!(task.records[0].r#type, "A");
        assert_eq!(task.records[0].value, VAR_IPV4);
        assert_eq!(task.records[1].key, "r1");
        assert_eq!(task.records[1].sub, "www");

        let mut bad: Task = serde_json::from_value(json!({
            "provider": "cloudflare",
            "interval": 10,
            "records": [{"zone": "example.com", "type": "A"}]
        }))
        .unwrap();
        assert!(bad.validate_mut().is_err());
        let mut bad_provider: Task = serde_json::from_value(task_body("bad")).unwrap();
        bad_provider.provider = "unknown".into();
        assert!(bad_provider.validate_mut().is_err());
    }

    #[test]
    fn init_starts_stops_and_persists_config() {
        let dir = temp_dir();
        let mut module = init_module(&dir);
        assert_eq!(module.id(), ID);
        assert_eq!(module.title(), TITLE);
        let routes = module.routes();
        assert_eq!(routes.len(), 22);
        for (method, path) in [
            ("GET", "providers"),
            ("GET", "defaults"),
            ("GET", "netinterfaces"),
            ("POST", "iptest"),
            ("POST", "test-webhook"),
        ] {
            assert!(routes
                .iter()
                .any(|route| route.method == method && route.path == path));
        }
        assert!(!module.is_started());
        assert!(!module.is_stopped());
        assert!(module.logs().is_some());

        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list), json!([]));

        let key = create_task(&module, "first");
        let text = std::fs::read_to_string(dir.join("ddns.json")).unwrap();
        let persisted: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(persisted["tasks"][0]["key"], key);
        assert_eq!(persisted["tasks"][0]["interval"], DEFAULT_INTERVAL);
        assert_eq!(persisted["tasks"][0]["records"][0]["key"], "r1");

        module.start(&Runtime::new()).unwrap();
        assert!(module.is_started());
        module.stop().unwrap();
        assert!(module.is_stopped());
        assert!(!module.is_started());

        let cancelled = Runtime::new();
        cancelled.cancel();
        assert!(module.start(&cancelled).is_err());

        let reloaded = init_module(&dir);
        let list = reloaded
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list).as_array().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn task_crud_flow() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let first = create_task(&module, "first");

        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list)[0]["name"], "first");
        assert_eq!(body(&list)[0]["credentials"]["secret"], SECRET_MASK);
        assert_eq!(
            body(&list)[0]["state"],
            json!({
                "ipv4": "",
                "ipv6": "",
                "ipError": "",
                "lastRun": "",
                "nextRun": "",
                "running": false,
                "records": {},
                "webhookAt": "",
                "webhookOk": false
            })
        );

        let mut update = task_body("renamed");
        update["credentials"]["secret"] = json!(SECRET_MASK);
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{first}"),
                update,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body(&response)["name"], "renamed");
        assert_eq!(body(&response)["key"], first);

        let mut copy = task_body("copied");
        copy["credentials"]["secret"] = json!(SECRET_MASK);
        let response = module
            .handle(&request(
                "POST",
                &format!("/api/ddns/tasks/{first}/copy"),
                copy,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let copied = body(&response)["key"].as_str().unwrap().to_string();
        assert_ne!(copied, first);
        assert_eq!(body(&response)["credentials"]["secret"], SECRET_MASK);

        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{first}/enable"),
                json!({"enable": true}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list)[0]["enable"], true);
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{first}/enable"),
                json!({"enable": false}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks-order",
                json!({"keys": [&copied, &first]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list)[0]["key"], copied);
        assert_eq!(body(&list)[1]["key"], first);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks-enable",
                json!({"keys": [&first, &copied, &first], "enable": true}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body(&response)["changed"], 2);

        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks-delete",
                json!({"keys": [&copied]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body(&response)["deleted"], 1);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks-group",
                json!({"keys": [&first], "group": "生产"}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list)[0]["group"], "生产");

        let response = module
            .handle(&request(
                "DELETE",
                &format!("/api/ddns/tasks/{first}"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&list), json!([]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secrets_are_masked_in_views_and_plain_in_secrets_route() {
        let dir = temp_dir();
        let mut module = init_module(&dir);
        let key = create_task(&module, "secret");

        let secrets = module
            .handle(&request(
                "GET",
                &format!("/api/ddns/tasks/{key}/secrets"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(body(&secrets), json!({"secret": "s3cr3t"}));

        let mut blank = task_body("blank");
        blank["credentials"]["secret"] = json!("   ");
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}"),
                blank,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body(&response)["credentials"]["secret"], "   ");
        let secrets = module
            .handle(&request(
                "GET",
                &format!("/api/ddns/tasks/{key}/secrets"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(body(&secrets), json!({"secret": "   "}));

        // 传输层把 key 放入 params 时也能找到条目。
        let secrets = module
            .handle(&request(
                "GET",
                "/api/ddns/tasks/secrets",
                json!({}),
                vec![("key", key.as_str())],
            ))
            .unwrap();
        assert_eq!(body(&secrets), json!({"secret": "   "}));

        let runtime = Runtime::new();
        module.start(&runtime).unwrap();
        module.stop().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_put_get_persists() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/settings",
                json!({"enable": false, "deleteRemote": true}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(
            body(&response),
            json!({"enable": false, "deleteRemote": true})
        );

        let response = module
            .handle(&request("GET", "/api/ddns/settings", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(
            body(&response),
            json!({"enable": false, "deleteRemote": true})
        );

        let text = std::fs::read_to_string(dir.join("ddns.json")).unwrap();
        let persisted: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(persisted["settings"]["deleteRemote"], true);

        let reloaded = init_module(&dir);
        let response = reloaded
            .handle(&request("GET", "/api/ddns/settings", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(
            body(&response),
            json!({"enable": false, "deleteRemote": true})
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn errors_return_400_or_404() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let key = create_task(&module, "first");

        let response = module
            .handle(&request(
                "GET",
                "/api/ddns/tasks/missing/secrets",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks/missing",
                task_body("x"),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);

        let mut empty = request("POST", "/api/ddns/tasks", json!({}), Vec::new());
        empty.body.clear();
        assert_eq!(module.handle(&empty).unwrap().status, 400);

        let mut bad_interval = task_body("bad");
        bad_interval["interval"] = json!(10);
        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks",
                bad_interval,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let many: Vec<String> = (0..MAX_BATCH + 1)
            .map(|index| format!("k{index}"))
            .collect();
        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks-delete",
                json!({"keys": many}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks-delete",
                json!({"keys": []}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks-order",
                json!({"keys": ["missing"]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks-order",
                json!({"keys": [&key, &key]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert!(module
            .handle(&request("GET", "/api/unknown", json!({}), Vec::new()))
            .is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn providers_route_matches_go_registration_metadata() {
        let module = Module::new();
        let response = module
            .handle(&request(
                "GET",
                "/api/ddns/providers",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let providers = body(&response).as_array().unwrap().clone();
        assert_eq!(providers.len(), 36);

        let names = providers
            .iter()
            .map(|provider| provider["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(names, PROVIDERS);
        assert!(names.windows(2).all(|pair| pair[0] < pair[1]));

        let by_name = providers
            .iter()
            .map(|provider| (provider["name"].as_str().unwrap(), provider))
            .collect::<HashMap<_, _>>();
        assert_eq!(
            by_name["alidns"],
            &json!({
                "name": "alidns",
                "title": "阿里云 DNS",
                "idLabel": "AccessKey ID",
                "secretLabel": "AccessKey Secret",
                "supportsLine": true,
                "docUrl": "https://ram.console.aliyun.com/manage/ak",
                "supportsAcme": true,
                "supportsRemark": true,
                "supportsDelete": true,
            })
        );
        // 空字符串、false 与空数组都按 Go 的 omitempty 省略。
        assert_eq!(
            by_name["duckdns"],
            &json!({
                "name": "duckdns",
                "title": "DuckDNS",
                "secretLabel": "Token",
                "docUrl": "https://www.duckdns.org/",
            })
        );
        assert_eq!(
            by_name["callback"]["extra"][0],
            json!({
                "key": "url",
                "label": "回调地址",
                "placeholder": "https://example.com/ddns?domain={domain}&ip={ip}",
                "required": true,
            })
        );
        assert_eq!(
            by_name["callback"]["extra"][2],
            json!({
                "key": "headers",
                "label": "请求头",
                "placeholder": "每行一个，格式 Key: Value",
                "multiline": true,
            })
        );
        assert_eq!(by_name["callback"]["extra"].as_array().unwrap().len(), 5);
        assert_eq!(
            by_name["ovh"]["extra"][0],
            json!({"key": "consumerKey", "label": "Consumer Key", "required": true})
        );

        // SupportsTXT 名单以及 Meta 中声明 ACME 的服务商都应为 true。
        for name in [
            "alidns",
            "cloudflare",
            "tencentcloud",
            "dnspod",
            "dnspodcom",
            "huaweicloud",
            "godaddy",
            "porkbun",
            "dynv6",
            "cloudns",
            "desec",
            "namecom",
            "ovh",
            "vercel",
        ] {
            assert_eq!(by_name[name]["supportsAcme"], true, "{name}");
        }
        for name in [
            "alidns",
            "cloudflare",
            "porkbun",
            "bunny",
            "gandi",
            "ns1",
            "ovh",
            "edgeone",
        ] {
            assert_eq!(by_name[name]["supportsDelete"], true, "{name}");
        }
        assert!(by_name["duckdns"].get("supportsAcme").is_none());
        assert!(by_name["duckdns"].get("supportsDelete").is_none());
    }

    #[test]
    fn defaults_route_returns_go_default_urls() {
        let module = Module::new();
        let response = module
            .handle(&request("GET", "/api/ddns/defaults", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(
            body(&response),
            json!({
                "ipv4URLs": [
                    "https://ipv4.ddnspod.com",
                    "https://api.ipify.org",
                    "https://ipv4.icanhazip.com",
                    "https://myip.ipip.net",
                ],
                "ipv6URLs": [
                    "https://ipv6.ddnspod.com",
                    "https://api6.ipify.org",
                    "https://ipv6.icanhazip.com",
                    "https://v6.ident.me",
                ],
            })
        );
    }

    #[test]
    fn netinterfaces_route_returns_array() {
        let module = Module::new();
        let response = module
            .handle(&request(
                "GET",
                "/api/ddns/netinterfaces",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let interfaces = body(&response);
        let interfaces = interfaces.as_array().expect("响应应为数组");
        for interface in interfaces {
            assert!(interface["name"].as_str().is_some());
            let addrs = interface["addrs"].as_array().expect("addrs 应为数组");
            assert!(addrs
                .iter()
                .all(|addr| addr.as_str().is_some_and(|addr| !addr.is_empty())));
        }
    }

    #[test]
    fn records_layout_reorders_groups_without_syncing() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let mut task = task_body("layout");
        task["records"] = json!([
            {"zone": "a.example.com", "type": "A", "value": "192.0.2.1"},
            {"zone": "b.example.com", "type": "A", "value": "192.0.2.2"},
            {"zone": "c.example.com", "type": "A", "value": "192.0.2.3"},
        ]);
        let key = create_task_with_body(&module, task);
        let keys = task_record_keys(&module, &key);
        assert_eq!(keys.len(), 3);

        let valid = json!({
            "records": [
                {"key": keys[2], "group": "第三组"},
                {"key": keys[0], "group": "第一组"},
                {"key": keys[1], "group": ""},
            ]
        });
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/records-layout"),
                valid.clone(),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let view = body(&response);
        let records = view["records"].as_array().unwrap();
        assert_eq!(records[0]["key"], keys[2]);
        assert_eq!(records[0]["group"], "第三组");
        assert_eq!(records[1]["key"], keys[0]);
        assert_eq!(records[1]["group"], "第一组");
        assert_eq!(records[2]["key"], keys[1]);
        assert_eq!(records[2]["group"], "");
        assert_eq!(view["credentials"]["secret"], SECRET_MASK);
        assert_eq!(
            view["state"],
            body(
                &module
                    .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
                    .unwrap()
            )[0]["state"]
        );
        assert!(module.logs().unwrap().lines(10).is_empty());

        let persisted: Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("ddns.json")).unwrap()).unwrap();
        assert_eq!(persisted["tasks"][0]["records"][0]["key"], keys[2]);
        assert_eq!(persisted["tasks"][0]["records"][0]["group"], "第三组");

        let mut too_long = valid.clone();
        too_long["records"][0]["group"] = json!("x".repeat(MAX_GROUP_LEN + 1));
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/records-layout"),
                too_long,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let mut unknown = valid.clone();
        unknown["records"][0]["key"] = json!("missing");
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/records-layout"),
                unknown,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let mut duplicate = valid.clone();
        duplicate["records"][1]["key"] = duplicate["records"][0]["key"].clone();
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/records-layout"),
                duplicate,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/records-layout"),
                json!({"records": [{"key": keys[0], "group": ""}]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/tasks/missing/records-layout",
                valid,
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn delete_record_validates_and_returns_task_view() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let mut task = task_body("delete-record");
        task["records"] = json!([
            {"zone": "a.example.com", "type": "A", "value": "192.0.2.1"},
            {"zone": "b.example.com", "type": "A", "value": "192.0.2.2"},
        ]);
        let key = create_task_with_body(&module, task);
        let keys = task_record_keys(&module, &key);

        let response = module
            .handle(&request(
                "DELETE",
                &format!("/api/ddns/tasks/{key}/records/missing"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);

        let response = module
            .handle(&request(
                "DELETE",
                &format!("/api/ddns/tasks/{key}/records/{}", keys[1]),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let view = body(&response);
        assert_eq!(view["key"], key);
        assert_eq!(view["credentials"]["secret"], SECRET_MASK);
        assert_eq!(view["records"].as_array().unwrap().len(), 1);
        assert_eq!(view["records"][0]["key"], keys[0]);

        let response = module
            .handle(&request(
                "DELETE",
                &format!("/api/ddns/tasks/{key}/records/{}", keys[0]),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let response = module
            .handle(&request(
                "DELETE",
                "/api/ddns/tasks/missing/records/r1",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_updates_local_state_and_logs_without_provider_network() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let mut task = task_body("sync-task");
        task["enable"] = json!(true);
        task["interval"] = json!(60);
        let key = create_task_with_body(&module, task);

        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks/missing/sync",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/settings",
                json!({"enable": false, "deleteRemote": false}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let response = module
            .handle(&request(
                "POST",
                &format!("/api/ddns/tasks/{key}/sync"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(body(&response)["error"], "任务未运行");

        let response = module
            .handle(&request(
                "PUT",
                "/api/ddns/settings",
                json!({"enable": true, "deleteRemote": false}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/enable"),
                json!({"enable": false}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let response = module
            .handle(&request(
                "POST",
                &format!("/api/ddns/tasks/{key}/sync"),
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(body(&response)["error"], "任务未运行");

        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/ddns/tasks/{key}/enable"),
                json!({"enable": true}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let mut sync = request(
            "POST",
            &format!("/api/ddns/tasks/{key}/sync"),
            json!({}),
            Vec::new(),
        );
        sync.query = "force=1".into();
        let response = module.handle(&sync).unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body(&response), json!({"ok": true}));

        let list = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        let state = &body(&list)[0]["state"];
        let last_run = state["lastRun"].as_str().unwrap();
        let next_run = state["nextRun"].as_str().unwrap();
        assert!(last_run.ends_with('Z'));
        assert!(next_run.ends_with('Z'));
        assert_eq!(rfc3339_unix(next_run) - rfc3339_unix(last_run), 60);
        assert_eq!(state["running"], false);
        assert_eq!(state["records"], json!({}));
        assert_eq!(state["ipv4"], "");
        assert_eq!(state["ipv6"], "");
        assert_eq!(state["webhookAt"], "");

        let logs = module.logs().unwrap().module_lines(ID, 10);
        assert!(logs.iter().any(|entry| {
            entry.level == "info"
                && entry.source == ID
                && entry.message.contains("force=1")
                && entry.message.contains("sync-task")
        }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_delete_validates_then_returns_unimplemented_error() {
        let dir = temp_dir();
        let module = init_module(&dir);
        let mut task = task_body("remote-delete");
        task["records"] = json!([
            {"zone": "a.example.com", "type": "A", "value": "192.0.2.1"},
            {"zone": "b.example.com", "type": "A", "value": "192.0.2.2"},
        ]);
        let key = create_task_with_body(&module, task);
        let keys = task_record_keys(&module, &key);
        let path = format!("/api/ddns/tasks/{key}/remote-delete");

        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/tasks/missing/remote-delete",
                json!({"records": []}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 404);

        let response = module
            .handle(&request(
                "POST",
                &path,
                json!({"records": ["missing"]}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let mut invalid_task = task_body("invalid");
        invalid_task["interval"] = json!(10);
        invalid_task["credentials"]["secret"] = json!(SECRET_MASK);
        let response = module
            .handle(&request(
                "POST",
                &path,
                json!({"records": [], "task": invalid_task}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);

        let mut unsupported = task_body("unsupported");
        unsupported["provider"] = json!("duckdns");
        let unsupported_key = create_task_with_body(&module, unsupported);
        let response = module
            .handle(&request(
                "POST",
                &format!("/api/ddns/tasks/{unsupported_key}/remote-delete"),
                json!({"records": []}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(body(&response)["error"], "该 DNS 服务商不支持删除解析记录");

        let mut candidate = task_body("remote-delete");
        candidate["credentials"]["secret"] = json!(SECRET_MASK);
        let before = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        let before_body = body(&before);
        let before_file = std::fs::read_to_string(dir.join("ddns.json")).unwrap();
        let response = module
            .handle(&request(
                "POST",
                &path,
                json!({"records": [], "task": candidate}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 502);
        assert_eq!(body(&response)["error"], "DNS 服务商删除协议尚未实现");
        let after = module
            .handle(&request("GET", "/api/ddns/tasks", json!({}), Vec::new()))
            .unwrap();
        assert_eq!(body(&after), before_body);
        assert_eq!(
            std::fs::read_to_string(dir.join("ddns.json")).unwrap(),
            before_file
        );
        assert_eq!(keys.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[derive(Default)]
    struct FakeIpFetcher {
        calls: Mutex<Vec<(String, Family)>>,
    }

    impl IpFetcher for FakeIpFetcher {
        fn fetch(
            &self,
            source: &Source,
            family: Family,
            _deadline: Instant,
        ) -> Result<IpAddr, String> {
            self.calls
                .lock()
                .unwrap()
                .push((source.r#type.clone(), family));
            let addr = match family {
                Family::V4 => "203.0.113.9",
                Family::V6 => "2001:db8::9",
            };
            addr.parse().map_err(|error| format!("{error:?}"))
        }
    }

    #[derive(Default)]
    struct FakeWebhookRunner {
        seen: Mutex<Option<(WebhookConfig, BTreeMap<String, String>)>>,
    }

    impl WebhookRunner for FakeWebhookRunner {
        fn try_call(
            &self,
            config: &WebhookConfig,
            vars: &BTreeMap<String, String>,
        ) -> WebhookTrial {
            *self.seen.lock().unwrap() = Some((config.clone(), vars.clone()));
            WebhookTrial {
                ok: true,
                error: None,
                method: "POST".into(),
                url: config.url.clone(),
                headers: Vec::new(),
                body: None,
                status: Some(200),
                response: None,
                duration_ms: 7,
            }
        }
    }

    fn json_request(method: &str, path: &str, body: Value) -> HttpRequest {
        let mut request = request(method, path, body, Vec::new());
        request
            .headers
            .push(("Content-Type".to_string(), "application/json".to_string()));
        request
    }

    fn init_module_with_hooks(
        dir: &Path,
        ip_fetcher: Arc<dyn IpFetcher>,
        webhook_runner: Arc<dyn WebhookRunner>,
    ) -> Module {
        let env = Env::new(dir, Arc::new(LogBuffer::new(200)));
        let mut module = Module::with_hooks(ip_fetcher, webhook_runner);
        module.init(&env).unwrap();
        module
    }

    #[test]
    fn iptest_uses_injected_fetcher_and_rejects_bad_requests() {
        let dir = temp_dir();
        let fetcher = Arc::new(FakeIpFetcher::default());
        let module = init_module_with_hooks(
            &dir,
            fetcher.clone(),
            Arc::new(FakeWebhookRunner::default()),
        );

        let response = module
            .handle(&json_request(
                "POST",
                "/api/ddns/iptest",
                json!({
                    "source": {"type": "command", "command": " echo 203.0.113.1 "},
                    "family": 6
                }),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(body(&response), json!({"ip": "2001:db8::9"}));
        assert_eq!(
            fetcher.calls.lock().unwrap().as_slice(),
            &[("command".to_string(), Family::V6)]
        );

        let response = module
            .handle(&json_request(
                "POST",
                "/api/ddns/iptest",
                json!({"source": {"type": "url", "urls": []}, "family": 4}),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(body(&response)["error"], "至少填写一个查询地址");

        let response = module
            .handle(&json_request(
                "POST",
                "/api/ddns/iptest",
                json!({"source": {"type": "url", "urls": ["https://example.test"]}, "family": 4, "extra": 1}),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(
            body(&response)["error"],
            "请求体格式错误: json: unknown field \"extra\""
        );

        let response = module
            .handle(&request(
                "POST",
                "/api/ddns/iptest",
                json!({"source": {"type": "url", "urls": ["https://example.test"]}}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(
            body(&response)["error"],
            "Content-Type 必须为 application/json"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_webhook_builds_go_compatible_result() {
        let dir = temp_dir();
        let runner = Arc::new(FakeWebhookRunner::default());
        let module =
            init_module_with_hooks(&dir, Arc::new(FakeIpFetcher::default()), runner.clone());
        let body_value = json!({
            "name": "home",
            "records": [
                {"zone": "example.com", "sub": "www", "type": "A", "value": "{ipv4Addr}"},
                {"zone": "example.com", "sub": "", "type": "AAAA", "value": "{ipv6Addr}"},
                {"zone": "example.com", "sub": "off", "type": "A", "value": "{ipv4Addr}", "enable": false}
            ],
            "ipv4": {"type": "command", "command": "echo 203.0.113.9"},
            "ipv6": {"type": "command", "command": "echo 2001:db8::9"},
            "httpTimeout": 1,
            "webhook": {
                "url": "http://example.test/hook?ip={ipv4Addr}",
                "method": "post",
                "body": "{\"ip\":\"{ipv4Addr}\",\"stun\":\"{STUN_nope_PORT}\"}"
            }
        });
        let response = module
            .handle(&json_request("POST", "/api/ddns/test-webhook", body_value))
            .unwrap();
        assert_eq!(response.status, 200);
        let result = body(&response);
        assert_eq!(result["missingStunRules"], json!(["nope"]));
        assert_eq!(result["webhook"]["ok"], true);
        assert_eq!(result["webhook"]["status"], 200);
        assert_eq!(result["webhook"]["durationMs"], 7);
        let vars = result["vars"].as_array().unwrap();
        let names = vars
            .iter()
            .map(|value| value["name"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            vec![
                "ipAddr",
                "ipv4Addr",
                "ipv6Addr",
                "successDomains",
                "failedDomains",
                "successDomainsLine",
                "failedDomainsLine",
                "taskName",
                "time",
            ]
        );
        let values = vars
            .iter()
            .map(|value| {
                (
                    value["name"].as_str().unwrap(),
                    value["value"].as_str().unwrap(),
                )
            })
            .collect::<BTreeMap<_, _>>();
        assert_eq!(values["ipAddr"], "203.0.113.9");
        assert_eq!(values["ipv4Addr"], "203.0.113.9");
        assert_eq!(values["ipv6Addr"], "2001:db8::9");
        assert_eq!(values["successDomains"], "www.example.com,example.com");
        assert_eq!(values["failedDomains"], "");
        assert_eq!(values["taskName"], "home");
        assert!(vars.iter().all(|value| value.get("sample").is_none()));

        let (config, seen_vars) = runner.seen.lock().unwrap().clone().unwrap();
        assert!(config.enable);
        assert_eq!(config.method, "post");
        assert_eq!(seen_vars["ipv4Addr"], "203.0.113.9");

        let response = module
            .handle(&json_request(
                "POST",
                "/api/ddns/test-webhook",
                json!({"webhook": {"url": "not a url"}}),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(body(&response)["error"], "Webhook 地址无效");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn source_helpers_validate_extract_and_pick_go_style() {
        let mut source = Source {
            r#type: "url".into(),
            urls: vec![" https://example.test ".into(), " ".into()],
            ..Source::default()
        };
        validate_source_mut(&mut source).unwrap();
        assert_eq!(source.urls, vec!["https://example.test"]);
        assert!(source.enable);

        source.r#type = "unknown".into();
        assert_eq!(
            validate_source_mut(&mut source).unwrap_err(),
            "未知的获取方式 \"unknown\""
        );

        let candidates = extract_ips("10.0.0.1 203.0.113.5 198.51.100.8", Family::V4);
        assert_eq!(
            pick_ip(&candidates, Family::V4, "").unwrap().to_string(),
            "203.0.113.5"
        );
        assert_eq!(
            pick_ip(&candidates, Family::V4, r"^10\.")
                .unwrap()
                .to_string(),
            "10.0.0.1"
        );
        assert!(pick_ip(&candidates, Family::V4, r"^192\.").is_err());
    }

    #[test]
    fn webhook_render_matches_go_rendering_rules() {
        let mut vars = BTreeMap::new();
        vars.insert("name".to_string(), "a b&c".to_string());
        vars.insert("missing".to_string(), "unused".to_string());
        assert_eq!(
            render_template(
                "http://example.test/?q={name}#{unknown}",
                &vars,
                EscapeMode::Query
            ),
            "http://example.test/?q=a+b%26c#{unknown}"
        );
        assert_eq!(
            render_template("prefix #{name}", &vars, EscapeMode::Plain),
            "prefix a b&c"
        );
        let mut quoted = BTreeMap::new();
        quoted.insert("name".to_string(), "a\"b".to_string());
        assert_eq!(
            render_webhook_body(r#"{"text":"{name}"}"#, &quoted, &[]),
            r#"{"text":"a\"b"}"#
        );
        assert_eq!(
            render_webhook_body("plain {name}", &vars, &[]),
            "plain a b&c"
        );
        assert_eq!(
            validate_webhook_config_mut(&mut WebhookConfig {
                enable: true,
                url: "https://example.test".into(),
                proxy: " ftp://example.test ".into(),
                ..WebhookConfig::default()
            })
            .unwrap_err(),
            INVALID_PROXY
        );
    }
}
