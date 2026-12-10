//! Go 版 `internal/modules/notify` 的可测试纯函数边界与模块骨架。
//!
//! 已迁移：渠道/规则/全局设置校验与默认值、事件规则匹配与 plan、密钥合并与脱敏、
//! 消息构造、PushPlus HTML 转义、邮件头构造和重试退避。真实发送、SMTP、补推队列
//! 与 HTTP 处理器留到执行器阶段。

use gately_module::{Env, Module as ModuleTrait, ModuleError, Route, Runtime};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const ID: &str = "notify";
pub const TITLE: &str = "通知中心";

pub const LEVEL_INFO: &str = "info";
pub const LEVEL_WARN: &str = "warn";
pub const LEVEL_ERROR: &str = "error";

pub const KIND_WEBHOOK: &str = "webhook";
pub const KIND_TELEGRAM: &str = "telegram";
pub const KIND_BARK: &str = "bark";
pub const KIND_WECOM: &str = "wecom";
pub const KIND_DINGTALK: &str = "dingtalk";
pub const KIND_FEISHU: &str = "feishu";
pub const KIND_SMTP: &str = "smtp";
pub const KIND_NTFY: &str = "ntfy";
pub const KIND_GOTIFY: &str = "gotify";
pub const KIND_PUSHOVER: &str = "pushover";
pub const KIND_DISCORD: &str = "discord";
pub const KIND_SLACK: &str = "slack";
pub const KIND_SERVERCHAN: &str = "serverchan";
pub const KIND_PUSHPLUS: &str = "pushplus";

pub const SECURITY_NONE: &str = "none";
pub const SECURITY_STARTTLS: &str = "starttls";
pub const SECURITY_TLS: &str = "tls";

pub const BARK_CIPHER_CBC: &str = "CBC";
pub const BARK_CIPHER_ECB: &str = "ECB";
pub const BARK_CIPHER_GCM: &str = "GCM";
pub const BARK_IV_ALPHABET: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

pub const HISTORY_SIZE: usize = 200;
pub const SECRET_MASK: &str = "********";
pub const MAX_GROUP_LEN: usize = 64;
pub const DEFAULT_RETRIES: i32 = 3;
pub const MAX_RETRIES: i32 = 10;
pub const DEFAULT_BACKFILL_HOURS: i32 = 24;
pub const MAX_BACKFILL_HOURS: i32 = 168;
pub const MAX_PENDING_PER_CHANNEL: usize = 100;
pub const RETRY_DELAYS_SECS: &[u64] = &[10, 30, 60];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyError(pub String);

impl NotifyError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for NotifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NotifyError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub typ: String,
    pub source: String,
    pub level: String,
    pub title: String,
    pub message: String,
    pub fields: BTreeMap<String, String>,
    pub time: SystemTime,
}

impl Default for Event {
    fn default() -> Self {
        Self {
            typ: String::new(),
            source: String::new(),
            level: LEVEL_INFO.to_string(),
            title: String::new(),
            message: String::new(),
            fields: BTreeMap::new(),
            time: UNIX_EPOCH,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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

impl WebhookConfig {
    pub fn validate(&mut self) -> Result<(), NotifyError> {
        if !self.enable {
            return Ok(());
        }
        validate_required_url(&self.url)?;
        let method = self.method.trim().to_ascii_uppercase();
        if !matches!(
            method.as_str(),
            "" | "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
        ) {
            return Err(NotifyError::new(format!(
                "不支持的 Webhook 方法 {:?}",
                self.method
            )));
        }
        for header in &self.headers {
            let header = header.trim();
            if header.is_empty() {
                continue;
            }
            let key = header.split_once(':').map(|(key, _)| key).ok_or_else(|| {
                NotifyError::new(format!("请求头格式应为 Key: Value，实际 {:?}", header))
            })?;
            if key.trim().is_empty() {
                return Err(NotifyError::new(format!(
                    "请求头格式应为 Key: Value，实际 {:?}",
                    header
                )));
            }
        }
        self.proxy = normalize_proxy(&self.proxy);
        validate_proxy(&self.proxy)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Channel {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub kind: String,
    pub url: String,
    pub secret: String,
    pub target: String,
    pub host: String,
    pub port: i32,
    pub security: String,
    pub user: String,
    pub from: String,
    pub from_name: String,
    pub insecure_skip_verify: bool,
    pub webhook: WebhookConfig,
    pub proxy: String,
    pub remark: String,
    pub cipher_mode: String,
    pub cipher_key: String,
}

impl Channel {
    pub fn fill_defaults(&mut self) {
        if self.kind != KIND_SMTP {
            return;
        }
        if self.security.is_empty() {
            self.security = SECURITY_STARTTLS.to_string();
        }
        if self.port == 0 {
            self.port = match self.security.as_str() {
                SECURITY_TLS => 465,
                SECURITY_NONE => 25,
                _ => 587,
            };
        }
    }

    pub fn validate(&mut self) -> Result<(), NotifyError> {
        self.fill_defaults();
        normalize_group(&mut self.group)?;
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err(NotifyError::new("渠道名称不能为空"));
        }
        self.url = self.url.trim().to_string();
        self.target = self.target.trim().to_string();
        self.proxy = normalize_proxy(&self.proxy);
        validate_proxy(&self.proxy)?;
        self.webhook.proxy.clear();
        if self.kind != KIND_BARK {
            self.cipher_mode.clear();
            self.cipher_key.clear();
        }
        match self.kind.as_str() {
            KIND_WEBHOOK => {
                self.webhook.enable = true;
                self.webhook.validate()
            }
            KIND_TELEGRAM => {
                if self.secret.is_empty() || self.target.is_empty() {
                    return Err(NotifyError::new("Telegram 需要填写 Bot Token 与 Chat ID"));
                }
                validate_optional_url(&self.url)
            }
            KIND_BARK => {
                if self.secret.is_empty() {
                    return Err(NotifyError::new("Bark 需要填写设备 Key"));
                }
                self.cipher_mode = self.cipher_mode.trim().to_ascii_uppercase();
                validate_bark_cipher(&self.cipher_mode, &self.cipher_key)
            }
            KIND_WECOM | KIND_DINGTALK | KIND_FEISHU | KIND_DISCORD | KIND_SLACK => {
                validate_required_url(&self.url)
            }
            KIND_NTFY => {
                if self.target.is_empty() {
                    return Err(NotifyError::new("ntfy 需要填写主题"));
                }
                validate_optional_url(&self.url)
            }
            KIND_GOTIFY => {
                if self.secret.is_empty() {
                    return Err(NotifyError::new("Gotify 需要填写应用令牌"));
                }
                validate_required_url(&self.url)
            }
            KIND_PUSHOVER => {
                if self.secret.is_empty() || self.target.is_empty() {
                    return Err(NotifyError::new("Pushover 需要填写应用令牌与用户 Key"));
                }
                validate_optional_url(&self.url)
            }
            KIND_SERVERCHAN => {
                if self.secret.is_empty() {
                    return Err(NotifyError::new("Server酱 需要填写 SendKey"));
                }
                validate_optional_url(&self.url)
            }
            KIND_PUSHPLUS => {
                if self.secret.is_empty() {
                    return Err(NotifyError::new("PushPlus 需要填写 token"));
                }
                validate_optional_url(&self.url)
            }
            KIND_SMTP => {
                self.host = self.host.trim().to_string();
                if self.host.is_empty() || self.target.is_empty() {
                    return Err(NotifyError::new("邮件需要填写服务器与收件人"));
                }
                if !matches!(
                    self.security.as_str(),
                    SECURITY_NONE | SECURITY_STARTTLS | SECURITY_TLS
                ) {
                    return Err(NotifyError::new(format!(
                        "不支持的加密方式 {:?}",
                        self.security
                    )));
                }
                if !(1..=65535).contains(&self.port) {
                    return Err(NotifyError::new("SMTP 端口无效"));
                }
                if self.from.is_empty() && self.user.is_empty() {
                    return Err(NotifyError::new("发件人或用户名至少填写一项"));
                }
                Ok(())
            }
            other => Err(NotifyError::new(format!("不支持的渠道类型 {:?}", other))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Settings {
    pub proxy: String,
    pub retries: Option<i32>,
    pub backfill_hours: Option<i32>,
}

impl Settings {
    pub fn validate(&mut self) -> Result<(), NotifyError> {
        if let Some(retries) = self.retries {
            if !(0..=MAX_RETRIES).contains(&retries) {
                return Err(NotifyError::new(format!(
                    "重试次数应在 0~{} 之间",
                    MAX_RETRIES
                )));
            }
        }
        if let Some(hours) = self.backfill_hours {
            if !(0..=MAX_BACKFILL_HOURS).contains(&hours) {
                return Err(NotifyError::new(format!(
                    "补推保留时长应在 0~{} 小时之间",
                    MAX_BACKFILL_HOURS
                )));
            }
        }
        self.proxy = normalize_proxy(&self.proxy);
        if self.proxy == "direct" {
            self.proxy.clear();
        }
        validate_proxy(&self.proxy)
    }

    pub fn retries(&self) -> i32 {
        self.retries.unwrap_or(DEFAULT_RETRIES)
    }

    pub fn backfill(&self) -> Duration {
        Duration::from_secs(self.backfill_hours.unwrap_or(DEFAULT_BACKFILL_HOURS) as u64 * 3600)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rule {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub events: Vec<String>,
    pub min_level: String,
    pub channels: Vec<String>,
    pub silence: i32,
}

impl Rule {
    pub fn fill_defaults(&mut self) {
        if self.min_level.is_empty() {
            self.min_level = LEVEL_INFO.to_string();
        }
    }

    pub fn validate(&mut self) -> Result<(), NotifyError> {
        self.fill_defaults();
        normalize_group(&mut self.group)?;
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err(NotifyError::new("规则名称不能为空"));
        }
        let mut events = Vec::new();
        for event in &self.events {
            let event = event.trim();
            if event.is_empty() {
                continue;
            }
            if path_match(event, "x").is_err() {
                return Err(NotifyError::new(format!("事件匹配式 {:?} 无效", event)));
            }
            events.push(event.to_string());
        }
        if events.is_empty() {
            return Err(NotifyError::new("至少选择一个事件"));
        }
        self.events = events;
        if !matches!(
            self.min_level.as_str(),
            LEVEL_INFO | LEVEL_WARN | LEVEL_ERROR
        ) {
            return Err(NotifyError::new(format!(
                "不支持的级别 {:?}",
                self.min_level
            )));
        }
        if self.channels.is_empty() {
            return Err(NotifyError::new("至少选择一个渠道"));
        }
        if self.silence < 0 {
            self.silence = 0;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dispatch {
    pub rule: String,
    pub channel: Channel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub event: Event,
    pub title: String,
    pub text: String,
    pub server: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelView {
    pub channel: Channel,
    pub secret: String,
    pub has_secret: bool,
    pub cipher_key: String,
    pub has_cipher_key: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    scheme: String,
    host: String,
    hostname: String,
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
    Some(ParsedUrl {
        scheme: scheme.to_ascii_lowercase(),
        host: hostport.to_string(),
        hostname,
        path,
        query,
        fragment,
    })
}

fn parse_port(raw: &str) -> Option<u16> {
    let port = raw.parse::<u32>().ok()?;
    (1..=65535).contains(&port).then_some(port as u16)
}

fn validate_required_url(raw: &str) -> Result<(), NotifyError> {
    let parsed = parse_url(raw)
        .ok_or_else(|| NotifyError::new("地址无效，需要 http(s):// 开头的完整地址"))?;
    if parsed.scheme != "http" && parsed.scheme != "https" {
        return Err(NotifyError::new("地址无效，需要 http(s):// 开头的完整地址"));
    }
    Ok(())
}

fn validate_optional_url(raw: &str) -> Result<(), NotifyError> {
    if raw.trim().is_empty() {
        Ok(())
    } else {
        validate_required_url(raw)
    }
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

pub fn validate_proxy(setting: &str) -> Result<(), NotifyError> {
    let setting = normalize_proxy(setting);
    if matches!(setting.as_str(), "" | "direct" | "update") {
        return Ok(());
    }
    let parsed = parse_url(&setting).ok_or_else(|| NotifyError::new("代理地址无效"))?;
    if !matches!(
        parsed.scheme.as_str(),
        "http" | "https" | "socks5" | "socks5h"
    ) {
        return Err(NotifyError::new("代理地址无效"));
    }
    if (parsed.path.is_empty() || parsed.path == "/")
        && parsed.query.is_empty()
        && parsed.fragment.is_empty()
    {
        Ok(())
    } else {
        Err(NotifyError::new("代理地址无效"))
    }
}

fn normalize_group(group: &mut String) -> Result<(), NotifyError> {
    *group = group.trim().to_string();
    if group.chars().count() > MAX_GROUP_LEN {
        return Err(NotifyError::new(format!(
            "分组名称不能超过 {} 个字符",
            MAX_GROUP_LEN
        )));
    }
    Ok(())
}

pub fn validate_bark_cipher(mode: &str, key: &str) -> Result<(), NotifyError> {
    if mode.is_empty() {
        return if key.is_empty() {
            Ok(())
        } else {
            Err(NotifyError::new("Bark 已填写加密密钥但未选择加密模式"))
        };
    }
    if !matches!(mode, BARK_CIPHER_CBC | BARK_CIPHER_ECB | BARK_CIPHER_GCM) {
        return Err(NotifyError::new(format!(
            "Bark 加密模式无效: {}，可选 CBC、ECB、GCM",
            mode
        )));
    }
    match key.len() {
        16 | 24 | 32 => Ok(()),
        0 => Err(NotifyError::new("Bark 启用加密需要填写加密密钥")),
        _ => Err(NotifyError::new(
            "Bark 加密密钥长度须为 16、24 或 32 个字节（对应 AES-128、AES-192、AES-256）",
        )),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CharClass {
    negated: bool,
    singles: Vec<char>,
    ranges: Vec<(char, char)>,
}

impl CharClass {
    fn matches(&self, value: char) -> bool {
        let found = self.singles.contains(&value)
            || self
                .ranges
                .iter()
                .any(|(start, end)| *start <= value && value <= *end);
        found != self.negated
    }
}

fn parse_class(input: &[char]) -> Result<(CharClass, &[char]), NotifyError> {
    let mut pos = 0;
    let negated = input.first() == Some(&'^');
    if negated {
        pos += 1;
    }
    let mut singles = Vec::new();
    let mut ranges = Vec::new();
    let mut first = true;
    while pos < input.len() {
        if input[pos] == ']' && !first {
            pos += 1;
            return Ok((
                CharClass {
                    negated,
                    singles,
                    ranges,
                },
                &input[pos..],
            ));
        }
        first = false;
        let start = parse_class_char(input, &mut pos)?;
        if pos < input.len() && input[pos] == '-' && pos + 1 < input.len() && input[pos + 1] != ']'
        {
            pos += 1;
            let end = parse_class_char(input, &mut pos)?;
            ranges.push((start, end));
        } else {
            singles.push(start);
        }
    }
    Err(NotifyError::new("事件匹配式无效：缺少右方括号"))
}

fn parse_class_char(input: &[char], pos: &mut usize) -> Result<char, NotifyError> {
    if *pos >= input.len() {
        return Err(NotifyError::new("事件匹配式无效"));
    }
    if input[*pos] == '\\' {
        *pos += 1;
        if *pos >= input.len() {
            return Err(NotifyError::new("事件匹配式无效：转义字符不完整"));
        }
    }
    let value = input[*pos];
    *pos += 1;
    Ok(value)
}

fn match_pattern(pattern: &[char], text: &[char]) -> Result<bool, NotifyError> {
    match pattern.first() {
        None => Ok(text.is_empty()),
        Some('*') => {
            let mut consumed = 0;
            loop {
                if match_pattern(&pattern[1..], &text[consumed..])? {
                    return Ok(true);
                }
                if consumed >= text.len() || text[consumed] == '/' {
                    break;
                }
                consumed += 1;
            }
            Ok(false)
        }
        Some('?') => {
            if text.first().is_some_and(|value| *value != '/') {
                match_pattern(&pattern[1..], &text[1..])
            } else {
                Ok(false)
            }
        }
        Some('[') => {
            let (class, rest) = parse_class(&pattern[1..])?;
            match text.first() {
                Some(value) if *value != '/' && class.matches(*value) => {
                    match_pattern(rest, &text[1..])
                }
                _ => Ok(false),
            }
        }
        Some('\\') => {
            if pattern.len() < 2 {
                return Err(NotifyError::new("事件匹配式无效：转义字符不完整"));
            }
            Ok(text.first() == Some(&pattern[1]) && match_pattern(&pattern[2..], &text[1..])?)
        }
        Some(expected) => {
            Ok(text.first() == Some(expected) && match_pattern(&pattern[1..], &text[1..])?)
        }
    }
}

pub fn path_match(pattern: &str, text: &str) -> Result<bool, NotifyError> {
    match_pattern(
        &pattern.chars().collect::<Vec<_>>(),
        &text.chars().collect::<Vec<_>>(),
    )
}

pub fn level_rank(level: &str) -> i32 {
    match level {
        LEVEL_WARN => 1,
        LEVEL_ERROR => 2,
        _ => 0,
    }
}

pub fn rule_matches(rule: &Rule, event: &Event) -> bool {
    if !rule.enable || level_rank(&event.level) < level_rank(&rule.min_level) {
        return false;
    }
    rule.events
        .iter()
        .any(|pattern| path_match(pattern, &event.typ).unwrap_or(false))
}

pub fn effective_proxy(channel: &Channel, settings: &Settings) -> String {
    if channel.proxy.is_empty() {
        settings.proxy.clone()
    } else {
        channel.proxy.clone()
    }
}

pub fn plan(
    rules: &[Rule],
    channels: &[Channel],
    settings: &Settings,
    last_sent: &mut BTreeMap<String, SystemTime>,
    now: SystemTime,
    event: &Event,
) -> Vec<Dispatch> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for rule in rules {
        if !rule_matches(rule, event) {
            continue;
        }
        if rule.silence > 0 {
            let key = format!("{}|{}|{}", rule.key, event.typ, event.source);
            let within = last_sent.get(&key).is_some_and(|last| {
                now.duration_since(*last)
                    .is_ok_and(|elapsed| elapsed < Duration::from_secs(rule.silence as u64))
            });
            if within {
                continue;
            }
            last_sent.insert(key, now);
        }
        for channel_key in &rule.channels {
            if seen.contains(channel_key) {
                continue;
            }
            if let Some(channel) = channels
                .iter()
                .find(|channel| channel.key == *channel_key && channel.enable)
            {
                seen.insert(channel_key.clone());
                let mut channel = channel.clone();
                channel.proxy = effective_proxy(&channel, settings);
                out.push(Dispatch {
                    rule: rule.name.clone(),
                    channel,
                });
            }
        }
    }
    out
}

pub fn keep_secret(old: &str, updated: &mut String) {
    if updated == SECRET_MASK {
        *updated = old.to_string();
    }
}

pub fn merge_channel(old: &Channel, updated: &mut Channel) {
    if updated.secret.is_empty() {
        updated.secret = old.secret.clone();
    }
    updated.cipher_mode = updated.cipher_mode.trim().to_ascii_uppercase();
    if updated.cipher_key.is_empty() && !updated.cipher_mode.is_empty() {
        updated.cipher_key = old.cipher_key.clone();
    }
}

pub fn copy_channel(source: &Channel, target: &mut Channel) {
    keep_secret(&source.secret, &mut target.secret);
    keep_secret(&source.cipher_key, &mut target.cipher_key);
}

pub fn channel_view(channel: &Channel) -> ChannelView {
    ChannelView {
        channel: channel.clone(),
        secret: String::new(),
        has_secret: !channel.secret.is_empty(),
        cipher_key: String::new(),
        has_cipher_key: !channel.cipher_key.is_empty(),
    }
}

fn percent_encode(value: &str, space_as_plus: bool) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        let keep = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if keep {
            out.push(byte as char);
        } else if byte == b' ' && space_as_plus {
            out.push('+');
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

pub fn path_escape(value: &str) -> String {
    percent_encode(value, false)
}

pub fn query_escape(value: &str) -> String {
    percent_encode(value, true)
}

/// 与 Go `redactSecretErr` 一致：把已知密钥（含两种 URL 转义形式）替换为 `***`。
pub fn redact_secret_err(channel: &Channel, error: Option<&str>) -> Option<String> {
    let error = error?;
    if channel.secret.is_empty() && channel.cipher_key.is_empty() {
        return Some(error.to_string());
    }
    let mut out = error.to_string();
    for secret in [
        channel.secret.as_str(),
        &path_escape(&channel.secret),
        &query_escape(&channel.secret),
        channel.cipher_key.as_str(),
    ] {
        if !secret.is_empty() {
            out = out.replace(secret, "***");
        }
    }
    (out != error)
        .then_some(out)
        .or_else(|| Some(error.to_string()))
}

pub fn level_label(level: &str) -> &'static str {
    match level {
        LEVEL_INFO => "信息",
        LEVEL_WARN => "警告",
        LEVEL_ERROR => "错误",
        _ => "",
    }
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

fn time_parts(time: SystemTime) -> (i64, u32, u32, u32, u32, u32) {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |value| value.as_secs());
    let days = (secs / 86_400) as i64;
    let (year, month, day) = civil_from_days(days);
    let second_of_day = secs % 86_400;
    (
        year,
        month,
        day,
        (second_of_day / 3600) as u32,
        ((second_of_day % 3600) / 60) as u32,
        (second_of_day % 60) as u32,
    )
}

fn format_display_time(time: SystemTime) -> String {
    let (year, month, day, hour, minute, second) = time_parts(time);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        year, month, day, hour, minute, second
    )
}

fn format_rfc3339(time: SystemTime) -> String {
    let (year, month, day, hour, minute, second) = time_parts(time);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

/// 把事件格式化为可读消息；翻译函数由调用方注入，便于复用 gately-i18n。
pub fn new_message<F, G>(event: &Event, server: &str, tr: F, tr_exact: G) -> Message
where
    F: Fn(&str) -> String,
    G: Fn(&str) -> String,
{
    let mut event = event.clone();
    event.title = tr(&event.title);
    event.message = tr(&event.message);
    let title = if event.title.is_empty() {
        event.typ.clone()
    } else {
        event.title.clone()
    };
    let translated_label = tr(level_label(&event.level));
    let label = if translated_label.is_empty() {
        event.level.clone()
    } else {
        translated_label
    };
    let mut text = String::new();
    if !event.message.is_empty() {
        text.push_str(&event.message);
        text.push('\n');
    }
    if !server.is_empty() {
        text.push_str(&tr("服务器："));
        text.push_str(server);
        text.push('\n');
    }
    if !event.source.is_empty() {
        text.push_str(&tr("来源："));
        text.push_str(&tr_exact(&event.source));
        text.push('\n');
    }
    text.push_str(&tr("级别："));
    text.push_str(&label);
    text.push('\n');
    text.push_str(&tr("时间："));
    text.push_str(&format_display_time(event.time));
    let prefix = if server.is_empty() {
        "[Gately] ".to_string()
    } else {
        format!("[Gately · {}] ", server)
    };
    Message {
        event,
        title: format!("{}{}", prefix, title),
        text,
        server: server.to_string(),
    }
}

pub fn message_vars(message: &Message) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    vars.insert("title".to_string(), message.title.clone());
    vars.insert("server".to_string(), message.server.clone());
    vars.insert("message".to_string(), message.event.message.clone());
    vars.insert("text".to_string(), message.text.clone());
    vars.insert("type".to_string(), message.event.typ.clone());
    vars.insert("source".to_string(), message.event.source.clone());
    vars.insert("level".to_string(), message.event.level.clone());
    vars.insert("time".to_string(), format_rfc3339(message.event.time));
    for (key, value) in &message.event.fields {
        vars.entry(key.clone()).or_insert_with(|| value.clone());
    }
    vars
}

pub fn render(template: &str, vars: &BTreeMap<String, String>) -> String {
    let chars: Vec<char> = template.chars().collect();
    let mut out = String::new();
    let mut pos = 0;
    while pos < chars.len() {
        if chars[pos] == '{' {
            if let Some(end) = chars[pos + 1..].iter().position(|value| *value == '}') {
                let name: String = chars[pos + 1..pos + 1 + end].iter().collect();
                if let Some(value) = vars.get(&name) {
                    out.push_str(value);
                    pos += end + 2;
                    continue;
                }
            }
        }
        out.push(chars[pos]);
        pos += 1;
    }
    out
}

pub fn level_priority(level: &str) -> i32 {
    match level {
        LEVEL_ERROR => 5,
        LEVEL_WARN => 4,
        _ => 3,
    }
}

pub fn pushover_priority(level: &str) -> i32 {
    match level {
        LEVEL_ERROR => 1,
        LEVEL_WARN => 0,
        _ => -1,
    }
}

pub fn truncate(value: &str, limit: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= limit {
        return value.to_string();
    }
    let kept: String = chars[..limit.saturating_sub(1)].iter().collect();
    format!("{}…", kept)
}

pub fn shorten(value: &str) -> String {
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars: Vec<char> = collapsed.chars().collect();
    if chars.len() > 200 {
        return format!("{}...", chars[..200].iter().collect::<String>());
    }
    collapsed
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('\'', "&#39;")
        .replace('"', "&#34;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn pushplus_content(text: &str) -> String {
    html_escape(text).replace('\n', "<br/>")
}

pub fn retry_delay(attempt: i32) -> Duration {
    let index = (attempt - 1).clamp(0, RETRY_DELAYS_SECS.len() as i32 - 1) as usize;
    Duration::from_secs(RETRY_DELAYS_SECS[index])
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let block = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        out.push(BASE64_ALPHABET[(block[0] >> 2) as usize] as char);
        out.push(BASE64_ALPHABET[(((block[0] & 0x03) << 4) | (block[1] >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(
                BASE64_ALPHABET[(((block[1] & 0x0f) << 2) | (block[2] >> 6)) as usize] as char,
            );
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_ALPHABET[(block[2] & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn wrap_base64(input: &[u8]) -> String {
    let encoded = base64_encode(input);
    let mut out = String::new();
    for chunk in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 只含 ASCII"));
        out.push_str("\r\n");
    }
    out
}

pub fn header_from(name: &str, address: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|value| *value >= ' ' && *value != '\u{7f}')
        .collect();
    let name = cleaned.trim();
    if name.is_empty() {
        return address.to_string();
    }
    let bare = if let Some(start) = address.rfind('<') {
        address[start + 1..]
            .strip_suffix('>')
            .unwrap_or(address.trim())
            .trim()
    } else {
        address.trim()
    };
    if name.is_ascii() {
        format!("{:?} <{}>", name, bare)
    } else {
        format!("=?utf-8?B?{}?= <{}>", base64_encode(name.as_bytes()), bare)
    }
}

pub fn build_mime(from: &str, recipients: &[String], subject: &str, text: &str) -> String {
    format!(
        "From: {}\r\nTo: {}\r\nSubject: =?UTF-8?B?{}?=\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
        from,
        recipients.join(", "),
        base64_encode(subject.as_bytes()),
        wrap_base64(text.as_bytes())
    )
}

/// 计划任务事件通知模块骨架；真实投递与持久化在后续阶段接入。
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
            Route::new("GET", "channels"),
            Route::new("POST", "channels"),
            Route::new("POST", "channels/{key}/copy"),
            Route::new("PUT", "channels/{key}"),
            Route::new("DELETE", "channels/{key}"),
            Route::new("PUT", "channels/{key}/enable"),
            Route::new("PUT", "channels-order"),
            Route::new("PUT", "channels-enable"),
            Route::new("POST", "channels-delete"),
            Route::new("PUT", "channels-group"),
            Route::new("GET", "channels/{key}/secrets"),
            Route::new("GET", "rules"),
            Route::new("POST", "rules"),
            Route::new("POST", "rules/{key}/copy"),
            Route::new("PUT", "rules/{key}"),
            Route::new("DELETE", "rules/{key}"),
            Route::new("PUT", "rules/{key}/enable"),
            Route::new("PUT", "rules-order"),
            Route::new("PUT", "rules-enable"),
            Route::new("POST", "rules-delete"),
            Route::new("PUT", "rules-group"),
            Route::new("GET", "settings"),
            Route::new("PUT", "settings"),
            Route::new("GET", "event-types"),
            Route::new("GET", "history"),
            Route::new("POST", "channels/{key}/test"),
            Route::new("POST", "channels/test-webhook"),
            Route::new("GET", "pending"),
            Route::new("DELETE", "pending"),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(key: &str, enable: bool) -> Channel {
        Channel {
            key: key.to_string(),
            name: key.to_uppercase(),
            enable,
            ..Channel::default()
        }
    }

    fn rule(key: &str, silence: i32, channels: &[&str]) -> Rule {
        Rule {
            key: key.to_string(),
            name: key.to_string(),
            enable: true,
            events: vec!["*".to_string()],
            min_level: LEVEL_INFO.to_string(),
            channels: channels.iter().map(|value| (*value).to_string()).collect(),
            silence,
            ..Rule::default()
        }
    }

    fn event() -> Event {
        Event {
            typ: "ddns.changed".into(),
            source: "x".into(),
            level: LEVEL_INFO.into(),
            time: UNIX_EPOCH,
            ..Event::default()
        }
    }

    #[test]
    fn validates_channels_and_defaults() {
        let cases = [
            (
                Channel {
                    name: "t".into(),
                    kind: KIND_TELEGRAM.into(),
                    secret: "x".into(),
                    ..Channel::default()
                },
                false,
            ),
            (
                Channel {
                    name: "w".into(),
                    kind: KIND_WECOM.into(),
                    url: "ftp://x".into(),
                    ..Channel::default()
                },
                false,
            ),
            (
                Channel {
                    name: "w".into(),
                    kind: KIND_WECOM.into(),
                    url: "https://qyapi.weixin.qq.com/x".into(),
                    ..Channel::default()
                },
                true,
            ),
            (
                Channel {
                    name: "s".into(),
                    kind: KIND_SMTP.into(),
                    host: "smtp.x.com".into(),
                    target: "a@b.c".into(),
                    user: "u".into(),
                    ..Channel::default()
                },
                true,
            ),
            (
                Channel {
                    name: "u".into(),
                    kind: "sms".into(),
                    ..Channel::default()
                },
                false,
            ),
        ];
        for (mut item, ok) in cases {
            assert_eq!(item.validate().is_ok(), ok, "{:?}", item);
        }
        let mut smtp = Channel {
            name: "s".into(),
            kind: KIND_SMTP.into(),
            host: "h".into(),
            target: "a@b.c".into(),
            user: "u".into(),
            ..Channel::default()
        };
        smtp.validate().unwrap();
        assert_eq!(smtp.port, 587);
        assert_eq!(smtp.security, SECURITY_STARTTLS);
        smtp.security = SECURITY_TLS.into();
        smtp.port = 0;
        smtp.validate().unwrap();
        assert_eq!(smtp.port, 465);
    }

    #[test]
    fn validates_rules_and_patterns() {
        let matched = Rule {
            enable: true,
            events: vec!["ddns.*".into()],
            min_level: LEVEL_WARN.into(),
            ..Rule::default()
        };
        let mut info = event();
        info.level = LEVEL_INFO.into();
        assert!(!rule_matches(&matched, &info));
        let mut failed = event();
        failed.typ = "ddns.failed".into();
        failed.level = LEVEL_ERROR.into();
        assert!(rule_matches(&matched, &failed));
        let mut blocked = event();
        blocked.typ = "waf.blocked".into();
        blocked.level = LEVEL_ERROR.into();
        assert!(!rule_matches(&matched, &blocked));
        let all = Rule {
            enable: true,
            events: vec!["*".into()],
            ..Rule::default()
        };
        assert!(rule_matches(&all, &info));
        assert!(path_match("ddns.*", "ddns.changed").unwrap());
        assert!(!path_match("ddns.*", "ddns/a").unwrap());
        assert!(path_match("ddns.?hanged", "ddns.changed").unwrap());
        assert!(path_match("[a-c]bc", "abc").unwrap());
        assert!(path_match("[^a]bc", "xbc").unwrap());
        assert!(path_match("[", "x").is_err());

        let mut rule = Rule {
            name: "r".into(),
            events: vec!["*".into()],
            channels: vec!["c".into()],
            ..Rule::default()
        };
        rule.validate().unwrap();
        assert_eq!(rule.min_level, LEVEL_INFO);
    }

    #[test]
    fn plan_applies_silence_and_dedup() {
        let channels = vec![channel("a", true), channel("b", false)];
        let rules = vec![rule("r1", 60, &["a", "b"]), rule("r2", 0, &["a"])];
        let mut settings = Settings {
            proxy: "http://10.0.0.1:3128".into(),
            ..Settings::default()
        };
        settings.validate().unwrap();
        let mut last_sent = BTreeMap::new();
        let base = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mut item = event();
        item.time = base;

        let got = plan(&rules, &channels, &settings, &mut last_sent, base, &item);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].channel.key, "a");
        assert_eq!(got[0].channel.proxy, settings.proxy);
        assert_eq!(channels[0].proxy, "");

        let got = plan(
            &rules,
            &channels,
            &settings,
            &mut last_sent,
            base + Duration::from_secs(10),
            &item,
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].rule, "r2");

        let got = plan(
            &rules,
            &channels,
            &settings,
            &mut last_sent,
            base + Duration::from_secs(61),
            &item,
        );
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].rule, "r1");
    }

    #[test]
    fn settings_and_proxy_validate_like_go() {
        let mut settings = Settings {
            proxy: " Direct ".into(),
            retries: None,
            backfill_hours: None,
        };
        settings.validate().unwrap();
        assert_eq!(settings.proxy, "");
        assert_eq!(settings.retries(), DEFAULT_RETRIES);
        assert_eq!(settings.backfill(), Duration::from_secs(24 * 3600));
        assert_eq!(retry_delay(1), Duration::from_secs(10));
        assert_eq!(retry_delay(2), Duration::from_secs(30));
        assert_eq!(retry_delay(99), Duration::from_secs(60));
        for proxy in ["127.0.0.1:7890", "ftp://x", "http://h/path"] {
            assert!(validate_proxy(proxy).is_err(), "{} 应被拒绝", proxy);
        }
        let mut bad = Settings {
            retries: Some(MAX_RETRIES + 1),
            ..Settings::default()
        };
        assert!(bad.validate().is_err());
        bad.retries = Some(0);
        bad.backfill_hours = Some(MAX_BACKFILL_HOURS + 1);
        assert!(bad.validate().is_err());
    }

    #[test]
    fn bark_cipher_and_channel_defaults_validate() {
        assert!(validate_bark_cipher("", "").is_ok());
        assert!(validate_bark_cipher("", "0123456789abcdef").is_err());
        assert!(validate_bark_cipher(BARK_CIPHER_CBC, "0123456789abcdef").is_ok());
        assert!(validate_bark_cipher(BARK_CIPHER_GCM, &"x".repeat(32)).is_ok());
        assert!(validate_bark_cipher("cbc", "0123456789abcdef").is_err());
        assert!(validate_bark_cipher(BARK_CIPHER_ECB, "short").is_err());
        let mut bark = Channel {
            name: "b".into(),
            kind: KIND_BARK.into(),
            secret: "dev".into(),
            cipher_mode: " gcm ".into(),
            cipher_key: "0123456789abcdef".into(),
            ..Channel::default()
        };
        bark.validate().unwrap();
        assert_eq!(bark.cipher_mode, BARK_CIPHER_GCM);
        let mut smtp = Channel {
            name: "s".into(),
            kind: KIND_SMTP.into(),
            host: "h".into(),
            target: "a@b.c".into(),
            user: "u".into(),
            cipher_mode: BARK_CIPHER_GCM.into(),
            cipher_key: "0123456789abcdef".into(),
            ..Channel::default()
        };
        smtp.validate().unwrap();
        assert!(smtp.cipher_mode.is_empty());
        assert!(smtp.cipher_key.is_empty());
    }

    #[test]
    fn merge_copy_and_view_keep_secrets() {
        let old = Channel {
            secret: "tk_secret".into(),
            cipher_mode: BARK_CIPHER_GCM.into(),
            cipher_key: "ck_secret".into(),
            ..Channel::default()
        };
        let mut updated = old.clone();
        updated.secret.clear();
        updated.cipher_mode = " gcm ".into();
        updated.cipher_key.clear();
        merge_channel(&old, &mut updated);
        assert_eq!(updated.secret, "tk_secret");
        assert_eq!(updated.cipher_mode, BARK_CIPHER_GCM);
        assert_eq!(updated.cipher_key, "ck_secret");

        let mut copied = Channel {
            secret: SECRET_MASK.into(),
            cipher_key: SECRET_MASK.into(),
            ..Channel::default()
        };
        copy_channel(&old, &mut copied);
        assert_eq!(copied.secret, "tk_secret");
        assert_eq!(copied.cipher_key, "ck_secret");
        let mut cleared = Channel::default();
        copy_channel(&old, &mut cleared);
        assert!(cleared.secret.is_empty());

        let view = channel_view(&old);
        assert!(view.has_secret);
        assert!(view.has_cipher_key);
        assert!(view.secret.is_empty());
        assert!(view.cipher_key.is_empty());
    }

    #[test]
    fn redacts_known_secret_literals() {
        let channel = Channel {
            secret: "AA Hsecret".into(),
            cipher_key: "cipher-key".into(),
            ..Channel::default()
        };
        let message = "Get http://x/AA%20Hsecret?k=AA+Hsecret cipher-key";
        let redacted = redact_secret_err(&channel, Some(message)).unwrap();
        assert!(!redacted.contains("AA"));
        assert!(!redacted.contains("cipher-key"));
        assert!(redacted.contains("***"));
        assert_eq!(
            redact_secret_err(&Channel::default(), Some("plain")),
            Some("plain".to_string())
        );
    }

    #[test]
    fn builds_message_and_vars() {
        let tr = |value: &str| value.to_string();
        let event = Event {
            typ: "login.success".into(),
            source: "管理后台".into(),
            level: LEVEL_INFO.into(),
            title: "登录成功".into(),
            message: "管理员登录".into(),
            time: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            ..Event::default()
        };
        let message = new_message(&event, "fnOS-B760", tr, |value| value.to_string());
        assert!(message.title.starts_with("[Gately · fnOS-B760] "));
        assert!(message.text.contains("fnOS-B760"));
        assert!(message.text.contains("来源：管理后台"));
        assert!(message.text.contains("级别：信息"));
        let vars = message_vars(&message);
        assert_eq!(vars.get("server").map(String::as_str), Some("fnOS-B760"));
        assert_eq!(vars.get("type").map(String::as_str), Some("login.success"));
        assert!(vars.contains_key("time"));

        let template = "{\"t\":\"{type}\",\"m\":\"{message}\"}";
        assert_eq!(
            render(template, &vars),
            "{\"t\":\"login.success\",\"m\":\"管理员登录\"}"
        );
    }

    #[test]
    fn pushplus_and_mail_helpers_match_go() {
        assert_eq!(
            pushplus_content("GET a.test/<img src=x onerror=alert(1)>&\""),
            "GET a.test/&lt;img src=x onerror=alert(1)&gt;&amp;&#34;"
        );
        assert_eq!(pushplus_content("line1\nline2"), "line1<br/>line2");
        assert_eq!(header_from("", "a@b.com"), "a@b.com");
        assert_eq!(header_from("Gately", "a@b.com"), "\"Gately\" <a@b.com>");
        assert_eq!(
            header_from("Gately", "Old <a@b.com>"),
            "\"Gately\" <a@b.com>"
        );
        assert_eq!(
            header_from("Gately\r\nBcc: x@y.com", "a@b.com"),
            "\"GatelyBcc: x@y.com\" <a@b.com>"
        );
        assert!(header_from("网关通知", "a@b.com").starts_with("=?utf-8?"));
        let mime = build_mime(
            &header_from("G\r\nX: y", "a@b.com"),
            &["c@d.com".to_string()],
            "s",
            "t",
        );
        assert!(!mime.contains("\r\nX: y"));
        assert_eq!(truncate("abcdef", 3), "ab…");
        assert_eq!(shorten("a  b\nc"), "a b c");
        assert_eq!(level_priority(LEVEL_ERROR), 5);
        assert_eq!(pushover_priority(LEVEL_WARN), 0);
    }
}
