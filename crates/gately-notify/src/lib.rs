//! Go 版 `internal/modules/notify` 的 DTO、事件投递运行时与 HTTP 路由。
//!
//! 配置持久化到 `notify.json`，补推队列持久化到 `notify/pending.json`；投递记录
//! 与静默去重表只保存在内存。渠道发送支持 webhook/HTTP 渠道、SMTP 与 Bark 加密。

use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, AesGcm};
use base64::Engine;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockEncryptMut, KeyIvInit as CbcKeyIvInit};
use cbc::Encryptor as CbcEncryptor;
use cipher::KeyInit as CipherKeyInit;
use ecb::Encryptor as EcbEncryptor;
use gately_config::Store;
use gately_events::{self, Notice};
use gately_i18n::{tr, tr_exact};
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, Module as ModuleTrait, ModuleError, Request as HttpRequest, Response, Route, Runtime,
};
use hmac::{Hmac, Mac};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

type Aes192Gcm = AesGcm<Aes192, U12>;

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Event {
    #[serde(rename = "type")]
    pub typ: String,
    pub source: String,
    pub level: String,
    pub title: String,
    pub message: String,
    pub fields: BTreeMap<String, String>,
    #[serde(with = "system_time_serde")]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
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
    port: Option<u16>,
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

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let month = month as i64;
    let mp = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_rfc3339(value: &str) -> Option<SystemTime> {
    let value = value.strip_suffix('Z').unwrap_or(value);
    let (date, time) = value.split_once('T')?;
    let mut date = date.split('-');
    let year = date.next()?.parse::<i64>().ok()?;
    let month = date.next()?.parse::<u32>().ok()?;
    let day = date.next()?.parse::<u32>().ok()?;
    let mut time = time.split(':');
    let hour = time.next()?.parse::<u64>().ok()?;
    let minute = time.next()?.parse::<u64>().ok()?;
    let second = time.next()?.split('.').next()?.parse::<u64>().ok()?;
    let seconds = days_from_civil(year, month, day) * 86_400
        + hour as i64 * 3600
        + minute as i64 * 60
        + second as i64;
    Some(UNIX_EPOCH + Duration::from_secs(seconds.max(0) as u64))
}

mod system_time_serde {
    use super::{format_rfc3339, parse_rfc3339};
    use serde::{Deserialize, Deserializer, Serializer};
    use std::time::SystemTime;

    pub fn serialize<S>(time: &SystemTime, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&format_rfc3339(*time))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<SystemTime, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        parse_rfc3339(&value).ok_or_else(|| serde::de::Error::custom("无效的时间格式"))
    }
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Record {
    pub time: String,
    #[serde(rename = "type")]
    pub typ: String,
    pub title: String,
    pub rule: String,
    pub channel: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "is_zero_i32")]
    pub attempts: i32,
    #[serde(skip_serializing_if = "is_false")]
    pub queued: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub backfill: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PendingItem {
    pub id: String,
    pub channel: String,
    pub channel_name: String,
    pub rule: String,
    pub event: Event,
    pub title: String,
    pub text: String,
    pub server: String,
    #[serde(with = "system_time_serde")]
    pub queued: SystemTime,
    pub attempts: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

impl Default for PendingItem {
    fn default() -> Self {
        Self {
            id: String::new(),
            channel: String::new(),
            channel_name: String::new(),
            rule: String::new(),
            event: Event::default(),
            title: String::new(),
            text: String::new(),
            server: String::new(),
            queued: UNIX_EPOCH,
            attempts: 0,
            error: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingView {
    pub id: String,
    pub channel: String,
    pub rule: String,
    #[serde(rename = "type")]
    pub typ: String,
    pub title: String,
    pub queued: String,
    pub attempts: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_try: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct FileConfig {
    settings: Settings,
    channels: Vec<Channel>,
    rules: Vec<Rule>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_i32(value: &i32) -> bool {
    *value == 0
}

impl Serialize for ChannelView {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut value = serde_json::to_value(&self.channel).map_err(serde::ser::Error::custom)?;
        value["secret"] = json!(if self.has_secret { SECRET_MASK } else { "" });
        if self.has_cipher_key {
            value["cipherKey"] = json!(SECRET_MASK);
            value["hasCipherKey"] = json!(true);
        } else {
            value
                .as_object_mut()
                .expect("channel should serialize to object")
                .remove("cipherKey");
        }
        value["hasSecret"] = json!(self.has_secret);
        value.serialize(serializer)
    }
}

struct ModuleState {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    settings: Settings,
    channels: Vec<Channel>,
    rules: Vec<Rule>,
    history: Vec<Record>,
    last_sent: BTreeMap<String, SystemTime>,
    pending: Vec<PendingItem>,
    pending_next: HashMap<String, SystemTime>,
    pending_wait: HashMap<String, Duration>,
    seq: u64,
    cancel: Arc<AtomicBool>,
    wake: Arc<AtomicBool>,
    backfill_thread: Option<thread::JoinHandle<()>>,
    delivery_threads: Vec<thread::JoinHandle<()>>,
    started: bool,
    stopped: bool,
}

impl Default for ModuleState {
    fn default() -> Self {
        Self {
            store: None,
            logs: None,
            settings: Settings::default(),
            channels: Vec::new(),
            rules: Vec::new(),
            history: Vec::new(),
            last_sent: BTreeMap::new(),
            pending: Vec::new(),
            pending_next: HashMap::new(),
            pending_wait: HashMap::new(),
            seq: 0,
            cancel: Arc::new(AtomicBool::new(false)),
            wake: Arc::new(AtomicBool::new(false)),
            backfill_thread: None,
            delivery_threads: Vec::new(),
            started: false,
            stopped: false,
        }
    }
}

trait CrudItem: Clone + Serialize + DeserializeOwned {
    fn key(&self) -> &str;
    fn set_key(&mut self, key: String);
    fn enabled(&self) -> bool;
    fn set_enabled(&mut self, enabled: bool);
    fn set_group(&mut self, group: String);
    fn validate(&mut self) -> Result<(), NotifyError>;
    fn view(state: &ModuleState, item: &Self) -> Value;
    fn items(state: &ModuleState) -> &Vec<Self>;
    fn items_mut(state: &mut ModuleState) -> &mut Vec<Self>;
    fn merge(old: &Self, updated: &mut Self) {
        let _ = (old, updated);
    }
    fn copy(source: &Self, target: &mut Self) {
        let _ = (source, target);
    }
}

impl CrudItem for Channel {
    fn key(&self) -> &str {
        &self.key
    }
    fn set_key(&mut self, key: String) {
        self.key = key;
    }
    fn enabled(&self) -> bool {
        self.enable
    }
    fn set_enabled(&mut self, enabled: bool) {
        self.enable = enabled;
    }
    fn set_group(&mut self, group: String) {
        self.group = group;
    }
    fn validate(&mut self) -> Result<(), NotifyError> {
        Channel::validate(self)
    }
    fn view(_state: &ModuleState, item: &Self) -> Value {
        serde_json::to_value(channel_view(item)).unwrap_or(Value::Null)
    }
    fn items(state: &ModuleState) -> &Vec<Self> {
        &state.channels
    }
    fn items_mut(state: &mut ModuleState) -> &mut Vec<Self> {
        &mut state.channels
    }
    fn merge(old: &Self, updated: &mut Self) {
        merge_channel(old, updated);
    }
    fn copy(source: &Self, target: &mut Self) {
        copy_channel(source, target);
    }
}

impl CrudItem for Rule {
    fn key(&self) -> &str {
        &self.key
    }
    fn set_key(&mut self, key: String) {
        self.key = key;
    }
    fn enabled(&self) -> bool {
        self.enable
    }
    fn set_enabled(&mut self, enabled: bool) {
        self.enable = enabled;
    }
    fn set_group(&mut self, group: String) {
        self.group = group;
    }
    fn validate(&mut self) -> Result<(), NotifyError> {
        Rule::validate(self)
    }
    fn view(_state: &ModuleState, item: &Self) -> Value {
        serde_json::to_value(item).unwrap_or(Value::Null)
    }
    fn items(state: &ModuleState) -> &Vec<Self> {
        &state.rules
    }
    fn items_mut(state: &mut ModuleState) -> &mut Vec<Self> {
        &mut state.rules
    }
}

fn crud_keys(keys: &[String]) -> Result<Vec<String>, String> {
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

fn crud_list<T: CrudItem>(state: &ModuleState) -> Response {
    let items = T::items(state)
        .iter()
        .map(|item| T::view(state, item))
        .collect::<Vec<_>>();
    json_response(Value::Array(items))
}

fn crud_create<T: CrudItem>(state: &mut ModuleState, request: &HttpRequest) -> Response {
    let mut item: T = match parse_body(request) {
        Ok(item) => item,
        Err(response) => return response,
    };
    item.set_key(String::new());
    if let Err(error) = item.validate() {
        return json_error(400, error.0);
    }
    let key = Module::new_key(state);
    item.set_key(key.clone());
    T::items_mut(state).push(item);
    if let Err(error) = Module::save_locked(state) {
        T::items_mut(state).pop();
        return json_error(500, format!("保存失败: {error}"));
    }
    let view = T::items(state)
        .iter()
        .find(|item| item.key() == key)
        .map(|item| T::view(state, item))
        .unwrap_or(Value::Null);
    json_response(view)
}

fn crud_copy<T: CrudItem>(
    state: &mut ModuleState,
    request: &HttpRequest,
    source_key: &str,
) -> Response {
    let mut item: T = match parse_body(request) {
        Ok(item) => item,
        Err(response) => return response,
    };
    let Some(position) = T::items(state)
        .iter()
        .position(|item| item.key() == source_key)
    else {
        return json_error(404, "条目不存在");
    };
    let source = T::items(state)[position].clone();
    T::copy(&source, &mut item);
    item.set_key(String::new());
    if let Err(error) = item.validate() {
        return json_error(400, error.0);
    }
    let key = Module::new_key(state);
    item.set_key(key.clone());
    T::items_mut(state).insert(position + 1, item);
    if let Err(error) = Module::save_locked(state) {
        T::items_mut(state).remove(position + 1);
        return json_error(500, format!("保存失败: {error}"));
    }
    let view = T::items(state)
        .iter()
        .find(|item| item.key() == key)
        .map(|item| T::view(state, item))
        .unwrap_or(Value::Null);
    json_response(view)
}

fn crud_update<T: CrudItem>(state: &mut ModuleState, request: &HttpRequest, key: &str) -> Response {
    let mut item: T = match parse_body(request) {
        Ok(item) => item,
        Err(response) => return response,
    };
    let Some(position) = T::items(state).iter().position(|item| item.key() == key) else {
        return json_error(404, "条目不存在");
    };
    let old = T::items(state)[position].clone();
    T::merge(&old, &mut item);
    item.set_key(key.to_string());
    if let Err(error) = item.validate() {
        return json_error(400, error.0);
    }
    T::items_mut(state)[position] = item;
    if let Err(error) = Module::save_locked(state) {
        T::items_mut(state)[position] = old;
        return json_error(500, format!("保存失败: {error}"));
    }
    let view = T::view(state, &T::items(state)[position]);
    json_response(view)
}

fn crud_remove<T: CrudItem>(state: &mut ModuleState, key: &str) -> Response {
    let Some(position) = T::items(state).iter().position(|item| item.key() == key) else {
        return json_error(404, "条目不存在");
    };
    let old = T::items(state).clone();
    T::items_mut(state).remove(position);
    if let Err(error) = Module::save_locked(state) {
        *T::items_mut(state) = old;
        return json_error(500, format!("保存失败: {error}"));
    }
    json_response(json!({"ok": true}))
}

fn crud_enable<T: CrudItem>(state: &mut ModuleState, request: &HttpRequest, key: &str) -> Response {
    #[derive(Deserialize)]
    struct Body {
        #[serde(default)]
        enable: bool,
    }
    let body: Body = match parse_body(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let Some(position) = T::items(state).iter().position(|item| item.key() == key) else {
        return json_error(404, "条目不存在");
    };
    let previous = T::items(state)[position].enabled();
    T::items_mut(state)[position].set_enabled(body.enable);
    if let Err(error) = Module::save_locked(state) {
        T::items_mut(state)[position].set_enabled(previous);
        return json_error(500, format!("保存失败: {error}"));
    }
    json_response(json!({"ok": true}))
}

fn crud_order<T: CrudItem>(state: &mut ModuleState, request: &HttpRequest) -> Response {
    #[derive(Deserialize)]
    struct Body {
        #[serde(default)]
        keys: Vec<String>,
    }
    let body: Body = match parse_body(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    if body.keys.len() != T::items(state).len() {
        return json_error(400, "排序列表与条目数量不一致");
    }
    let mut seen = HashSet::new();
    let mut reordered = Vec::with_capacity(body.keys.len());
    for key in &body.keys {
        let Some(item) = T::items(state).iter().find(|item| item.key() == key) else {
            return json_error(400, format!("排序列表包含未知或重复条目 {key}"));
        };
        if !seen.insert(key) {
            return json_error(400, format!("排序列表包含未知或重复条目 {key}"));
        }
        reordered.push(item.clone());
    }
    let old = T::items(state).clone();
    *T::items_mut(state) = reordered;
    if let Err(error) = Module::save_locked(state) {
        *T::items_mut(state) = old;
        return json_error(500, format!("保存失败: {error}"));
    }
    json_response(json!({"ok": true}))
}

fn crud_batch_enable<T: CrudItem>(state: &mut ModuleState, request: &HttpRequest) -> Response {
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
    let keys = match crud_keys(&body.keys) {
        Ok(keys) => keys,
        Err(error) => return json_error(400, error),
    };
    let mut positions = Vec::new();
    for key in &keys {
        let Some(position) = T::items(state).iter().position(|item| item.key() == key) else {
            return json_error(404, format!("条目 {key} 不存在"));
        };
        positions.push(position);
    }
    let mut changed = 0;
    for position in positions {
        if T::items(state)[position].enabled() != body.enable {
            T::items_mut(state)[position].set_enabled(body.enable);
            changed += 1;
        }
    }
    let old = T::items(state).clone();
    if changed > 0 {
        if let Err(error) = Module::save_locked(state) {
            *T::items_mut(state) = old;
            return json_error(500, format!("保存失败: {error}"));
        }
    }
    json_response(json!({"changed": changed}))
}

fn crud_batch_delete<T: CrudItem>(state: &mut ModuleState, request: &HttpRequest) -> Response {
    #[derive(Deserialize)]
    struct Body {
        #[serde(default)]
        keys: Vec<String>,
    }
    let body: Body = match parse_body(request) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let keys = match crud_keys(&body.keys) {
        Ok(keys) => keys,
        Err(error) => return json_error(400, error),
    };
    let drop: HashSet<&String> = keys.iter().collect();
    for key in &keys {
        if !T::items(state).iter().any(|item| item.key() == key) {
            return json_error(404, format!("条目 {key} 不存在"));
        }
    }
    let old = T::items(state).clone();
    T::items_mut(state).retain(|item| !drop.contains(&item.key().to_string()));
    if let Err(error) = Module::save_locked(state) {
        *T::items_mut(state) = old;
        return json_error(500, format!("保存失败: {error}"));
    }
    json_response(json!({"deleted": keys.len()}))
}

fn crud_group<T: CrudItem>(state: &mut ModuleState, request: &HttpRequest) -> Response {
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
    let keys = match crud_keys(&body.keys) {
        Ok(keys) => keys,
        Err(error) => return json_error(400, error),
    };
    let mut group = body.group;
    if let Err(error) = normalize_group(&mut group) {
        return json_error(400, error.0);
    }
    let mut positions = Vec::new();
    for key in &keys {
        let Some(position) = T::items(state).iter().position(|item| item.key() == key) else {
            return json_error(404, format!("条目 {key} 不存在"));
        };
        positions.push(position);
    }
    let old = T::items(state).clone();
    for position in positions {
        T::items_mut(state)[position].set_group(group.clone());
    }
    if let Err(error) = Module::save_locked(state) {
        *T::items_mut(state) = old;
        return json_error(500, format!("保存失败: {error}"));
    }
    json_response(json!({"ok": true}))
}

/// 事件通知模块；配置、规则、渠道与补推队列在内存中缓存并持久化。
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

    fn new_key(state: &mut ModuleState) -> String {
        state.seq = state.seq.wrapping_add(1);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        format!("{:012x}", stamp ^ state.seq)
    }

    fn save_locked(state: &ModuleState) -> Result<(), String> {
        let store = state
            .store
            .as_ref()
            .ok_or_else(|| "配置存储未初始化".to_string())?;
        let config = FileConfig {
            settings: state.settings.clone(),
            channels: state.channels.clone(),
            rules: state.rules.clone(),
        };
        let text = format!(
            "{}\n",
            serde_json::to_string_pretty(&config).map_err(|error| error.to_string())?
        );
        store
            .save_raw(ID, text.as_bytes())
            .map_err(|error| error.to_string())
    }

    fn pending_path(state: &ModuleState) -> Option<PathBuf> {
        state
            .store
            .as_ref()
            .map(|store| store.dir().join(ID).join("pending.json"))
    }

    fn save_pending_locked(state: &ModuleState) -> Result<(), String> {
        let Some(path) = Self::pending_path(state) else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        if state.pending.is_empty() {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.to_string()),
            }
            return Ok(());
        }
        let bytes = serde_json::to_vec_pretty(&state.pending).map_err(|error| error.to_string())?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &bytes).map_err(|error| error.to_string())?;
        fs::rename(tmp, path).map_err(|error| error.to_string())
    }

    fn load_pending(state: &mut ModuleState) {
        let Some(path) = Self::pending_path(state) else {
            return;
        };
        let Ok(bytes) = fs::read(path) else {
            return;
        };
        if let Ok(pending) = serde_json::from_slice::<Vec<PendingItem>>(&bytes) {
            state.pending = pending;
        }
    }

    fn push_log(state: &ModuleState, level: &str, message: impl Into<String>) {
        if let Some(logs) = &state.logs {
            logs.push(level, ID, message);
        }
    }

    fn push_record_locked(state: &mut ModuleState, record: Record) {
        state.history.insert(0, record);
        if state.history.len() > HISTORY_SIZE {
            state.history.truncate(HISTORY_SIZE);
        }
    }

    fn send_once(channel: &Channel, message: &Message, settings: &Settings) -> Result<(), String> {
        let proxy = effective_proxy(channel, settings);
        let text = message.text.clone();
        let content = format!("{}\n{}", message.title, text);
        match channel.kind.as_str() {
            KIND_WEBHOOK => {
                let mut config = channel.webhook.clone();
                config.enable = true;
                config.proxy = proxy;
                Self::webhook_send(&config, &message_vars(message)).map(|_| ())
            }
            KIND_TELEGRAM => {
                let url = format!(
                    "https://api.telegram.org/bot{}/sendMessage",
                    path_escape(&channel.secret)
                );
                let body = json!({"chat_id": channel.target, "text": content});
                Self::post_json(&url, &[], body, &proxy).map(|_| ())
            }
            KIND_BARK => {
                let url = format!("https://api.day.app/{}", path_escape(&channel.secret));
                let body = Self::bark_payload(channel, message)?;
                let value = Self::post_json(
                    &url,
                    &[],
                    serde_json::from_str(&body).unwrap_or(json!({})),
                    &proxy,
                )?;
                Self::expect_code(&value, "code", 200)
            }
            KIND_WECOM => {
                let body = json!({"msgtype": "text", "text": {"content": content}});
                let value = Self::post_json(channel.url.trim(), &[], body, &proxy)?;
                Self::expect_code(&value, "errcode", 0)
            }
            KIND_DINGTALK => {
                let mut url = channel.url.trim().to_string();
                if !channel.secret.is_empty() {
                    let timestamp = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis()
                        .to_string();
                    let sign = Self::hmac_sign(&channel.secret, &timestamp);
                    let separator = if url.contains('?') { '&' } else { '?' };
                    url.push_str(&format!(
                        "{separator}timestamp={}&sign={}",
                        query_escape(&timestamp),
                        query_escape(&sign)
                    ));
                }
                let body = json!({"msgtype": "text", "text": {"content": content}});
                let value = Self::post_json(&url, &[], body, &proxy)?;
                Self::expect_code(&value, "errcode", 0)
            }
            KIND_FEISHU => {
                let timestamp = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs()
                    .to_string();
                let sign = if channel.secret.is_empty() {
                    String::new()
                } else {
                    Self::hmac_sign(&channel.secret, &format!("{timestamp}\n{}", channel.secret))
                };
                let body = json!({
                    "msg_type": "text",
                    "content": {"text": content},
                    "timestamp": timestamp,
                    "sign": sign,
                });
                let value = Self::post_json(channel.url.trim(), &[], body, &proxy)?;
                Self::expect_code(&value, "code", 0)
            }
            KIND_NTFY => {
                let url = format!("https://ntfy.sh/{}", path_escape(&channel.target));
                let headers = vec![
                    format!("Title: {}", message.title),
                    format!("Priority: {}", level_priority(&message.event.level)),
                    format!("Authorization: Bearer {}", channel.secret),
                ];
                Self::http_send(
                    "POST",
                    &url,
                    &headers,
                    &text,
                    Duration::from_secs(20),
                    &proxy,
                    false,
                )
                .map(|_| ())
            }
            KIND_GOTIFY => {
                let url = format!("{}/message", channel.url.trim_end_matches('/'));
                let headers = vec![format!("X-Gotify-Key: {}", channel.secret)];
                let body = json!({
                    "title": message.title,
                    "message": text,
                    "priority": level_priority(&message.event.level) * 2 - 2,
                });
                Self::post_json(&url, &headers, body, &proxy).map(|_| ())
            }
            KIND_PUSHOVER => {
                let priority = pushover_priority(&message.event.level);
                let body = format!(
                    "token={}&user={}&title={}&message={}&priority={}",
                    query_escape(&channel.secret),
                    query_escape(&channel.target),
                    query_escape(&message.title),
                    query_escape(&truncate(&text, 1024)),
                    priority
                );
                let headers = vec!["Content-Type: application/x-www-form-urlencoded".to_string()];
                Self::http_send(
                    "POST",
                    "https://api.pushover.net/1/messages.json",
                    &headers,
                    &body,
                    Duration::from_secs(20),
                    &proxy,
                    false,
                )
                .map(|_| ())
            }
            KIND_DISCORD => {
                let body = json!({"content": truncate(&content, 2000)});
                Self::post_json(channel.url.trim(), &[], body, &proxy).map(|_| ())
            }
            KIND_SLACK => {
                let body = json!({"text": content});
                Self::post_json(channel.url.trim(), &[], body, &proxy).map(|_| ())
            }
            KIND_SERVERCHAN => {
                let url = format!(
                    "https://sctapi.ftqq.com/{}.send",
                    path_escape(&channel.secret)
                );
                let body = format!(
                    "title={}&desp={}",
                    query_escape(&message.title),
                    query_escape(&text)
                );
                let headers = vec!["Content-Type: application/x-www-form-urlencoded".to_string()];
                let (_, response) = Self::http_send(
                    "POST",
                    &url,
                    &headers,
                    &body,
                    Duration::from_secs(20),
                    &proxy,
                    false,
                )?;
                let value = serde_json::from_str(&response).unwrap_or(Value::Null);
                Self::expect_code(&value, "code", 0)
            }
            KIND_PUSHPLUS => {
                let body = json!({
                    "token": channel.secret,
                    "title": message.title,
                    "content": pushplus_content(&text),
                    "template": "html",
                });
                let value = Self::post_json("https://www.pushplus.plus/send", &[], body, &proxy)?;
                Self::expect_code(&value, "code", 200)
            }
            KIND_SMTP => Self::smtp_send(channel, message),
            other => Err(format!("不支持的渠道类型 {other:?}")),
        }
    }

    fn webhook_send(
        config: &WebhookConfig,
        vars: &BTreeMap<String, String>,
    ) -> Result<(u16, String), String> {
        let method = if config.method.trim().is_empty() {
            "POST".to_string()
        } else {
            config.method.trim().to_ascii_uppercase()
        };
        let url = render(config.url.trim(), vars);
        let body = render(&config.body, vars);
        let headers = config
            .headers
            .iter()
            .map(|header| render(header, vars))
            .collect::<Vec<_>>();
        let timeout = Duration::from_secs(config.timeout.clamp(1, 300).max(20) as u64);
        let (status, response) = Self::http_send(
            &method,
            &url,
            &headers,
            &body,
            timeout,
            &config.proxy,
            config.insecure_skip_verify,
        )?;
        if !(200..300).contains(&status) {
            return Err(format!("HTTP {status}: {}", shorten_with(&response, 200)));
        }
        if !config.success_content.is_empty()
            && !config
                .success_content
                .iter()
                .any(|needle| response.contains(needle))
        {
            return Err(format!(
                "响应中未包含成功标识: {}",
                shorten_with(&response, 200)
            ));
        }
        Ok((status, response))
    }

    #[allow(clippy::too_many_arguments)]
    fn http_send(
        method: &str,
        url: &str,
        headers: &[String],
        body: &str,
        timeout: Duration,
        proxy: &str,
        insecure: bool,
    ) -> Result<(u16, String), String> {
        let parts = parse_url(url).ok_or_else(|| "地址无效".to_string())?;
        if parts.scheme == "https" || (!proxy.is_empty() && proxy != "direct" && proxy != "update")
        {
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
        let port = parts.port.unwrap_or(80);
        let address = (parts.hostname.as_str(), port)
            .to_socket_addrs()
            .map_err(|error| error.to_string())?
            .next()
            .ok_or_else(|| "地址没有解析结果".to_string())?;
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

    fn post_json(url: &str, headers: &[String], body: Value, proxy: &str) -> Result<Value, String> {
        let mut all = vec!["Content-Type: application/json".to_string()];
        all.extend_from_slice(headers);
        let (status, response) = Self::http_send(
            "POST",
            url,
            &all,
            &body.to_string(),
            Duration::from_secs(20),
            proxy,
            false,
        )?;
        if !(200..300).contains(&status) {
            return Err(format!("HTTP {status}: {}", shorten_with(&response, 200)));
        }
        Ok(serde_json::from_str(&response).unwrap_or(Value::Null))
    }

    fn expect_code(value: &Value, field: &str, expected: i64) -> Result<(), String> {
        let Some(code) = value.get(field).and_then(|value| match value {
            Value::Number(number) => number.as_i64(),
            Value::String(text) => text.parse::<i64>().ok(),
            _ => None,
        }) else {
            return Ok(());
        };
        if code == expected {
            Ok(())
        } else {
            Err(format!("{field} 为 {code}"))
        }
    }

    fn hmac_sign(secret: &str, payload: &str) -> String {
        type HmacSha256 = Hmac<Sha256>;
        let Ok(mut mac) = <HmacSha256 as hmac::Mac>::new_from_slice(secret.as_bytes()) else {
            return String::new();
        };
        mac.update(payload.as_bytes());
        base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
    }

    fn bark_iv(length: usize, salt: u64) -> String {
        let mut value = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64
            ^ salt;
        let alphabet = BARK_IV_ALPHABET.as_bytes();
        let mut out = String::new();
        for _ in 0..length {
            out.push(alphabet[(value % alphabet.len() as u64) as usize] as char);
            value = value / alphabet.len() as u64 + salt + 1;
        }
        out
    }

    fn bark_payload(channel: &Channel, message: &Message) -> Result<String, String> {
        let plain = json!({
            "title": message.title,
            "body": message.text,
            "group": "Gately",
        })
        .to_string();
        if channel.cipher_mode.trim().is_empty() {
            return Ok(plain);
        }
        let mode = channel.cipher_mode.trim().to_ascii_uppercase();
        let key = channel.cipher_key.as_bytes();
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err("Bark 密钥长度无效".to_string());
        }
        let iv = match mode.as_str() {
            BARK_CIPHER_ECB => String::new(),
            BARK_CIPHER_GCM => Self::bark_iv(12, 7),
            BARK_CIPHER_CBC => Self::bark_iv(16, 11),
            other => return Err(format!("不支持的 Bark 加密模式 {other}")),
        };
        let cipher = Self::encrypt_aes(plain.as_bytes(), key, &mode, &iv)?;
        let mut value = json!({
            "ciphertext": base64::engine::general_purpose::STANDARD.encode(cipher),
        });
        if !iv.is_empty() {
            value["iv"] = json!(iv);
        }
        Ok(value.to_string())
    }

    fn encrypt_aes(plain: &[u8], key: &[u8], mode: &str, iv: &str) -> Result<Vec<u8>, String> {
        if mode == BARK_CIPHER_GCM {
            let nonce = aes_gcm::Nonce::<_>::from_slice(iv.as_bytes());
            let encrypted = match key.len() {
                16 => <Aes128Gcm as KeyInit>::new_from_slice(key)
                    .map_err(|error| error.to_string())?
                    .encrypt(nonce, plain),
                24 => <Aes192Gcm as KeyInit>::new_from_slice(key)
                    .map_err(|error| error.to_string())?
                    .encrypt(nonce, plain),
                _ => <Aes256Gcm as KeyInit>::new_from_slice(key)
                    .map_err(|error| error.to_string())?
                    .encrypt(nonce, plain),
            }
            .map_err(|_| "Bark GCM 加密失败".to_string())?;
            return Ok(encrypted);
        }
        match (mode, key.len()) {
            (BARK_CIPHER_ECB, 16) => {
                Ok(<EcbEncryptor<Aes128> as CipherKeyInit>::new_from_slice(key)
                    .map_err(|error| error.to_string())?
                    .encrypt_padded_vec_mut::<Pkcs7>(plain))
            }
            (BARK_CIPHER_ECB, 24) => {
                Ok(<EcbEncryptor<Aes192> as CipherKeyInit>::new_from_slice(key)
                    .map_err(|error| error.to_string())?
                    .encrypt_padded_vec_mut::<Pkcs7>(plain))
            }
            (BARK_CIPHER_ECB, 32) => {
                Ok(<EcbEncryptor<Aes256> as CipherKeyInit>::new_from_slice(key)
                    .map_err(|error| error.to_string())?
                    .encrypt_padded_vec_mut::<Pkcs7>(plain))
            }
            (BARK_CIPHER_CBC, 16) => Ok(<CbcEncryptor<Aes128> as CbcKeyIvInit>::new(
                key.into(),
                iv.as_bytes().into(),
            )
            .encrypt_padded_vec_mut::<Pkcs7>(plain)),
            (BARK_CIPHER_CBC, 24) => Ok(<CbcEncryptor<Aes192> as CbcKeyIvInit>::new(
                key.into(),
                iv.as_bytes().into(),
            )
            .encrypt_padded_vec_mut::<Pkcs7>(plain)),
            (BARK_CIPHER_CBC, 32) => Ok(<CbcEncryptor<Aes256> as CbcKeyIvInit>::new(
                key.into(),
                iv.as_bytes().into(),
            )
            .encrypt_padded_vec_mut::<Pkcs7>(plain)),
            _ => Err("Bark 加密配置无效".to_string()),
        }
    }

    fn smtp_send(channel: &Channel, message: &Message) -> Result<(), String> {
        let recipients = channel
            .target
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>();
        if recipients.is_empty() {
            return Err("收件人不能为空".to_string());
        }
        let from = if channel.from.is_empty() {
            channel.user.clone()
        } else {
            channel.from.clone()
        };
        let mime = build_mime(
            &header_from(&channel.from_name, &from),
            &recipients
                .iter()
                .map(|value| (*value).to_string())
                .collect::<Vec<_>>(),
            &message.title,
            &message.text,
        );
        let scheme = if channel.security == SECURITY_TLS {
            "smtps"
        } else {
            "smtp"
        };
        let url = format!("{}://{}:{}", scheme, channel.host, channel.port);
        let mut command = Command::new("curl");
        command
            .arg("-sS")
            .arg("--max-time")
            .arg("45")
            .arg("--mail-from")
            .arg(&from)
            .arg("--upload-file")
            .arg("-");
        for recipient in recipients {
            command.arg("--mail-rcpt").arg(recipient);
        }
        if channel.security == SECURITY_STARTTLS {
            command.arg("--starttls").arg("smtp");
        }
        if channel.insecure_skip_verify {
            command.arg("-k");
        }
        if !channel.user.is_empty() {
            command
                .arg("-u")
                .arg(format!("{}:{}", channel.user, channel.secret));
        }
        let mut child = command
            .arg(url)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|error| format!("SMTP 发送需要 curl: {error}"))?;
        if let Some(stdin) = child.stdin.as_mut() {
            stdin
                .write_all(mime.as_bytes())
                .map_err(|error| error.to_string())?;
        }
        let output = child
            .wait_with_output()
            .map_err(|error| error.to_string())?;
        if output.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
        }
    }

    fn handle_settings(&self, request: &HttpRequest) -> Response {
        if request.method == "GET" {
            let state = Self::lock(&self.state);
            return json_response(serde_json::to_value(&state.settings).unwrap_or(Value::Null));
        }
        let mut settings: Settings = match parse_body(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        if let Err(error) = settings.validate() {
            return json_error(400, error.0);
        }
        let mut state = Self::lock(&self.state);
        let old = state.settings.clone();
        state.settings = settings.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.settings = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(serde_json::to_value(&settings).unwrap_or(Value::Null))
    }

    fn handle_history(&self) -> Response {
        let state = Self::lock(&self.state);
        json_response(serde_json::to_value(&state.history).unwrap_or(Value::Null))
    }

    fn handle_event_types(&self) -> Response {
        let items = gately_events::notice_catalog()
            .into_iter()
            .map(|item| json!({"type": item.typ, "name": item.name, "level": item.level}))
            .collect::<Vec<_>>();
        json_response(Value::Array(items))
    }

    fn handle_pending(&self, clear: bool) -> Response {
        let mut state = Self::lock(&self.state);
        if clear {
            let count = state.pending.len();
            state.pending.clear();
            state.pending_next.clear();
            state.pending_wait.clear();
            if let Err(error) = Self::save_pending_locked(&state) {
                return json_error(500, format!("保存失败: {error}"));
            }
            return json_response(json!({"cleared": count}));
        }
        let views = state
            .pending
            .iter()
            .map(|item| PendingView {
                id: item.id.clone(),
                channel: item.channel_name.clone(),
                rule: item.rule.clone(),
                typ: item.event.typ.clone(),
                title: item.title.clone(),
                queued: format_rfc3339(item.queued),
                attempts: item.attempts,
                error: item.error.clone(),
                next_try: state
                    .pending_next
                    .get(&item.channel)
                    .copied()
                    .map(format_rfc3339),
            })
            .collect::<Vec<_>>();
        json_response(serde_json::to_value(views).unwrap_or(Value::Null))
    }

    fn handle_secrets(&self, key: &str) -> Response {
        let state = Self::lock(&self.state);
        let Some(channel) = state.channels.iter().find(|channel| channel.key == key) else {
            return json_error(404, "条目不存在");
        };
        json_response(json!({"secret": channel.secret, "cipherKey": channel.cipher_key}))
    }

    fn handle_channel_test(&self, key: &str) -> Response {
        let (channel, settings) = {
            let state = Self::lock(&self.state);
            let Some(channel) = state
                .channels
                .iter()
                .find(|channel| channel.key == key)
                .cloned()
            else {
                return json_error(404, "渠道不存在");
            };
            (channel, state.settings.clone())
        };
        let message = Message {
            event: Event {
                typ: "notify.test".to_string(),
                level: LEVEL_INFO.to_string(),
                title: "测试通知".to_string(),
                message: "这是一条测试通知".to_string(),
                time: SystemTime::now(),
                ..Event::default()
            },
            title: "[Gately] 测试通知".to_string(),
            text: "这是一条测试通知\n级别：信息".to_string(),
            server: Self::server_name(),
        };
        let error = match Self::send_once(&channel, &message, &settings) {
            Ok(()) => None,
            Err(error) => Some(redact_secret_err(&channel, Some(&error)).unwrap_or(error)),
        };
        let record = Record {
            time: format_rfc3339(SystemTime::now()),
            typ: message.event.typ.clone(),
            title: message.title.clone(),
            channel: channel.name.clone(),
            ok: error.is_none(),
            error: error.clone().unwrap_or_default(),
            attempts: 1,
            ..Record::default()
        };
        {
            let mut state = Self::lock(&self.state);
            Self::push_record_locked(&mut state, record);
            if error.is_none() {
                state.pending_next.remove(&channel.key);
                state.pending_wait.remove(&channel.key);
                state.wake.store(true, Ordering::Relaxed);
            }
        }
        match error {
            None => json_response(json!({"ok": true})),
            Some(error) => json_error(502, &error),
        }
    }

    fn handle_test_webhook(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            proxy: String,
            #[serde(default)]
            webhook: WebhookConfig,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut config = body.webhook;
        config.proxy = body.proxy;
        if let Err(error) = config.validate() {
            return json_error(400, error.0);
        }
        let vars = BTreeMap::new();
        let begun = Instant::now();
        let trial = match Self::webhook_send(&config, &vars) {
            Ok((status, response)) => json!({
                "ok": true,
                "method": if config.method.is_empty() { "POST" } else { config.method.trim() },
                "url": render(&config.url, &vars),
                "headers": config.headers,
                "body": render(&config.body, &vars),
                "status": status,
                "response": response,
                "durationMs": begun.elapsed().as_millis() as i64,
            }),
            Err(error) => json!({
                "ok": false,
                "error": error,
                "method": if config.method.is_empty() { "POST" } else { config.method.trim() },
                "url": render(&config.url, &vars),
                "headers": config.headers,
                "body": render(&config.body, &vars),
                "durationMs": begun.elapsed().as_millis() as i64,
            }),
        };
        json_response(json!({"vars": [], "webhook": trial}))
    }

    fn server_name() -> String {
        if let Ok(name) = std::env::var("GATELY_SERVER_NAME") {
            if !name.trim().is_empty() {
                return name.trim().to_string();
            }
        }
        if let Ok(name) = std::env::var("HOSTNAME") {
            if !name.trim().is_empty() {
                return name.trim().to_string();
            }
        }
        Command::new("hostname")
            .output()
            .ok()
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
            .unwrap_or_default()
    }

    fn notice_to_event(notice: Notice) -> Event {
        let time = parse_rfc3339(&notice.time).unwrap_or_else(SystemTime::now);
        Event {
            typ: notice.typ,
            source: notice.source,
            level: if notice.level.is_empty() {
                LEVEL_INFO.to_string()
            } else {
                notice.level
            },
            title: notice.title,
            message: notice.message,
            fields: notice.fields.into_iter().collect(),
            time,
        }
    }

    fn process_notice(state: &Arc<Mutex<ModuleState>>, notice: Notice) {
        let event = Self::notice_to_event(notice);
        if event.typ == "notify.test" {
            return;
        }
        let server = Self::server_name();
        let lang = gately_i18n::server_lang();
        let message = new_message(
            &event,
            &server,
            |text| tr(lang, text),
            |text| tr_exact(lang, text),
        );
        let (rules, channels, settings, mut last_sent) = {
            let state = Self::lock(state);
            (
                state.rules.clone(),
                state.channels.clone(),
                state.settings.clone(),
                state.last_sent.clone(),
            )
        };
        let dispatches = plan(
            &rules,
            &channels,
            &settings,
            &mut last_sent,
            SystemTime::now(),
            &event,
        );
        {
            let mut state = Self::lock(state);
            state.last_sent = last_sent;
        }
        for dispatch in dispatches {
            let worker_state = Arc::clone(state);
            let message = message.clone();
            let handle = thread::spawn(move || {
                Self::deliver(&worker_state, dispatch.rule, dispatch.channel, message);
            });
            let mut state = Self::lock(state);
            state.delivery_threads.push(handle);
        }
    }

    fn deliver(state: &Arc<Mutex<ModuleState>>, rule: String, channel: Channel, message: Message) {
        let (settings, backfill, retries) = {
            let state = Self::lock(state);
            (
                state.settings.clone(),
                state.settings.backfill(),
                state.settings.retries(),
            )
        };
        let mut attempts = 0;
        let mut error: Option<String>;
        loop {
            attempts += 1;
            match Self::send_once(&channel, &message, &settings) {
                Ok(()) => {
                    error = None;
                    break;
                }
                Err(err) => {
                    error = Some(err);
                    if attempts > retries {
                        break;
                    }
                }
            }
            let backlogged = {
                let state = Self::lock(state);
                !backfill.is_zero() && state.pending.iter().any(|item| item.channel == channel.key)
            };
            if backlogged || !backfill.is_zero() {
                break;
            }
            let delay = retry_delay(attempts);
            if !Self::sleep_cancelable(state, delay) {
                break;
            }
        }
        let mut queued = false;
        let text_error = error.as_deref().map(|value| {
            redact_secret_err(&channel, Some(value)).unwrap_or_else(|| value.to_string())
        });
        if error.is_some() && !backfill.is_zero() {
            Self::enqueue(
                state,
                &channel,
                &rule,
                &message,
                attempts,
                text_error.clone().unwrap_or_default(),
            );
            queued = true;
        }
        if error.is_none() {
            let state = Self::lock(state);
            if state.pending.iter().any(|item| item.channel == channel.key) {
                Self::kick(&state, &channel.key);
            }
        }
        let record = Record {
            time: format_rfc3339(SystemTime::now()),
            typ: message.event.typ.clone(),
            title: message.title.clone(),
            rule,
            channel: channel.name.clone(),
            ok: error.is_none(),
            error: text_error.unwrap_or_default(),
            attempts,
            queued,
            ..Record::default()
        };
        let mut state = Self::lock(state);
        Self::push_record_locked(&mut state, record);
    }

    fn sleep_cancelable(state: &Arc<Mutex<ModuleState>>, delay: Duration) -> bool {
        let cancel = {
            let state = Self::lock(state);
            Arc::clone(&state.cancel)
        };
        let deadline = Instant::now() + delay;
        while Instant::now() < deadline {
            if cancel.load(Ordering::Relaxed) {
                return false;
            }
            thread::sleep(
                Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        !cancel.load(Ordering::Relaxed)
    }

    fn enqueue(
        state: &Arc<Mutex<ModuleState>>,
        channel: &Channel,
        rule: &str,
        message: &Message,
        attempts: i32,
        error: String,
    ) {
        let mut state = Self::lock(state);
        let key = format!("{}|{}|{}", channel.key, message.event.typ, message.title);
        if let Some(item) = state.pending.iter_mut().find(|item| item.id == key) {
            item.attempts = attempts;
            item.error = error;
        } else {
            state.seq = state.seq.wrapping_add(1);
            let id = format!("{}-{}", format_rfc3339(SystemTime::now()), state.seq);
            state.pending.push(PendingItem {
                id,
                channel: channel.key.clone(),
                channel_name: channel.name.clone(),
                rule: rule.to_string(),
                event: message.event.clone(),
                title: message.title.clone(),
                text: message.text.clone(),
                server: message.server.clone(),
                queued: SystemTime::now(),
                attempts,
                error,
            });
            let same_channel = state
                .pending
                .iter()
                .filter(|item| item.channel == channel.key)
                .count();
            if same_channel > MAX_PENDING_PER_CHANNEL {
                let position = state
                    .pending
                    .iter()
                    .position(|item| item.channel == channel.key)
                    .unwrap_or(0);
                state.pending.remove(position);
            }
        }
        state
            .pending_next
            .entry(channel.key.clone())
            .or_insert_with(|| SystemTime::now() + Duration::from_secs(60));
        if let Err(error) = Self::save_pending_locked(&state) {
            Self::push_log(&state, "error", format!("补推队列保存失败: {error}"));
        }
    }

    fn kick(state: &ModuleState, _channel: &str) {
        state.wake.store(true, Ordering::Relaxed);
    }

    fn backfill_loop(state: Arc<Mutex<ModuleState>>) {
        loop {
            let cancel = {
                let state = Self::lock(&state);
                Arc::clone(&state.cancel)
            };
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            thread::sleep(Duration::from_millis(200));
            Self::run_backfill(&state);
        }
    }

    fn run_backfill(state: &Arc<Mutex<ModuleState>>) {
        let now = SystemTime::now();
        let (window, channels) = {
            let state = Self::lock(state);
            (state.settings.backfill(), state.channels.clone())
        };
        let (items, next_times) = {
            let state = Self::lock(state);
            (state.pending.clone(), state.pending_next.clone())
        };
        let mut due = Vec::new();
        let mut kept = Vec::new();
        let mut dropped = Vec::new();
        for item in items {
            let expired = window.is_zero()
                || now
                    .duration_since(item.queued)
                    .is_ok_and(|age| age > window)
                || !channels
                    .iter()
                    .any(|channel| channel.key == item.channel && channel.enable);
            if expired {
                dropped.push(Record {
                    time: format_rfc3339(now),
                    typ: item.event.typ.clone(),
                    title: item.title.clone(),
                    rule: item.rule.clone(),
                    channel: item.channel_name.clone(),
                    ok: false,
                    error: "补推已过期或渠道不可用".to_string(),
                    attempts: item.attempts,
                    backfill: true,
                    ..Record::default()
                });
                continue;
            }
            if next_times.get(&item.channel).copied().unwrap_or(now) <= now {
                due.push(item.channel.clone());
            }
            kept.push(item);
        }
        {
            let mut state = Self::lock(state);
            state.pending = kept;
            for record in dropped {
                Self::push_record_locked(&mut state, record);
            }
            let _ = Self::save_pending_locked(&state);
        }
        let mut seen = HashSet::new();
        for channel_key in due {
            if !seen.insert(channel_key.clone()) {
                continue;
            }
            let Some(channel) = channels
                .iter()
                .find(|channel| channel.key == channel_key)
                .cloned()
            else {
                continue;
            };
            let settings = {
                let state = Self::lock(state);
                state.settings.clone()
            };
            let items = {
                let state = Self::lock(state);
                state
                    .pending
                    .iter()
                    .filter(|item| item.channel == channel_key)
                    .cloned()
                    .collect::<Vec<_>>()
            };
            for item in items {
                let event = item.event.clone();
                let lang = gately_i18n::server_lang();
                let mut message = new_message(
                    &event,
                    &item.server,
                    |text| tr(lang, text),
                    |text| tr_exact(lang, text),
                );
                message
                    .text
                    .push_str("\n补推：首次推送失败，渠道恢复后重新发送");
                match Self::send_once(&channel, &message, &settings) {
                    Ok(()) => {
                        let mut state = Self::lock(state);
                        state.pending.retain(|entry| entry.id != item.id);
                        state.pending_next.remove(&channel_key);
                        state.pending_wait.remove(&channel_key);
                        let _ = Self::save_pending_locked(&state);
                        Self::push_record_locked(
                            &mut state,
                            Record {
                                time: format_rfc3339(SystemTime::now()),
                                typ: item.event.typ.clone(),
                                title: item.title.clone(),
                                rule: item.rule.clone(),
                                channel: channel.name.clone(),
                                ok: true,
                                attempts: item.attempts + 1,
                                backfill: true,
                                ..Record::default()
                            },
                        );
                    }
                    Err(error) => {
                        let error = redact_secret_err(&channel, Some(&error)).unwrap_or(error);
                        let mut state = Self::lock(state);
                        if let Some(entry) =
                            state.pending.iter_mut().find(|entry| entry.id == item.id)
                        {
                            entry.attempts += 1;
                            entry.error = error.clone();
                        }
                        let wait = state
                            .pending_wait
                            .get(&channel_key)
                            .copied()
                            .unwrap_or(Duration::from_secs(60))
                            .mul_f64(2.0)
                            .min(Duration::from_secs(15 * 60));
                        state.pending_wait.insert(channel_key.clone(), wait);
                        state.pending_next.insert(channel_key.clone(), now + wait);
                        let _ = Self::save_pending_locked(&state);
                        break;
                    }
                }
            }
        }
    }

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        let path = request.path.strip_prefix("/api/notify")?;
        let method = request.method.to_ascii_uppercase();
        match (method.as_str(), path) {
            ("GET", "/channels") => Some({
                let state = Self::lock(&self.state);
                crud_list::<Channel>(&state)
            }),
            ("POST", "/channels") => Some({
                let mut state = Self::lock(&self.state);
                crud_create::<Channel>(&mut state, request)
            }),
            ("PUT", "/channels-order") => Some({
                let mut state = Self::lock(&self.state);
                crud_order::<Channel>(&mut state, request)
            }),
            ("PUT", "/channels-enable") => Some({
                let mut state = Self::lock(&self.state);
                crud_batch_enable::<Channel>(&mut state, request)
            }),
            ("POST", "/channels-delete") => Some({
                let mut state = Self::lock(&self.state);
                crud_batch_delete::<Channel>(&mut state, request)
            }),
            ("PUT", "/channels-group") => Some({
                let mut state = Self::lock(&self.state);
                crud_group::<Channel>(&mut state, request)
            }),
            ("POST", "/channels/test-webhook") => Some(self.handle_test_webhook(request)),
            ("GET", "/rules") => Some({
                let state = Self::lock(&self.state);
                crud_list::<Rule>(&state)
            }),
            ("POST", "/rules") => Some({
                let mut state = Self::lock(&self.state);
                crud_create::<Rule>(&mut state, request)
            }),
            ("PUT", "/rules-order") => Some({
                let mut state = Self::lock(&self.state);
                crud_order::<Rule>(&mut state, request)
            }),
            ("PUT", "/rules-enable") => Some({
                let mut state = Self::lock(&self.state);
                crud_batch_enable::<Rule>(&mut state, request)
            }),
            ("POST", "/rules-delete") => Some({
                let mut state = Self::lock(&self.state);
                crud_batch_delete::<Rule>(&mut state, request)
            }),
            ("PUT", "/rules-group") => Some({
                let mut state = Self::lock(&self.state);
                crud_group::<Rule>(&mut state, request)
            }),
            (_, "/settings") => Some(self.handle_settings(request)),
            ("GET", "/event-types") => Some(self.handle_event_types()),
            ("GET", "/history") => Some(self.handle_history()),
            ("GET", "/pending") => Some(self.handle_pending(false)),
            ("DELETE", "/pending") => Some(self.handle_pending(true)),
            ("POST", path) if path.starts_with("/channels/") && path.ends_with("/copy") => {
                let key = request.param("key").unwrap_or_default();
                let mut state = Self::lock(&self.state);
                Some(crud_copy::<Channel>(&mut state, request, key))
            }
            ("GET", path) if path.starts_with("/channels/") && path.ends_with("/secrets") => {
                let key = request.param("key").unwrap_or_default();
                Some(self.handle_secrets(key))
            }
            ("POST", path) if path.starts_with("/channels/") && path.ends_with("/test") => {
                let key = request.param("key").unwrap_or_default();
                Some(self.handle_channel_test(key))
            }
            ("PUT", path) if path.starts_with("/channels/") && path.ends_with("/enable") => {
                let key = request.param("key").unwrap_or_default();
                let mut state = Self::lock(&self.state);
                Some(crud_enable::<Channel>(&mut state, request, key))
            }
            ("PUT", path) if path.starts_with("/channels/") => {
                let key = request.param("key").unwrap_or_default();
                let mut state = Self::lock(&self.state);
                Some(crud_update::<Channel>(&mut state, request, key))
            }
            ("DELETE", path) if path.starts_with("/channels/") => {
                let key = request.param("key").unwrap_or_default();
                let mut state = Self::lock(&self.state);
                Some(crud_remove::<Channel>(&mut state, key))
            }
            ("POST", path) if path.starts_with("/rules/") && path.ends_with("/copy") => {
                let key = request.param("key").unwrap_or_default();
                let mut state = Self::lock(&self.state);
                Some(crud_copy::<Rule>(&mut state, request, key))
            }
            ("PUT", path) if path.starts_with("/rules/") && path.ends_with("/enable") => {
                let key = request.param("key").unwrap_or_default();
                let mut state = Self::lock(&self.state);
                Some(crud_enable::<Rule>(&mut state, request, key))
            }
            ("PUT", path) if path.starts_with("/rules/") => {
                let key = request.param("key").unwrap_or_default();
                let mut state = Self::lock(&self.state);
                Some(crud_update::<Rule>(&mut state, request, key))
            }
            ("DELETE", path) if path.starts_with("/rules/") => {
                let key = request.param("key").unwrap_or_default();
                let mut state = Self::lock(&self.state);
                Some(crud_remove::<Rule>(&mut state, key))
            }
            _ => None,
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
        state.settings = config.settings;
        for channel in &mut state.channels {
            channel.fill_defaults();
        }
        state.channels = config.channels;
        for rule in &mut state.rules {
            rule.fill_defaults();
        }
        state.rules = config.rules;
        Self::load_pending(&mut state);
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
        }
        let receiver = gately_events::subscribe_notices();
        let event_state = Arc::clone(&state);
        let event_cancel = {
            let state = Self::lock(&state);
            Arc::clone(&state.cancel)
        };
        let event_thread = thread::spawn(move || loop {
            if event_cancel.load(Ordering::Relaxed) {
                break;
            }
            match receiver.recv_timeout(Duration::from_millis(200)) {
                Ok(notice) => Self::process_notice(&event_state, notice),
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        });
        let backfill_state = Arc::clone(&state);
        let backfill_thread = thread::spawn(move || Self::backfill_loop(backfill_state));
        let mut state = Self::lock(&self.state);
        state.delivery_threads.push(event_thread);
        state.backfill_thread = Some(backfill_thread);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let (backfill, threads) = {
            let mut state = Self::lock(&self.state);
            state.cancel.store(true, Ordering::Relaxed);
            state.wake.store(true, Ordering::Relaxed);
            state.started = false;
            state.stopped = true;
            (
                state.backfill_thread.take(),
                std::mem::take(&mut state.delivery_threads),
            )
        };
        if let Some(handle) = backfill {
            let _ = handle.join();
        }
        for handle in threads {
            let _ = handle.join();
        }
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

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        Module::handle(self, request)
    }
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

fn shorten_with(value: &str, limit: usize) -> String {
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
        .ok_or_else(|| "响应无效".to_string())?;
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

    fn temp_dir() -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("gately-notify-{}-{stamp}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn request(method: &str, path: &str, payload: Value, params: Vec<(&str, &str)>) -> HttpRequest {
        let mut request = HttpRequest::new(method, path);
        request.body = serde_json::to_vec(&payload).unwrap();
        request.params = params
            .into_iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        request
    }

    fn body(response: &Response) -> Value {
        serde_json::from_slice(&response.body).unwrap()
    }

    #[test]
    fn notify_json_uses_go_field_names() {
        let channel = Channel {
            from_name: "Gately".into(),
            insecure_skip_verify: true,
            cipher_key: "secret".into(),
            webhook: WebhookConfig {
                success_content: vec!["ok".into()],
                insecure_skip_verify: true,
                ..WebhookConfig::default()
            },
            ..Channel::default()
        };
        let value = serde_json::to_value(&channel).unwrap();
        assert_eq!(value["fromName"], "Gately");
        assert_eq!(value["insecureSkipVerify"], true);
        assert_eq!(value["cipherKey"], "secret");
        assert_eq!(value["webhook"]["successContent"][0], "ok");
        let settings: Settings =
            serde_json::from_value(json!({"backfillHours": 12, "retries": 2})).unwrap();
        assert_eq!(settings.backfill_hours, Some(12));
        assert_eq!(settings.retries, Some(2));
        let event: Event = serde_json::from_value(json!({
            "type": "cron.failed",
            "level": "error",
            "time": "2026-01-02T03:04:05Z",
        }))
        .unwrap();
        assert_eq!(event.typ, "cron.failed");
        assert_eq!(format_rfc3339(event.time), "2026-01-02T03:04:05Z");
    }

    #[test]
    fn module_persists_config_and_serves_routes() {
        let dir = temp_dir();
        let env = Env::new(&dir, Arc::new(LogBuffer::new(200)));
        let mut module = Module::new();
        module.init(&env).unwrap();

        let created = module
            .handle(&request(
                "POST",
                "/api/notify/channels",
                json!({
                    "name": "primary",
                    "kind": KIND_WEBHOOK,
                    "enable": true,
                    "secret": "s3cr3t",
                    "webhook": {
                        "enable": true,
                        "url": "http://127.0.0.1:9/hook",
                        "method": "POST"
                    }
                }),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(created.status, 200);
        let key = body(&created)["key"].as_str().unwrap().to_string();
        let list = module
            .handle(&request(
                "GET",
                "/api/notify/channels",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(body(&list)[0]["secret"], SECRET_MASK);
        assert_eq!(body(&list)[0]["hasSecret"], true);

        let secrets = module
            .handle(&request(
                "GET",
                "/api/notify/channels/key/secrets",
                json!({}),
                vec![("key", &key)],
            ))
            .unwrap();
        assert_eq!(body(&secrets)["secret"], "s3cr3t");

        let rule = module
            .handle(&request(
                "POST",
                "/api/notify/rules",
                json!({
                    "name": "all",
                    "enable": true,
                    "events": ["*"],
                    "minLevel": "info",
                    "channels": [key]
                }),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(rule.status, 200);

        let settings = module
            .handle(&request(
                "PUT",
                "/api/notify/settings",
                json!({"retries": 2, "backfillHours": 3}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(settings.status, 200);
        assert_eq!(body(&settings)["backfillHours"], 3);

        let events = module
            .handle(&request(
                "GET",
                "/api/notify/event-types",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert!(body(&events).as_array().unwrap().len() > 20);
        let history = module
            .handle(&request(
                "GET",
                "/api/notify/history",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(body(&history).as_array().unwrap().len(), 0);
        let cleared = module
            .handle(&request(
                "DELETE",
                "/api/notify/pending",
                json!({}),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(body(&cleared)["cleared"], 0);

        let text = fs::read_to_string(dir.join("notify.json")).unwrap();
        let persisted: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(persisted["channels"][0]["key"], key);
        assert_eq!(persisted["settings"]["backfillHours"], 3);
        assert_eq!(persisted["rules"][0]["name"], "all");
        module.stop().unwrap();
    }

    #[test]
    fn notice_delivery_records_history() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 2048];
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
        let channel = module
            .handle(&request(
                "POST",
                "/api/notify/channels",
                json!({
                    "name": "local",
                    "kind": KIND_WEBHOOK,
                    "enable": true,
                    "webhook": {
                        "enable": true,
                        "url": format!("http://127.0.0.1:{port}/hook"),
                        "method": "POST"
                    }
                }),
                Vec::new(),
            ))
            .unwrap();
        let key = body(&channel)["key"].as_str().unwrap().to_string();
        let rule = module
            .handle(&request(
                "POST",
                "/api/notify/rules",
                json!({
                    "name": "all",
                    "enable": true,
                    "events": ["*"],
                    "minLevel": "info",
                    "channels": [key]
                }),
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(rule.status, 200);

        let sent = gately_events::publish_notice(Notice {
            typ: "cron.failed".into(),
            source: "nightly".into(),
            level: LEVEL_ERROR.into(),
            title: "计划任务执行失败".into(),
            message: "failed".into(),
            fields: std::collections::HashMap::new(),
            time: format_rfc3339(SystemTime::now()),
        });
        assert!(sent >= 1);
        let mut records: Vec<Record> = Vec::new();
        for _ in 0..80 {
            let response = module
                .handle(&request(
                    "GET",
                    "/api/notify/history",
                    json!({}),
                    Vec::new(),
                ))
                .unwrap();
            records = serde_json::from_value(body(&response)).unwrap();
            if !records.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        module.stop().unwrap();
        server.join().unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].ok);
        assert_eq!(records[0].attempts, 1);
        assert_eq!(records[0].typ, "cron.failed");
    }

    #[test]
    fn bark_payload_encrypts_supported_modes() {
        let channel = Channel {
            kind: KIND_BARK.into(),
            secret: "token".into(),
            cipher_key: "1234567890abcdef".into(),
            ..Channel::default()
        };
        let message = Message {
            event: Event::default(),
            title: "title".into(),
            text: "body".into(),
            server: String::new(),
        };
        for (mode, has_iv) in [
            (BARK_CIPHER_CBC, true),
            (BARK_CIPHER_ECB, false),
            (BARK_CIPHER_GCM, true),
        ] {
            let mut channel = channel.clone();
            channel.cipher_mode = mode.into();
            let payload = Module::bark_payload(&channel, &message).unwrap();
            let value: Value = serde_json::from_str(&payload).unwrap();
            assert!(value["ciphertext"]
                .as_str()
                .is_some_and(|text| !text.is_empty()));
            assert_eq!(value.get("iv").is_some(), has_iv);
            assert!(!payload.contains("title"));
        }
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
