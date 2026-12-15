//! 敲门模块的配置模型与校验（对应 Go `knock.go` 的设置、规则与身份）。

use gately_iplist::Prefix;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SECRET_MASK: &str = "********";
pub const MAX_RULES: usize = 256;
pub const MAX_TOTAL_KEYS: usize = 1024;
pub const MAX_REPLAY: usize = 100_000;
pub const DEFAULT_TIMEOUT: i32 = 30;
pub const DEFAULT_MAX_TIMEOUT: i32 = 300;
const MAX_RULE_PORTS: usize = 16;
const MAX_IDENTITIES: usize = 64;

static KEY_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub port: u16,
    pub auto_firewall: bool,
    pub allow_lan: bool,
    pub allow_list: Vec<String>,
    pub max_age: i32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            port: 62201,
            auto_firewall: true,
            allow_lan: true,
            allow_list: Vec::new(),
            max_age: 120,
        }
    }
}

impl Settings {
    /// 校验并规范化全局设置。
    pub fn validate(&mut self) -> Result<(), String> {
        validate_settings(self)
    }
}

/// 校验并规范化全局设置。
pub fn validate_settings(settings: &mut Settings) -> Result<(), String> {
    if settings.max_age == 0 {
        settings.max_age = 120;
    }
    if !(10..=3600).contains(&settings.max_age) {
        return Err("报文有效期应在 10～3600 秒之间".into());
    }
    let mut list = Vec::new();
    for item in &settings.allow_list {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let prefix =
            Prefix::parse(item).map_err(|error| format!("白名单 {item} 无效: {}", error.0))?;
        if prefix.bits() == 0 {
            return Err(format!("白名单 {item} 包含全部地址，等于不拦截"));
        }
        list.push(item.to_string());
    }
    settings.allow_list = list;
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Identity {
    pub id: String,
    pub name: String,
    pub enable: bool,
    pub enc_key: String,
    pub hmac_key: String,
    pub remark: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Rule {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub ports: Vec<String>,
    pub firewall: bool,
    pub enc_key: String,
    pub hmac_key: String,
    pub hmac_type: String,
    pub timeout: i32,
    pub max_timeout: i32,
    pub user: String,
    pub require_addr: bool,
    pub identities: Vec<Identity>,
    pub shared_key_off: bool,
    pub single_addr: bool,
    pub remark: String,
}

impl Rule {
    /// 规则接受的密钥总数（共享密钥 + 身份）。
    pub fn identity_keys(&self) -> usize {
        1 + self.identities.len()
    }

    /// 校验并规范化规则。
    pub fn validate(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err("规则名称不能为空".into());
        }
        if self.name.chars().count() > 64 {
            return Err("规则名称不能超过 64 个字符".into());
        }
        self.group = self.group.trim().to_string();
        if self.group.chars().count() > 64 {
            return Err("分组名称不能超过 64 个字符".into());
        }
        self.ports = normalize_ports(&self.ports);
        if self.ports.is_empty() && self.firewall {
            return Err("开启防火墙拦截时至少填写一个放行端口".into());
        }
        if !(5..=86400).contains(&self.timeout) {
            return Err("授权时长应在 5～86400 秒之间".into());
        }
        if self.max_timeout < self.timeout || self.max_timeout > 86400 {
            return Err("最大授权时长应在授权时长与 86400 秒之间".into());
        }
        if self.identities.len() > MAX_IDENTITIES {
            return Err(format!("每条规则最多 {MAX_IDENTITIES} 个身份"));
        }
        let mut seen = HashMap::new();
        for identity in &mut self.identities {
            identity.name = identity.name.trim().to_string();
            if identity.id.is_empty() {
                identity.id = generated_key("id");
            }
            if identity.name.is_empty() {
                return Err("身份名称不能为空".into());
            }
            if identity.enc_key.is_empty() {
                identity.enc_key = generated_key("enc");
            }
            if identity.hmac_key.is_empty() {
                identity.hmac_key = generated_key("hmac");
            }
            if seen.insert(identity.id.clone(), ()).is_some() {
                return Err("身份 ID 不能重复".into());
            }
        }
        if self.enc_key.is_empty() {
            self.enc_key = generated_key("enc");
        }
        if self.hmac_key.is_empty() {
            self.hmac_key = generated_key("hmac");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RuleStats {
    pub knocks: u64,
    pub rejected: u64,
    pub last_at: String,
    pub last_addr: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Counters {
    pub accepted: u64,
    pub rejected: u64,
    pub ignored: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RuleView {
    #[serde(flatten)]
    pub rule: Rule,
    pub stats: RuleStats,
    pub identity_stats: HashMap<String, RuleStats>,
    pub used_by: Vec<String>,
}

impl RuleView {
    pub fn from_rule(rule: &Rule) -> Self {
        let mut view = Self {
            rule: rule.clone(),
            ..Self::default()
        };
        view.rule.enc_key = mask(&rule.enc_key);
        view.rule.hmac_key = mask(&rule.hmac_key);
        view.rule.identities = rule
            .identities
            .iter()
            .cloned()
            .map(|mut identity| {
                identity.enc_key = mask(&identity.enc_key);
                identity.hmac_key = mask(&identity.hmac_key);
                identity
            })
            .collect();
        view
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileConfig {
    pub settings: Settings,
    pub rules: Vec<Rule>,
}

/// 空值不脱敏，非空值统一用占位符替代。
pub fn mask(value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_string()
    }
}

/// 提交值为占位符时沿用旧密钥。
pub fn keep_secret(old: &str, updated: &mut String) {
    if updated == SECRET_MASK {
        *updated = old.to_string();
    }
}

/// 规范化 `tcp/22`、`udp/53` 形式的端口列表。
pub fn normalize_ports(ports: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in ports {
        let item = item.trim().to_ascii_lowercase();
        if item.is_empty() || out.contains(&item) {
            continue;
        }
        let Some((proto, port)) = item.split_once('/') else {
            continue;
        };
        if proto != "tcp" && proto != "udp" {
            continue;
        }
        if port.parse::<u16>().map(|value| value > 0).unwrap_or(false) {
            out.push(item);
        }
        if out.len() == MAX_RULE_PORTS {
            break;
        }
    }
    out
}

/// 敲门报文请求的全部端口都必须包含在规则允许的端口内。
pub fn requested_ports_allowed(requested: &[String], allowed: &[String]) -> bool {
    !requested.is_empty()
        && requested
            .iter()
            .all(|port| allowed.iter().any(|item| item == port))
}

fn generated_key(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let counter = KEY_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}{nanos:x}{counter:x}")
}
