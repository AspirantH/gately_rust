//! Web 服务模块的持久化模型与校验，对应 Go `internal/modules/webservice/config.go`
//! 及相关 DTO 文件。所有结构体使用 camelCase 对齐 Go 的 JSON 契约。

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::runtime::CustomPageReport;

/// 对应 Go `internal/fsperm/protect.go` 的保存期目录校验。
/// 用 `#[path]` 指向同级文件，避免改动禁止触碰的 `lib.rs`。
#[path = "fsperm.rs"]
pub(crate) mod fsperm;

static RANDOM_SEQ: AtomicU64 = AtomicU64::new(0);

/// 对应 Go `randomToken`：16 字节随机数的十六进制编码，共 32 个字符。
/// 随机数源不可用时退回时间加序号，保证不会生成可预测的重复短 key。
pub fn random_token() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::getrandom(&mut bytes).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_nanos() as u64)
            .unwrap_or(0);
        let seq = RANDOM_SEQ.fetch_add(1, Ordering::Relaxed);
        bytes[..8].copy_from_slice(&nanos.to_le_bytes());
        bytes[8..].copy_from_slice(&seq.to_le_bytes());
    }
    hex::encode(bytes)
}

/// 对应 Go `fsperm.MkdirAll` + `WriteFile` + `os.Rename` 的受保护目录写入。
/// 先确认目标位于已登记的配置目录内，再以 0700/0600 权限原子替换，避免把错误页写成缓存。
pub fn write_protected_cache(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("缓存路径无效: {}", path.display()))?;
    if fsperm::inside(parent).is_none() {
        return Err(format!(
            "缓存目录 {} 不在受保护的配置目录内",
            parent.display()
        ));
    }
    std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_extension("txt.tmp");
    std::fs::write(&tmp, data).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&tmp);
            Err(error.to_string())
        }
    }
}

/// 与 Go `crud.SecretMask` 一致。
pub const SECRET_MASK: &str = "********";

pub const TYPE_PROXY: &str = "proxy";
pub const TYPE_REDIRECT: &str = "redirect";
pub const TYPE_STATIC: &str = "static";
pub const TYPE_TEXT: &str = "text";
pub const TYPE_PANEL: &str = "panel";
pub const TYPE_CLOSE: &str = "close";

pub const LB_RANDOM: &str = "random";
pub const LB_IP_HASH: &str = "ip_hash";
pub const LB_LEAST_CONN: &str = "least_conn";

const DEFAULT_KNOCK_MINUTES: i64 = 360;
const MIN_KNOCK_MINUTES: i64 = 5;
const MAX_KNOCK_MINUTES: i64 = 7 * 24 * 60;
const DEFAULT_KNOCK_V6_PREFIX: i64 = 64;
const MIN_KNOCK_V6_PREFIX: i64 = 48;
const MAX_PROBE_HOST: usize = 253;
const MAX_CLIENT_IDLE_SECONDS: i64 = 3600;
const MAX_CONNECT_TIMEOUT_SECONDS: i64 = 300;
const MAX_TLS_HANDSHAKE_TIMEOUT_SECONDS: i64 = 300;
const MAX_RESPONSE_HEADER_TIMEOUT_SECONDS: i64 = 86400;
const PROXY_INVALID_MESSAGE: &str =
    "代理地址需为 http://、https:// 或 socks5:// 开头的地址，例如 http://127.0.0.1:7890";
const MAX_ROBOTS_TEXT: usize = 16 << 10;
const MAX_FAVICON_BYTES: usize = 64 << 10;
const MAX_IDENTITY_HEADERS: usize = 16;

fn normalize_proxy(setting: &str) -> String {
    let trimmed = setting.trim();
    if trimmed.eq_ignore_ascii_case("direct") {
        "direct".to_owned()
    } else if trimmed.eq_ignore_ascii_case("update") {
        "update".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn validate_proxy(setting: &str) -> Result<(), String> {
    let normalized = normalize_proxy(setting);
    if normalized.is_empty() || normalized == "direct" || normalized == "update" {
        return Ok(());
    }
    validate_proxy_url(&normalized)
}

fn validate_proxy_url(raw: &str) -> Result<(), String> {
    let invalid = || PROXY_INVALID_MESSAGE.to_owned();
    if raw
        .chars()
        .any(|value| value.is_ascii_control() || value == ' ')
    {
        return Err(invalid());
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(invalid());
    };
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "socks5" | "socks5h"
    ) {
        return Err(invalid());
    }
    let (authority, tail) = match rest.find(['/', '?', '#']) {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if !tail.is_empty() && tail != "/" {
        return Err(invalid());
    }
    if tail.starts_with('?') || tail.starts_with('#') {
        return Err(invalid());
    }
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let Some(end) = stripped.find(']') else {
            return Err(invalid());
        };
        let host = &stripped[..end];
        let rest = &stripped[end + 1..];
        if host.is_empty() {
            return Err(invalid());
        }
        if rest.is_empty() {
            (host, None)
        } else if let Some(port) = rest.strip_prefix(':') {
            (host, Some(port))
        } else {
            return Err(invalid());
        }
    } else {
        match hostport.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (hostport, None),
        }
    };
    if host.is_empty() {
        return Err(invalid());
    }
    if let Some(port) = port {
        if port.is_empty() || !port.bytes().all(|value| value.is_ascii_digit()) {
            return Err(invalid());
        }
        let port: u32 = port.parse().map_err(|_| invalid())?;
        if !(1..=65535).contains(&port) {
            return Err(invalid());
        }
    }
    Ok(())
}

pub fn mask(value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_owned()
    }
}

pub fn keep_secret(old: &str, updated: &mut String) {
    if updated == SECRET_MASK {
        *updated = old.to_owned();
    }
}

/// 掩码 `user:password` 形式的站点用户条目。
pub fn mask_users(users: &[String]) -> Vec<String> {
    users
        .iter()
        .map(|entry| match entry.split_once(':') {
            Some((name, password)) if !password.is_empty() => format!("{name}:{SECRET_MASK}"),
            _ => entry.clone(),
        })
        .collect()
}

/// 提交时掩码或空口令沿用旧条目；按用户名匹配，找不到时按位置匹配。
pub fn keep_users(old: &[String], updated: &mut [String]) {
    let mut used = vec![false; old.len()];
    for entry in &mut *updated {
        let (name, password) = match entry.split_once(':') {
            Some(parts) => parts,
            None => continue,
        };
        if password != SECRET_MASK && !password.is_empty() {
            continue;
        }
        let found = old
            .iter()
            .enumerate()
            .find(|(index, item)| {
                !used[*index]
                    && item
                        .split_once(':')
                        .is_some_and(|(old_name, _)| old_name == name)
            })
            .or_else(|| old.iter().enumerate().find(|(index, _)| !used[*index]));
        if let Some((index, item)) = found {
            used[index] = true;
            if let Some((_, old_password)) = item.split_once(':') {
                *entry = format!("{name}:{old_password}");
            }
        } else {
            *entry = name.to_owned();
        }
    }
}

/// 掩码 URL 中 `user:password@` 的口令部分，保留其余内容便于展示。
pub fn mask_url(value: &str) -> String {
    let Some((scheme, rest)) = value.split_once("://") else {
        return mask(value);
    };
    let Some((userinfo, host)) = rest.split_once('@') else {
        return mask(value);
    };
    if userinfo.contains(':') {
        format!(
            "{scheme}://{}:{SECRET_MASK}@{host}",
            userinfo.split(':').next().unwrap_or("")
        )
    } else {
        format!("{scheme}://{userinfo}@{host}")
    }
}

/// 从 URL 中提取口令，供提交时沿用。
pub fn url_password(value: &str) -> Option<String> {
    let (_, rest) = value.split_once("://")?;
    let (userinfo, _) = rest.split_once('@')?;
    let (_, password) = userinfo.split_once(':')?;
    if password == SECRET_MASK || password.is_empty() {
        None
    } else {
        Some(password.to_owned())
    }
}

/// 恢复提交时仍为掩码的 URL 口令。
pub fn keep_url_password(old: &str, updated: &mut String) {
    if url_password(updated).is_some() || url_password(old).is_none() {
        return;
    }
    let Some((scheme, rest)) = updated.split_once("://") else {
        return;
    };
    let Some((userinfo, host)) = rest.split_once('@') else {
        return;
    };
    let name = userinfo.split(':').next().unwrap_or("");
    *updated = format!(
        "{scheme}://{name}:{}@{host}",
        url_password(old).unwrap_or_default()
    );
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ECHKey {
    pub id: i64,
    pub config: String,
    pub private_key: String,
    pub public_name: String,
    pub created: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ECHSettings {
    pub enable: bool,
    pub public_name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<ECHKey>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub config_list: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Location {
    pub prefix: String,
    #[serde(alias = "targets")]
    pub targets: Vec<String>,
    pub strip_prefix: bool,
    pub upstream_h2c: bool,
    pub request_headers: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UserRoute {
    pub users: Vec<String>,
    pub targets: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IdentityHeader {
    pub header: String,
    pub field: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PathRule {
    pub prefix: String,
    pub auth: String,
    pub ip_mode: String,
    pub ip_list: Vec<String>,
    pub ip_sets: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ShareLink {
    pub key: String,
    pub name: String,
    pub token: String,
    pub expires_at: String,
    pub max_uses: i64,
    pub path_prefix: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Rewrite {
    pub pattern: String,
    pub to: String,
    pub code: i64,
    pub redirect: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HealthCheck {
    pub enable: bool,
    pub mode: String,
    pub path: String,
    pub interval: i64,
    pub timeout: i64,
    pub fails: i64,
    pub passes: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BackendTimeouts {
    pub connect: i64,
    pub tls_handshake: i64,
    pub response_header: i64,
}

impl BackendTimeouts {
    /// Go `BackendTimeouts.validate`：0 表示沿用默认值，不改写。
    pub fn validate(&self) -> Result<(), String> {
        if !(0..=MAX_CONNECT_TIMEOUT_SECONDS).contains(&self.connect) {
            return Err(format!(
                "后端连接超时需在 1 到 {MAX_CONNECT_TIMEOUT_SECONDS} 秒之间（0 为默认 10 秒）"
            ));
        }
        if !(0..=MAX_TLS_HANDSHAKE_TIMEOUT_SECONDS).contains(&self.tls_handshake) {
            return Err(format!(
                "后端 TLS 握手超时需在 1 到 {MAX_TLS_HANDSHAKE_TIMEOUT_SECONDS} 秒之间（0 为默认 10 秒）"
            ));
        }
        if !(0..=MAX_RESPONSE_HEADER_TIMEOUT_SECONDS).contains(&self.response_header) {
            return Err(format!(
                "等待后端响应头超时需在 1 到 {MAX_RESPONSE_HEADER_TIMEOUT_SECONDS} 秒之间（0 为不限）"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ClientTimeouts {
    pub read_idle: i64,
    pub write_idle: i64,
}

impl ClientTimeouts {
    /// Go `ClientTimeouts.validate`：0 表示沿用默认值，不改写。
    pub fn validate(&self) -> Result<(), String> {
        if !(0..=MAX_CLIENT_IDLE_SECONDS).contains(&self.read_idle) {
            return Err(format!(
                "读取请求体超时需在 1 到 {MAX_CLIENT_IDLE_SECONDS} 秒之间（0 为默认 60 秒）"
            ));
        }
        if !(0..=MAX_CLIENT_IDLE_SECONDS).contains(&self.write_idle) {
            return Err(format!(
                "写出响应超时需在 1 到 {MAX_CLIENT_IDLE_SECONDS} 秒之间（0 为默认 60 秒）"
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RateLimit {
    pub enable: bool,
    pub rate: f64,
    pub burst: i64,
    pub max_conns: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CacheRule {
    pub path: String,
    pub ttl: i64,
    pub no_cache: bool,
    #[serde(rename = "override")]
    pub override_: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CacheConfig {
    pub enable: bool,
    pub ttl: i64,
    pub max_mb: i64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<CacheRule>,
}

const MAX_CACHE_RULES: usize = 200;
const MAX_CACHE_TTL: i64 = 86400 * 30;

/// Go `validateCachePath`：缓存规则与清空路径共用的路径写法。
pub fn validate_cache_path(path: &str) -> Result<(), String> {
    if !path.starts_with('/') || path.contains([' ', '\t', '?', '#']) {
        return Err(format!("缓存路径 {:?} 需以 / 开头且不含空格、? 或 #", path));
    }
    if path.contains('%') {
        return Err(format!(
            "缓存路径 {:?} 不能含 %，请直接填写解码后的路径",
            path
        ));
    }
    let padded = format!("{path}/");
    if path.contains("//") || padded.contains("/./") || padded.contains("/../") {
        return Err(format!("缓存路径 {:?} 不能含 .、.. 路径段或连续的 /", path));
    }
    Ok(())
}

impl CacheConfig {
    /// Go `CacheConfig.validateCacheRules`。
    pub fn validate(&mut self) -> Result<(), String> {
        if self.rules.len() > MAX_CACHE_RULES {
            return Err(format!("缓存规则不能超过 {MAX_CACHE_RULES} 条"));
        }
        let mut seen = std::collections::HashSet::new();
        for rule in &mut self.rules {
            rule.path = rule.path.trim().to_owned();
            validate_cache_path(&rule.path)?;
            if !seen.insert(rule.path.clone()) {
                return Err(format!("缓存路径 {} 重复", rule.path));
            }
            if rule.no_cache {
                rule.ttl = 0;
                rule.override_ = false;
                continue;
            }
            if !(0..=MAX_CACHE_TTL).contains(&rule.ttl) {
                return Err(format!("路径 {} 的缓存时间需在 0 到 30 天之间", rule.path));
            }
            if rule.override_ && rule.ttl == 0 && self.ttl == 0 {
                return Err(format!(
                    "路径 {} 忽略后端缓存指令时需要设置缓存时间",
                    rule.path
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ForwardAuth {
    pub url: String,
    pub login_url: String,
    pub copy_headers: Vec<String>,
    pub login_from_location: bool,
}

impl ForwardAuth {
    /// Go `ForwardAuth.validate`。
    pub fn validate(&mut self) -> Result<(), String> {
        self.url = self.url.trim().to_owned();
        self.login_url = self.login_url.trim().to_owned();
        self.copy_headers = clean_list(&self.copy_headers);
        if self.url.is_empty() {
            return Ok(());
        }
        if !has_http_scheme_and_host(&self.url) {
            return Err("转发认证地址需为完整的 http(s) 地址".into());
        }
        if !self.login_url.is_empty() {
            let probe = self
                .login_url
                .replace("{url}", "x")
                .replace("{method}", "GET");
            if !has_http_scheme_and_host(&probe) {
                return Err("登录跳转地址需为完整的 http(s) 地址".into());
            }
        }
        for header in &self.copy_headers {
            if header.contains([' ', ':']) {
                return Err(format!("头名称 {header:?} 无效"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KnockGrant {
    pub rule: String,
    pub minutes: i64,
    pub probe_v4: String,
    pub probe_v6: String,
    pub v6_prefix: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ErrorPageOptions {
    pub style: String,
    pub page: String,
    pub codes: String,
    pub intercept: bool,
}

impl ErrorPageOptions {
    /// Go `ErrorPageOptions.validate`：校验样式并规范化拦截状态码。
    pub fn validate(&mut self) -> Result<(), String> {
        self.style = self.style.trim().to_owned();
        self.page = self.page.trim().to_owned();
        match self.style.as_str() {
            "" => {}
            "custom" => {
                if self.page.is_empty() {
                    return Err("请选择自定义错误页面".into());
                }
            }
            style if crate::error_styles::has_style(style) => {}
            style => return Err(format!("未知的错误页样式 {style:?}")),
        }
        if self.style != "custom" {
            self.page.clear();
        }
        self.codes = self.codes.trim().to_owned();
        if !self.codes.is_empty() {
            match crate::runtime::parse_error_codes(&self.codes) {
                Ok((_, normalized)) => self.codes = normalized,
                Err(error) if self.intercept => return Err(error),
                Err(_) => self.codes.clear(),
            }
        }
        if self.intercept && self.codes.is_empty() {
            return Err("请填写要拦截的状态码".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Site {
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub group: String,
    pub domains: Vec<String>,
    #[serde(rename = "type")]
    pub type_: String,

    pub targets: Vec<String>,
    pub insecure_skip_verify: bool,
    pub use_target_host: bool,
    pub disable_keep_alives: bool,
    pub send_proxy_protocol: bool,
    pub forwarded_headers: bool,
    pub upstream_sni_from_host: bool,
    #[serde(alias = "upstreamH2C")]
    pub upstream_h2c: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub upstream_proxy: String,
    pub pass_auth_cookies: bool,
    pub forward_admin_cookies: bool,
    pub locations: Vec<Location>,
    pub user_routes: Vec<UserRoute>,
    pub identity_headers: Vec<IdentityHeader>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user_header: String,

    pub redirect_to: String,
    pub redirect_code: i64,
    pub keep_path: bool,

    pub root: String,
    pub list_dir: bool,
    pub clean_urls: bool,
    pub not_found_page: String,
    pub spa_fallback: bool,

    pub panel: String,
    pub text: String,
    pub content_type: String,
    pub status_code: i64,

    pub basic_auth: bool,
    pub web_auth: bool,
    pub users: Vec<String>,
    pub shared_users: bool,
    pub oauth_users: Vec<String>,

    pub ip_mode: String,
    pub ip_list: Vec<String>,
    pub ip_sets: Vec<String>,
    pub ip_deny_list: Vec<String>,
    pub ip_deny_sets: Vec<String>,
    pub country_mode: String,
    pub countries: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub knock: String,
    #[serde(skip_serializing_if = "is_false")]
    pub knock_lan: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub knock_lan_cidrs: Vec<String>,
    pub knock_grant: KnockGrant,
    #[serde(skip_serializing_if = "is_false")]
    pub deny_close: bool,
    pub forward_auth: ForwardAuth,
    pub auth_optional: bool,
    pub admin_pass: bool,
    pub trust_auth_users: bool,
    pub trust_backend_auth: bool,
    pub rules: Vec<PathRule>,
    pub share_links: Vec<ShareLink>,

    pub lb_policy: String,
    pub health: HealthCheck,
    pub timeouts: BackendTimeouts,
    pub client_timeouts: ClientTimeouts,
    pub compress: bool,
    pub rate_limit: RateLimit,
    pub cache: CacheConfig,
    pub rewrites: Vec<Rewrite>,

    pub request_headers: Vec<String>,
    pub response_headers: Vec<String>,
    pub cors: bool,
    pub access_log: bool,
    pub waf: String,
    pub error_page: ErrorPageOptions,
    pub robots: String,
    pub robots_text: String,
    pub favicon: String,
    pub login_style: String,
    pub remark: String,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// 与 Go `validateHeaderLines` 一致：非法请求头会让后端 Transport 拒绝每个请求，保存时先拦下。
fn validate_header_lines(list: &[String]) -> Result<(), String> {
    const TCHAR: &[u8] = b"!#$%&'*+-.^_`|~";
    for header in list {
        let Some((name, value)) = header.split_once(':') else {
            return Err(format!("请求头格式应为 Key: Value，实际 {header:?}"));
        };
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() {
            return Err(format!("请求头格式应为 Key: Value，实际 {header:?}"));
        }
        if !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || TCHAR.contains(&byte))
        {
            return Err(format!("请求头名称 {name:?} 含有非法字符"));
        }
        if !value.bytes().all(|byte| {
            byte == b'\t' || byte == b' ' || (0x21..=0x7e).contains(&byte) || byte >= 0x80
        }) {
            return Err(format!("请求头 {name} 的值含有非法字符"));
        }
    }
    Ok(())
}

/// 与 Go `httpguts.ValidHeaderFieldName` 一致：请求头名称须为合法 token。
fn valid_header_field_name(name: &str) -> bool {
    const TCHAR: &[u8] = b"!#$%&'*+-.^_`|~";
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || TCHAR.contains(&byte))
}

/// 与 Go `textproto.CanonicalMIMEHeaderKey` 一致：连字符后的首字母大写，其余小写。
fn canonical_mime_header_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for ch in name.chars() {
        if upper {
            out.extend(ch.to_uppercase());
        } else {
            out.extend(ch.to_lowercase());
        }
        upper = ch == '-';
    }
    out
}

/// 与 Go `headerVariantKey` 一致：大小写不敏感，`-` 与 `_` 视为相同。
fn header_variant_key(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// 与 Go `forbiddenUserHeaders` 一致：不能用来传递身份信息的请求头。
fn is_forbidden_identity_header(name: &str) -> bool {
    const FORBIDDEN: &[&str] = &[
        "Host",
        "Cookie",
        "Authorization",
        "Proxy-Authorization",
        "Content-Length",
        "Content-Type",
        "Transfer-Encoding",
        "Connection",
        "Upgrade",
        "Te",
        "Trailer",
        "Keep-Alive",
        "Proxy-Connection",
        "X-Forwarded-For",
        "X-Forwarded-Host",
        "X-Forwarded-Proto",
        "X-Forwarded-Port",
        "X-Real-Ip",
        "X-Real-Port",
        "X-Forwarded-For-Port",
    ];
    let key = header_variant_key(name);
    FORBIDDEN.iter().any(|item| header_variant_key(item) == key)
}

/// 与 Go `routeUserKey` 一致：第三方登录标识不区分大小写，站点用户保持原样。
fn route_user_key(name: &str) -> String {
    if name.contains(':') {
        name.to_ascii_lowercase()
    } else {
        name.to_owned()
    }
}

fn redirect_part_index(name: &str, prefix: &str) -> bool {
    let Some(index) = name.strip_prefix(prefix) else {
        return false;
    };
    !index.is_empty()
        && index.bytes().all(|byte| byte.is_ascii_digit())
        && index
            .parse::<usize>()
            .is_ok_and(|value| value >= 1 && value.to_string() == index)
}

/// Go `sampleVar` 的保存期示例值：变量替换后只需能解析为完整 URL。
fn redirect_sample_var(name: &str) -> Result<Option<String>, String> {
    let known = match name {
        "host" => "example.com",
        "port" => "443",
        "hostAndPort" => "example.com:443",
        "path" => "/a",
        "PATH" => "a",
        "args" => "?b=1",
        "Args" => "b=1",
        "ClientIP" | "RemoteIP" => "192.0.2.1",
        "time" => "2006-01-02%2015:04:05",
        "1" => "a",
        _ => "",
    };
    if !known.is_empty() {
        return Ok(Some(known.to_owned()));
    }
    if redirect_part_index(name, "domainPart") || redirect_part_index(name, "pathPart") {
        return Ok(Some("a".to_owned()));
    }
    if let Some(rule) = name.strip_prefix("STUN_") {
        for (suffix, value) in [
            ("_PORT", "40000"),
            ("_IP", "192.0.2.1"),
            ("_ADDR", "192.0.2.1:40000"),
        ] {
            if rule
                .strip_suffix(suffix)
                .is_some_and(|prefix| !prefix.is_empty())
            {
                return Ok(Some(value.to_owned()));
            }
        }
    }
    if let Ok(index) = name.parse::<i64>() {
        if index > 1 {
            return Err(format!("站点域名只支持一个通配符，不能使用 {{{index}}}"));
        }
    }
    Ok(None)
}

/// Go `expandVars` 的等价实现：未知变量原样保留，取离 `}` 最近的 `{`。
fn expand_redirect_vars(template: &str) -> Result<String, String> {
    if !template.contains('{') {
        return Ok(template.to_owned());
    }
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    loop {
        let Some(start) = rest.find('{') else {
            out.push_str(rest);
            break;
        };
        let Some(relative_end) = rest[start..].find('}') else {
            out.push_str(rest);
            break;
        };
        let end = start + relative_end;
        if let Some(inner) = rest[start..end].rfind('{') {
            if inner > 0 {
                let split = start + inner;
                out.push_str(&rest[..split]);
                rest = &rest[split..];
                continue;
            }
        }
        out.push_str(&rest[..start]);
        let name = &rest[start + 1..end];
        match redirect_sample_var(name)? {
            Some(value) => out.push_str(&value),
            None => out.push_str(&rest[start..=end]),
        }
        rest = &rest[end + 1..];
    }
    Ok(out)
}

/// 纯 std 的 scheme + host 校验：与 Go `url.Parse` 的这两项判断一致，不限制协议。
fn has_redirect_scheme_and_host(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    {
        return false;
    }
    let Some(host) = rest.split(['/', '?', '#']).next() else {
        return false;
    };
    !host.is_empty() && !host.contains(['{', '}', ' ', '\\'])
}

fn has_http_scheme_and_host(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https") {
        return false;
    }
    let Some(host) = rest.split(['/', '?', '#']).next() else {
        return false;
    };
    !host.is_empty() && !host.contains(['{', '}', ' ', '\\'])
}

fn clean_list(values: &[String]) -> Vec<String> {
    values
        .iter()
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Go `thirdauth.ValidateEntries`：支持行尾 ` #备注`，要求提供方与标识均非空。
fn validate_oauth_entries(entries: &[String]) -> Result<(), String> {
    for entry in entries {
        let trimmed = entry
            .split_once(" #")
            .map_or(entry.as_str(), |(value, _)| value)
            .trim();
        let valid = trimmed.split_once(':').is_some_and(|(provider, identity)| {
            !provider.trim().is_empty() && !identity.trim().is_empty()
        });
        if !valid {
            return Err(format!("第三方身份格式应为 提供方:标识，实际 {entry:?}"));
        }
    }
    Ok(())
}

/// Go `hashSiteUsers`：明文转 bcrypt，已有合法哈希保持不变。
fn hash_site_users(users: &mut [String]) -> Result<(), String> {
    for entry in &*users {
        let Some((name, _)) = entry.split_once(':') else {
            return Err(format!("用户格式应为 用户名:密码，实际 {entry:?}"));
        };
        if name.is_empty() {
            return Err(format!("用户格式应为 用户名:密码，实际 {entry:?}"));
        }
    }
    for entry in users.iter_mut() {
        let (name, password) = entry.split_once(':').expect("用户格式已校验");
        let stored = if password.is_empty() || password == SECRET_MASK {
            return Err(format!("请为站点用户 {name} 设置密码"));
        } else if password.starts_with("$2") {
            if !gately_auth::is_valid_bcrypt_hash(password) {
                return Err(format!("站点用户 {name} 的密码哈希无效"));
            }
            password.to_owned()
        } else if password.len() > 72 {
            return Err(format!("站点用户 {name} 的密码不能超过 72 字节"));
        } else {
            // Go bcrypt.DefaultCost，与共享用户保持一致。
            gately_auth::hash_bcrypt_with_cost(password, 10)?
        };
        *entry = format!("{name}:{stored}");
    }
    Ok(())
}

impl Site {
    /// Go `Site.fillDefaults`。
    pub fn fill_defaults(&mut self) {
        if self.type_.is_empty() {
            self.type_ = TYPE_PROXY.to_owned();
        }
        match self.type_.as_str() {
            TYPE_REDIRECT if self.redirect_code == 0 => self.redirect_code = 302,
            TYPE_TEXT => {
                if self.status_code == 0 {
                    self.status_code = 200;
                }
                if self.content_type.is_empty() {
                    self.content_type = "text/plain; charset=utf-8".to_owned();
                }
            }
            _ => {}
        }
        if self.user_header.is_empty() && !self.identity_headers.is_empty() {
            // 新配置只使用 identityHeaders。
        }
        self.fill_proxy_defaults();
    }

    /// Go `Site.fillProxyDefaults`。
    fn fill_proxy_defaults(&mut self) {
        if self.health.enable {
            if self.health.mode.is_empty() {
                self.health.mode = "http".to_owned();
            }
            if self.health.mode == "http" && self.health.path.is_empty() {
                self.health.path = "/".to_owned();
            }
            if self.health.interval == 0 {
                self.health.interval = 10;
            }
            if self.health.timeout == 0 {
                self.health.timeout = 3;
            }
            if self.health.fails == 0 {
                self.health.fails = 3;
            }
            if self.health.passes == 0 {
                self.health.passes = 2;
            }
        }
        if self.rate_limit.enable && self.rate_limit.rate > 0.0 && self.rate_limit.burst == 0 {
            self.rate_limit.burst = self.rate_limit.rate as i64 + 1;
        }
        if self.cache.enable && self.cache.max_mb == 0 {
            self.cache.max_mb = 64;
        }
    }

    /// Go `Site.validateProxyExtras`。
    fn validate_proxy_extras(&mut self) -> Result<(), String> {
        self.fill_proxy_defaults();
        if !matches!(
            self.lb_policy.as_str(),
            "" | LB_RANDOM | LB_IP_HASH | LB_LEAST_CONN
        ) {
            return Err(format!("未知的负载均衡策略 {:?}", self.lb_policy));
        }
        self.timeouts.validate()?;

        self.upstream_proxy = normalize_proxy(&self.upstream_proxy);
        if self.upstream_proxy == "direct" {
            self.upstream_proxy.clear();
        }
        validate_proxy(&self.upstream_proxy)?;

        if self.health.enable {
            if !matches!(self.health.mode.as_str(), "http" | "tcp") {
                return Err(format!("未知的健康检查方式 {:?}", self.health.mode));
            }
            if self.health.mode == "http" && !self.health.path.starts_with('/') {
                return Err("健康检查路径需以 / 开头".into());
            }
            if !(1..=3600).contains(&self.health.interval)
                || !(1..=60).contains(&self.health.timeout)
                || !(1..=20).contains(&self.health.fails)
                || !(1..=20).contains(&self.health.passes)
            {
                return Err(
                    "健康检查参数超出范围（间隔 1-3600 秒、超时 1-60 秒、次数 1-20）".into(),
                );
            }
        }
        if self.rate_limit.enable {
            if self.rate_limit.rate <= 0.0 && self.rate_limit.max_conns <= 0 {
                return Err("限流需要设置每秒请求数或并发上限".into());
            }
            if self.rate_limit.rate < 0.0
                || self.rate_limit.max_conns < 0
                || self.rate_limit.burst < 0
            {
                return Err("限流参数不能为负数".into());
            }
        }
        if self.cache.enable {
            if !(0..=MAX_CACHE_TTL).contains(&self.cache.ttl) {
                return Err("缓存时间需在 0 到 30 天之间".into());
            }
            if !(1..=4096).contains(&self.cache.max_mb) {
                return Err("缓存容量需在 1 到 4096 MB 之间".into());
            }
            self.cache.validate()?;
        }
        for rewrite in &mut self.rewrites {
            rewrite.pattern = rewrite.pattern.trim().to_owned();
            if rewrite.pattern.is_empty() || regex::Regex::new(&rewrite.pattern).is_err() {
                return Err(format!(
                    "重写规则 {:?} 不是有效的正则表达式",
                    rewrite.pattern
                ));
            }
            if rewrite.to.is_empty() {
                return Err(format!("重写规则 {:?} 缺少目标", rewrite.pattern));
            }
            if rewrite.redirect {
                if rewrite.code == 0 {
                    rewrite.code = 302;
                }
                if !matches!(rewrite.code, 301 | 302 | 307 | 308) {
                    return Err("重定向状态码只能是 301/302/307/308".into());
                }
            } else if !rewrite.to.starts_with('/') {
                return Err(format!("重写目标 {:?} 需以 / 开头", rewrite.to));
            }
        }
        Ok(())
    }

    /// Go `Site.validateSiteFiles`：robots.txt 与 favicon 校验。
    fn validate_site_files(&mut self) -> Result<(), String> {
        self.robots = self.robots.trim().to_owned();
        match self.robots.as_str() {
            "" | "disallow" => self.robots_text.clear(),
            "custom" => {
                self.robots_text = self.robots_text.replace("\r\n", "\n");
                if self.robots_text.trim().is_empty() {
                    return Err("自定义 robots.txt 的内容不能为空".into());
                }
                if self.robots_text.len() > MAX_ROBOTS_TEXT {
                    return Err("自定义 robots.txt 内容过长（上限 16 KB）".into());
                }
                if self.robots_text.contains('\0') {
                    return Err("自定义 robots.txt 需为 UTF-8 文本".into());
                }
                if !self.robots_text.ends_with('\n') {
                    self.robots_text.push('\n');
                }
            }
            _ => return Err("robots.txt 设置无效".into()),
        }
        self.favicon = self.favicon.trim().to_owned();
        if !self.favicon.is_empty() {
            validate_favicon(&self.favicon)?;
        }
        Ok(())
    }

    /// Go `Site.probeHost`：探测域名须规范化且属于本站点的非通配域名。
    fn probe_host(&self, raw: &str) -> Result<String, String> {
        let raw = raw.trim();
        if raw.is_empty() {
            return Ok(String::new());
        }
        let (host, ok) = gately_hostname::normalize_pattern(raw);
        if !ok || host.is_empty() || host.len() > MAX_PROBE_HOST || host.contains(['*', '/']) {
            return Err(format!("探测域名 {raw:?} 格式错误"));
        }
        for domain in &self.domains {
            if domain != "*" && crate::runtime::match_domain(domain, &host) > 0 {
                return Ok(host);
            }
        }
        Err(format!("探测域名 {host} 需要添加到本站点的域名中"))
    }

    /// Go `Site.validateKnock`：准入、局域网免敲门与放行入口的保存期语义。
    fn validate_knock(&mut self, is_default: bool) -> Result<(), String> {
        self.knock = self.knock.trim().to_owned();
        if self.knock.is_empty() {
            self.knock_lan = false;
        }
        if !self.knock_lan {
            self.knock_lan_cidrs.clear();
        }
        self.knock_lan_cidrs = trim_list(&self.knock_lan_cidrs);
        gately_iplist::parse_prefixes(&self.knock_lan_cidrs).map_err(|error| error.0)?;

        let grant = &mut self.knock_grant;
        grant.rule = grant.rule.trim().to_owned();
        if grant.rule.is_empty() {
            *grant = KnockGrant::default();
            return Ok(());
        }
        if is_default {
            return Err("默认站点不能作为放行入口".into());
        }
        if !self.basic_auth && !self.web_auth {
            return Err("放行入口需要启用基本认证或网页认证".into());
        }
        if grant.rule == self.knock {
            return Err("放行入口不能要求同一条敲门规则的准入，否则未放行的访客无法登录".into());
        }
        if grant.minutes == 0 {
            grant.minutes = DEFAULT_KNOCK_MINUTES;
        }
        if !(MIN_KNOCK_MINUTES..=MAX_KNOCK_MINUTES).contains(&grant.minutes) {
            return Err(format!(
                "放行时长应在 {MIN_KNOCK_MINUTES}～{MAX_KNOCK_MINUTES} 分钟之间"
            ));
        }
        if grant.v6_prefix == 0 {
            grant.v6_prefix = DEFAULT_KNOCK_V6_PREFIX;
        }
        if !(MIN_KNOCK_V6_PREFIX..=128).contains(&grant.v6_prefix) {
            return Err(format!(
                "IPv6 放行的前缀长度应在 {MIN_KNOCK_V6_PREFIX}～128 之间"
            ));
        }

        let probe_v4 = std::mem::take(&mut self.knock_grant.probe_v4);
        let probe_v4 = self.probe_host(&probe_v4)?;
        self.knock_grant.probe_v4 = probe_v4;
        let probe_v6 = std::mem::take(&mut self.knock_grant.probe_v6);
        let probe_v6 = self.probe_host(&probe_v6)?;
        self.knock_grant.probe_v6 = probe_v6;
        if !self.knock_grant.probe_v4.is_empty()
            && self.knock_grant.probe_v4 == self.knock_grant.probe_v6
        {
            return Err("IPv4 与 IPv6 探测域名不能相同".into());
        }
        Ok(())
    }

    /// 与 Go `Site.identityHeaders` 一致：旧版 UserHeader 视为一行“用户名”身份头。
    fn identity_headers(&self) -> Vec<IdentityHeader> {
        if self.user_header.trim().is_empty() {
            return self.identity_headers.clone();
        }
        for header in &self.identity_headers {
            if header_variant_key(header.header.trim())
                == header_variant_key(self.user_header.trim())
            {
                return self.identity_headers.clone();
            }
        }
        let mut out = Vec::with_capacity(self.identity_headers.len() + 1);
        out.push(IdentityHeader {
            header: self.user_header.trim().to_owned(),
            field: "user".to_owned(),
        });
        out.extend(self.identity_headers.iter().cloned());
        out
    }

    /// Go `Site.validateIdentityHeaders`：整理并校验身份请求头。
    fn validate_identity_headers(&mut self) -> Result<(), String> {
        self.user_header = self.user_header.trim().to_owned();
        for header in &self.identity_headers {
            if !self.user_header.is_empty()
                && header_variant_key(header.header.trim()) == header_variant_key(&self.user_header)
                && header.field.trim() != "user"
            {
                return Err(format!("身份请求头 {} 重复", header.header.trim()));
            }
        }
        let list = self.identity_headers();
        self.user_header.clear();
        if list.len() > MAX_IDENTITY_HEADERS {
            return Err(format!("身份请求头最多 {MAX_IDENTITY_HEADERS} 条"));
        }
        let mut configured: HashMap<String, String> = HashMap::new();
        for line in &self.request_headers {
            let name = line.split_once(':').map_or(line.as_str(), |(name, _)| name);
            configured.insert(header_variant_key(name.trim()), String::new());
        }
        for location in &self.locations {
            for line in &location.request_headers {
                let name = line.split_once(':').map_or(line.as_str(), |(name, _)| name);
                let key = header_variant_key(name.trim());
                configured
                    .entry(key)
                    .or_insert_with(|| location.prefix.clone());
            }
        }
        let mut out = Vec::with_capacity(list.len());
        let mut seen = HashSet::new();
        for (index, mut header) in list.into_iter().enumerate() {
            header.header = header.header.trim().to_owned();
            header.field = header.field.trim().to_owned();
            if header.header.is_empty() {
                return Err(format!("第 {} 条身份请求头需要填写请求头名称", index + 1));
            }
            if !valid_header_field_name(&header.header) {
                return Err(format!("身份请求头 {:?} 无效", header.header));
            }
            header.header = canonical_mime_header_key(&header.header);
            if is_forbidden_identity_header(&header.header) {
                return Err(format!("不能用 {} 传递身份信息", header.header));
            }
            let needs_shared = match header.field.as_str() {
                "user" => false,
                "email" | "name" | "groups" => true,
                _ => {
                    return Err(format!(
                        "身份请求头 {} 的字段 {:?} 无效",
                        header.header, header.field
                    ))
                }
            };
            if needs_shared && !self.shared_users && self.forward_auth.url.is_empty() {
                return Err("传递邮箱、显示名或分组需要启用共享用户或转发认证".into());
            }
            let key = header_variant_key(&header.header);
            if !seen.insert(key.clone()) {
                return Err(format!("身份请求头 {} 重复", header.header));
            }
            if let Some(prefix) = configured.get(&key) {
                if prefix.is_empty() {
                    return Err(format!(
                        "身份请求头 {} 与站点的请求头设置冲突",
                        header.header
                    ));
                }
                return Err(format!(
                    "身份请求头 {} 与分路径规则 {} 的请求头设置冲突",
                    header.header, prefix
                ));
            }
            out.push(header);
        }
        self.identity_headers = out;
        Ok(())
    }

    /// Go `Site.validateLocations`：分路径后端校验。
    fn validate_locations(&mut self) -> Result<(), String> {
        if self.locations.is_empty() {
            return Ok(());
        }
        if self.type_ != TYPE_PROXY {
            return Err("分路径后端仅适用于反向代理站点".into());
        }
        let mut seen = HashSet::new();
        for location in &mut self.locations {
            location.prefix = location.prefix.trim().to_owned();
            if !location.prefix.starts_with('/') || location.prefix.contains([' ', '?', '#']) {
                return Err(format!(
                    "路径前缀 {:?} 需以 / 开头且不含空格、? 或 #",
                    location.prefix
                ));
            }
            if !seen.insert(location.prefix.clone()) {
                return Err(format!("路径前缀 {} 重复", location.prefix));
            }
            location.targets = clean_list(&location.targets);
            for target in &location.targets {
                crate::runtime::parse_upstream(target)?;
            }
            location.request_headers = clean_list(&location.request_headers);
            validate_header_lines(&location.request_headers)?;
            if location.targets.is_empty()
                && location.request_headers.is_empty()
                && !location.strip_prefix
            {
                return Err(format!(
                    "路径 {} 需要填写后端、请求头、h2c 设置或开启去掉前缀",
                    location.prefix
                ));
            }
        }
        Ok(())
    }

    /// Go `Site.validateUserRoutes`：按用户分流规则校验。
    fn validate_user_routes(&mut self) -> Result<(), String> {
        self.user_header = self.user_header.trim().to_owned();
        if self.user_routes.is_empty() && self.identity_headers().is_empty() {
            self.identity_headers.clear();
            return Ok(());
        }
        match self.type_.as_str() {
            TYPE_PROXY => {}
            TYPE_REDIRECT | TYPE_STATIC | TYPE_PANEL | TYPE_TEXT => {
                if self.user_routes.is_empty() {
                    return Err("非反向代理站点需要先添加按用户分流规则才能传递身份信息".into());
                }
            }
            _ => return Err("按用户分流与传递身份信息不适用于断开连接站点".into()),
        }
        if !self.basic_auth && !self.web_auth && self.forward_auth.url.is_empty() {
            return Err("按用户分流与传递身份信息需要先启用基本认证、网页认证或转发认证".into());
        }
        self.validate_identity_headers()?;
        let mut seen = HashSet::new();
        for (index, route) in self.user_routes.iter_mut().enumerate() {
            route.users = clean_list(&route.users);
            route.targets = clean_list(&route.targets);
            if route.users.is_empty() {
                return Err(format!("第 {} 条按用户分流规则需要填写用户", index + 1));
            }
            if route.targets.is_empty() {
                return Err(format!("第 {} 条按用户分流规则需要填写后端", index + 1));
            }
            for name in &route.users {
                if !seen.insert(route_user_key(name)) {
                    return Err(format!("用户 {} 出现在多条按用户分流规则中", name));
                }
            }
            for target in &route.targets {
                crate::runtime::parse_upstream(target)?;
            }
        }
        Ok(())
    }

    /// Go `Site.validateAccess`：国家过滤、路径规则与认证互斥。
    fn validate_access(&mut self) -> Result<(), String> {
        if !matches!(self.country_mode.as_str(), "" | "allow" | "deny") {
            return Err(format!("未知的国家过滤模式 {:?}", self.country_mode));
        }
        let mut codes: Vec<String> = Vec::new();
        let mut seen_countries = HashSet::new();
        for country in &self.countries {
            let code = country.trim().to_uppercase();
            if code.is_empty() || !seen_countries.insert(code.clone()) {
                continue;
            }
            if code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_uppercase()) {
                return Err(format!(
                    "国家代码 {:?} 无效，需为两位 ISO 代码（如 CN、US）",
                    code
                ));
            }
            codes.push(code);
        }
        self.countries = codes;
        if !self.country_mode.is_empty() && self.countries.is_empty() {
            return Err("启用国家过滤时至少填写一个国家代码".into());
        }

        let mut seen_prefixes = HashSet::new();
        for rule in &mut self.rules {
            rule.prefix = rule.prefix.trim().to_owned();
            if !rule.prefix.starts_with('/') {
                return Err(format!("路径规则 {:?} 需以 / 开头", rule.prefix));
            }
            if rule.prefix != "/" {
                while rule.prefix.ends_with('/') {
                    rule.prefix.pop();
                }
            }
            if !seen_prefixes.insert(rule.prefix.clone()) {
                return Err(format!("路径规则 {} 重复", rule.prefix));
            }
            if !matches!(rule.auth.as_str(), "" | "off" | "on") {
                return Err(format!("路径规则 {} 的认证设置无效", rule.prefix));
            }
            if !gately_iplist::valid_mode(&rule.ip_mode) {
                return Err(format!("路径规则 {} 的访问控制模式无效", rule.prefix));
            }
            rule.ip_list = clean_list(&rule.ip_list);
            rule.ip_sets = trim_list(&rule.ip_sets);
            if !rule.ip_list.is_empty() {
                gately_iplist::parse_prefixes(&rule.ip_list)
                    .map_err(|error| format!("路径规则 {}: {}", rule.prefix, error.0))?;
            }
        }

        let has_auth = self.basic_auth || self.web_auth || !self.forward_auth.url.trim().is_empty();
        if self.pass_auth_cookies && has_auth {
            return Err(
                "转发 Gately 登录 Cookie 时本站点不能启用认证，认证由后端 Gately 负责".into(),
            );
        }
        if self.admin_pass && !self.basic_auth && !self.web_auth {
            self.admin_pass = false;
        }
        if self.trust_auth_users && !self.basic_auth && !self.web_auth {
            self.trust_auth_users = false;
        }
        if self.trust_backend_auth && (has_auth || self.type_ != TYPE_PROXY) {
            self.trust_backend_auth = false;
        }
        if self.auth_optional && !has_auth {
            return Err("仅对指定路径认证需要先启用基本认证、网页认证或转发认证".into());
        }
        if !self.share_links.is_empty() && !has_auth {
            return Err("分享链接用于绕过认证，请先启用基本认证、网页认证或转发认证".into());
        }
        let mut keys: HashSet<String> = HashSet::new();
        let mut tokens: HashSet<String> = HashSet::new();
        for link in &mut self.share_links {
            link.name = link.name.trim().to_owned();
            if link.key.is_empty() || keys.contains(&link.key) {
                link.key = random_token()[..8].to_owned();
            }
            keys.insert(link.key.clone());
            if link.token.chars().count() < 16 {
                link.token = random_token();
            }
            if tokens.contains(&link.token) {
                return Err(format!("分享链接 {} 的令牌重复", link.name));
            }
            tokens.insert(link.token.clone());
            if link.max_uses < 0 {
                return Err("可用次数不能为负数".into());
            }
            link.path_prefix = link.path_prefix.trim().to_owned();
            if !link.path_prefix.is_empty() && !link.path_prefix.starts_with('/') {
                return Err(format!("分享链接路径 {:?} 需以 / 开头", link.path_prefix));
            }
        }
        Ok(())
    }

    /// Go `Site.validate` 的纯配置部分（不涉及静态目录与哈希转换）。
    pub fn validate(&mut self) -> Result<(), String> {
        self.validate_inner(None)
    }

    /// Go `Site.validate(isDefault)` 的保存期语义。
    pub fn validate_for_save(&mut self, is_default: bool) -> Result<(), String> {
        self.validate_inner(Some(is_default))
    }

    fn validate_inner(&mut self, is_default: Option<bool>) -> Result<(), String> {
        self.name = self.name.trim().to_owned();
        self.fill_defaults();
        if is_default == Some(true) {
            self.group.clear();
        }
        self.group = self.group.trim().to_owned();
        if self.group.chars().count() > 64 {
            return Err("分组名称不能超过 64 个字符".into());
        }
        let mut domains = Vec::new();
        for raw in &self.domains {
            let (normalized, ok) = gately_hostname::normalize_pattern(raw.trim());
            if !ok {
                return Err(format!("域名 {:?} 格式错误", raw.trim()));
            }
            if !normalized.is_empty() && !domains.contains(&normalized) {
                domains.push(normalized);
            }
        }
        self.domains = domains;
        if let Some(is_default) = is_default {
            if !is_default && self.type_ == TYPE_CLOSE {
                self.error_page = ErrorPageOptions::default();
            }
            if !is_default && self.domains.is_empty() {
                return Err("至少填写一个域名".into());
            }
        }
        match self.type_.as_str() {
            TYPE_PROXY => {
                self.targets = clean_list(&self.targets);
                if self.targets.is_empty() {
                    return Err("请填写后端地址".into());
                }
                for target in &self.targets {
                    crate::runtime::parse_upstream(target)?;
                }
            }
            TYPE_REDIRECT => {
                self.redirect_to = self.redirect_to.trim().to_owned();
                let sample = expand_redirect_vars(&self.redirect_to)?;
                if !has_redirect_scheme_and_host(&sample) {
                    return Err("重定向地址需为完整 URL".into());
                }
                if !matches!(self.redirect_code, 301 | 302 | 307 | 308) {
                    return Err("重定向状态码只能是 301/302/307/308".into());
                }
            }
            TYPE_TEXT => {
                if !(100..=599).contains(&self.status_code) {
                    return Err("状态码无效".into());
                }
            }
            TYPE_PANEL => {
                self.panel = self.panel.trim().to_owned();
                if self.panel.is_empty() {
                    return Err("请选择导航面板".into());
                }
            }
            TYPE_STATIC => {
                if !std::path::Path::new(&self.root).is_absolute() {
                    return Err("静态文件目录需为绝对路径".into());
                }
                fsperm::check_exposable(&self.root)?;
                self.not_found_page = self.not_found_page.trim().to_owned();
                if self.not_found_page.contains("..") {
                    return Err("404 页面需为站点目录内的相对路径".into());
                }
            }
            TYPE_CLOSE => return Ok(()),
            other => return Err(format!("未知的站点类型 {other:?}")),
        }
        self.users = clean_list(&self.users);
        self.oauth_users = clean_list(&self.oauth_users);
        if self.basic_auth && self.users.is_empty() && !self.shared_users {
            return Err("启用基本认证时至少添加一个用户".into());
        }
        if self.web_auth
            && self.users.is_empty()
            && self.oauth_users.is_empty()
            && !self.shared_users
        {
            return Err("启用网页认证时至少添加一个用户或第三方登录身份".into());
        }
        validate_oauth_entries(&self.oauth_users)?;
        self.forward_auth.validate()?;
        if !self.forward_auth.url.is_empty() && (self.basic_auth || self.web_auth) {
            return Err("转发认证不能与基本认证、网页认证同时启用".into());
        }
        self.validate_locations()?;
        self.validate_user_routes()?;
        hash_site_users(&mut self.users)?;
        if !gately_iplist::valid_mode(&self.ip_mode) {
            return Err(format!("未知的访问控制模式 {:?}", self.ip_mode));
        }
        if !self.ip_list.is_empty() {
            gately_iplist::parse_prefixes(&self.ip_list).map_err(|error| error.0)?;
        }
        self.ip_sets = trim_list(&self.ip_sets);
        self.ip_deny_list = clean_list(&self.ip_deny_list);
        if !self.ip_deny_list.is_empty() {
            gately_iplist::parse_prefixes(&self.ip_deny_list).map_err(|error| error.0)?;
        }
        self.ip_deny_sets = trim_list(&self.ip_deny_sets);
        let mut headers = self.request_headers.clone();
        headers.extend(self.response_headers.iter().cloned());
        validate_header_lines(&headers)?;
        self.client_timeouts.validate()?;
        self.validate_proxy_extras()?;
        self.login_style = self.login_style.trim().to_owned();
        if !self.login_style.is_empty()
            && self.login_style != LOGIN_STYLE_DEFAULT
            && !LOGIN_STYLE_IDS.contains(&self.login_style.as_str())
        {
            return Err(format!("未知的登录页样式 {:?}", self.login_style));
        }
        self.error_page.validate()?;
        self.validate_site_files()?;
        self.validate_knock(is_default.unwrap_or(false))?;
        self.validate_access()
    }

    /// API 输出的脱敏视图。
    pub fn view(&self) -> Value {
        let mut value = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Some(object) = value.as_object_mut() {
            object.insert(
                "users".into(),
                serde_json::to_value(mask_users(&self.users)).unwrap_or(Value::Null),
            );
            object.insert(
                "upstreamProxy".into(),
                Value::String(mask_url(&self.upstream_proxy)),
            );
        }
        value
    }

    /// 提交时沿用掩码形式的口令。
    pub fn restore_secrets(&mut self, old: &Self) {
        keep_users(&old.users, &mut self.users);
        keep_url_password(&old.upstream_proxy, &mut self.upstream_proxy);
    }

    pub fn label(&self) -> String {
        if !self.name.is_empty() {
            self.name.clone()
        } else if let Some(domain) = self.domains.first() {
            domain.clone()
        } else {
            self.key.clone()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Listener {
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub network: String,
    pub listen_ip: String,
    pub port: i64,
    pub tls: bool,
    pub min_tls: String,
    pub http3: bool,
    pub plain_http: String,
    pub http_port: i64,
    pub http_port_mode: String,
    pub accept_proxy_protocol: bool,
    pub access_scheme: String,
    pub access_port: i64,
    pub auto_firewall: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech: Option<ECHSettings>,
    pub sites: Vec<Site>,
    pub default: Site,
    pub remark: String,
}

impl Listener {
    pub fn fill_defaults(&mut self) {
        if self.network.is_empty() {
            self.network = "tcp".to_owned();
        }
        if self.http_port > 0 && self.http_port_mode.is_empty() {
            self.http_port_mode = if self.tls { "redirect" } else { "serve" }.to_owned();
        }
        for site in &mut self.sites {
            site.fill_defaults();
        }
        self.default.fill_defaults();
    }

    /// Go `Listener.Validate` 的纯配置部分。
    pub fn validate(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_owned();
        self.fill_defaults();
        if !matches!(self.network.as_str(), "tcp" | "tcp4" | "tcp6") {
            return Err(format!("不支持的网络类型 {:?}", self.network));
        }
        self.listen_ip = self
            .listen_ip
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        if !self.listen_ip.is_empty() && self.listen_ip.parse::<std::net::IpAddr>().is_err() {
            return Err(format!("监听地址 {:?} 无效", self.listen_ip));
        }
        if !(1..=65535).contains(&self.port) {
            return Err("监听端口无效".into());
        }
        if self.http3 && !self.tls {
            return Err("HTTP/3 需要同时开启 HTTPS".into());
        }
        if !matches!(self.plain_http.as_str(), "" | "redirect" | "serve") {
            return Err(format!("不支持的明文 HTTP 处理方式 {:?}", self.plain_http));
        }
        if !self.tls {
            self.plain_http.clear();
        }
        if self.http_port != 0 {
            if !(0..=65535).contains(&self.http_port) {
                return Err("HTTP 端口无效".into());
            }
            if self.http_port == self.port {
                return Err("HTTP 端口不能与监听端口相同".into());
            }
            if self.http_port_mode.is_empty() {
                self.http_port_mode = "redirect".to_owned();
            }
            if !matches!(self.http_port_mode.as_str(), "redirect" | "serve") {
                return Err(format!(
                    "不支持的 HTTP 端口处理方式 {:?}",
                    self.http_port_mode
                ));
            }
            if !self.tls {
                self.http_port_mode = "serve".to_owned();
            }
        } else {
            self.http_port_mode.clear();
        }
        if !matches!(self.min_tls.as_str(), "" | "1.0" | "1.1" | "1.2" | "1.3") {
            return Err(format!("不支持的 TLS 版本 {:?}", self.min_tls));
        }
        self.access_scheme = self.access_scheme.trim().to_ascii_lowercase();
        if !matches!(self.access_scheme.as_str(), "" | "http" | "https") {
            return Err(format!("不支持的访问协议 {:?}", self.access_scheme));
        }
        if !(0..=65535).contains(&self.access_port) {
            return Err("访问端口无效".into());
        }
        for (index, site) in self.sites.iter_mut().enumerate() {
            if let Err(error) = site.validate_for_save(false) {
                let label = site.label();
                if label.is_empty() {
                    return Err(format!("第 {} 个站点: {error}", index + 1));
                }
                return Err(format!("站点 {label}: {error}"));
            }
        }
        assign_site_keys(&mut self.sites);
        if self.default.enable {
            self.default
                .validate_for_save(true)
                .map_err(|error| format!("默认站点: {error}"))?;
        } else {
            // 默认站点停用时其错误页设置仍用于未匹配任何站点的 404。
            self.default
                .error_page
                .validate()
                .map_err(|error| format!("默认站点: {error}"))?;
        }
        self.default.key = "default".to_owned();
        self.default.group.clear();
        Ok(())
    }

    /// API 视图：掩码站点用户与后端代理口令。
    pub fn view(&self, error: &str) -> Value {
        let mut value = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Some(object) = value.as_object_mut() {
            object.insert("error".into(), Value::String(error.to_owned()));
            let sites = self.sites.iter().map(Site::view).collect::<Vec<_>>();
            object.insert(
                "sites".into(),
                serde_json::to_value(sites).unwrap_or(Value::Null),
            );
            object.insert(
                "default".into(),
                serde_json::to_value(self.default.view()).unwrap_or(Value::Null),
            );
        }
        value
    }

    pub fn find_site(&self, key: &str) -> Option<&Site> {
        self.sites.iter().find(|site| site.key == key)
    }
}

/// 为未填写或重复的站点分配稳定 key，保留首次出现的唯一 key。
pub fn assign_site_keys(sites: &mut [Site]) {
    let mut used: std::collections::HashSet<String> = sites
        .iter()
        .filter(|s| !s.key.is_empty())
        .map(|s| s.key.clone())
        .collect();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (index, site) in sites.iter_mut().enumerate() {
        if !site.key.is_empty() && seen.insert(site.key.clone()) {
            continue;
        }
        let mut candidate = format!("s{}", index + 1);
        while used.contains(&candidate) {
            candidate.push('_');
        }
        site.key = candidate.clone();
        used.insert(candidate.clone());
        seen.insert(candidate);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuthUser {
    pub id: String,
    pub name: String,
    pub password: String,
    pub display_name: String,
    pub email: String,
    pub groups: Vec<String>,
    pub totp_secret: String,
    pub passkeys: Vec<Value>,
    pub remark: String,
}

pub fn mask_auth_users(users: &[AuthUser]) -> Vec<AuthUser> {
    users
        .iter()
        .map(|user| AuthUser {
            password: mask(&user.password),
            totp_secret: mask(&user.totp_secret),
            ..user.clone()
        })
        .collect()
}

pub fn keep_auth_users(old: &[AuthUser], users: &mut [AuthUser]) {
    for user in users {
        let previous = old
            .iter()
            .find(|item| !item.id.is_empty() && item.id == user.id)
            .or_else(|| old.iter().find(|item| item.name == user.name));
        if let Some(previous) = previous {
            keep_secret(&previous.password, &mut user.password);
            keep_secret(&previous.totp_secret, &mut user.totp_secret);
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OAuthProvider {
    pub key: String,
    pub name: String,
    #[serde(rename = "type")]
    pub type_: String,
    pub client_id: String,
    pub client_secret: String,
    pub issuer: String,
    pub auth_url: String,
    pub token_url: String,
    pub user_info_url: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OIDCClient {
    pub id: String,
    pub secret: String,
    pub name: String,
    pub public: bool,
    pub redirect_uris: Vec<String>,
    pub allow: Vec<String>,
    pub remark: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OIDCSettings {
    pub enable: bool,
    pub issuer: String,
    pub signing_key: String,
    pub clients: Vec<OIDCClient>,
}

pub fn mask_oidc(oidc: &OIDCSettings) -> OIDCSettings {
    OIDCSettings {
        signing_key: mask(&oidc.signing_key),
        clients: oidc
            .clients
            .iter()
            .map(|client| OIDCClient {
                secret: mask(&client.secret),
                ..client.clone()
            })
            .collect(),
        ..oidc.clone()
    }
}

pub fn keep_oidc(old: &OIDCSettings, updated: &mut OIDCSettings) {
    keep_secret(&old.signing_key, &mut updated.signing_key);
    for client in &mut updated.clients {
        if let Some(previous) = old.clients.iter().find(|item| item.id == client.id) {
            keep_secret(&previous.secret, &mut client.secret);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub enable: bool,
    pub trusted_proxies: Vec<String>,
    #[serde(alias = "realIPFrom")]
    pub real_ip_from: Vec<String>,
    #[serde(alias = "realIPHeaders")]
    pub real_ip_headers: Vec<String>,
    pub real_port_header: String,
    pub auth_secret: String,
    pub oauth_providers: Vec<OAuthProvider>,
    pub oauth_callback_base: String,
    pub auto_ban_seconds: i64,
    pub auth_users: Vec<AuthUser>,
    pub sso_domains: Vec<String>,
    pub sso_domain: String,
    pub oidc: OIDCSettings,
    pub self_service_password: bool,
    pub passkey_login: bool,
    pub auth_marker_key: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: true,
            trusted_proxies: Vec::new(),
            real_ip_from: Vec::new(),
            real_ip_headers: vec!["X-Forwarded-For".into(), "X-Real-IP".into()],
            real_port_header: String::new(),
            auth_secret: String::new(),
            oauth_providers: Vec::new(),
            oauth_callback_base: String::new(),
            auto_ban_seconds: 0,
            auth_users: Vec::new(),
            sso_domains: Vec::new(),
            sso_domain: String::new(),
            oidc: OIDCSettings::default(),
            self_service_password: false,
            passkey_login: false,
            auth_marker_key: String::new(),
        }
    }
}

impl Settings {
    pub fn normalize(&mut self) {
        if !self.sso_domain.is_empty() && !self.sso_domains.contains(&self.sso_domain) {
            self.sso_domains.push(std::mem::take(&mut self.sso_domain));
        } else {
            self.sso_domain.clear();
        }
        self.trusted_proxies = trim_list(&self.trusted_proxies);
        self.real_ip_from = trim_list(&self.real_ip_from);
        self.real_ip_headers = trim_list(&self.real_ip_headers);
        self.sso_domains = trim_list(&self.sso_domains);
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.trusted_proxies.is_empty() {
            gately_iplist::parse_prefixes(&self.trusted_proxies).map_err(|error| error.0)?;
        }
        if !self.real_ip_from.is_empty() {
            gately_iplist::parse_prefixes(&self.real_ip_from).map_err(|error| error.0)?;
        }
        if !(0..=30 * 24 * 3600).contains(&self.auto_ban_seconds) {
            return Err("自动封禁时长需在 0 到 30 天之间".into());
        }
        if !self.auth_marker_key.trim().is_empty()
            && self.auth_marker_key.trim().chars().count() < 16
        {
            return Err("认证标记密钥至少 16 个字符".into());
        }
        for domain in &self.sso_domains {
            if domain.is_empty() || domain.starts_with('.') || domain.contains("//") {
                return Err(format!("单点登录域名 {domain:?} 无效"));
            }
        }
        Ok(())
    }

    /// API 视图：不输出签名密钥，掩码其余密钥。
    pub fn view(&self) -> Self {
        let mut out = self.clone();
        out.auth_secret.clear();
        out.auth_marker_key = mask(&self.auth_marker_key);
        out.auth_users = mask_auth_users(&self.auth_users);
        out.oauth_providers = self
            .oauth_providers
            .iter()
            .map(|provider| OAuthProvider {
                client_secret: mask(&provider.client_secret),
                ..provider.clone()
            })
            .collect();
        out.oidc = mask_oidc(&self.oidc);
        out.sso_domain.clear();
        out
    }

    /// 提交时沿用掩码形式的密钥；签名密钥始终沿用旧值。
    pub fn restore_secrets(&mut self, old: &Self) {
        self.auth_secret = old.auth_secret.clone();
        keep_secret(&old.auth_marker_key, &mut self.auth_marker_key);
        self.auth_marker_key = self.auth_marker_key.trim().to_owned();
        keep_auth_users(&old.auth_users, &mut self.auth_users);
        keep_oidc(&old.oidc, &mut self.oidc);
        for provider in &mut self.oauth_providers {
            if let Some(previous) = old
                .oauth_providers
                .iter()
                .find(|item| item.key == provider.key)
            {
                keep_secret(&previous.client_secret, &mut provider.client_secret);
            }
        }
    }
}

fn trim_list(values: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for value in values {
        let value = value.trim();
        if !value.is_empty() && !out.iter().any(|item: &String| item == value) {
            out.push(value.to_owned());
        }
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IPList {
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub url: String,
    pub proxy: String,
    pub refresh_hours: i64,
    pub remark: String,
    pub updated_at: String,
    pub count: i64,
}

impl IPList {
    pub fn validate(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err("名称不能为空".into());
        }
        self.url = self.url.trim().to_owned();
        if !self.url.starts_with("http://") && !self.url.starts_with("https://") {
            return Err("下载地址需以 http(s):// 开头".into());
        }
        self.proxy = normalize_proxy(&self.proxy);
        validate_proxy(&self.proxy)?;
        if self.refresh_hours == 0 {
            self.refresh_hours = 24;
        }
        if !(1..=720).contains(&self.refresh_hours) {
            return Err("刷新间隔应为 1~720 小时".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ErrorPage {
    pub key: String,
    pub name: String,
    pub html: String,
    pub file: String,
    pub source: String,
    pub remark: String,
    pub updated_at: String,
}

/// 与 Go `filepath.Clean` 一致地折叠 `.` 与 `..`，供页面文件路径校验使用。
fn clean_error_page_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut cleaned = std::path::PathBuf::new();
    for component in std::path::Path::new(path).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    cleaned.to_string_lossy().into_owned()
}

impl ErrorPage {
    pub fn validate(&mut self) -> Result<(), String> {
        self.validate_with_report().map(|_| ())
    }

    /// 与 Go `ErrorPage.validate` 一致：inline 页面清理后写回，file 页面检查文件可用性，
    /// 同时返回可展示给管理员的检查报告。
    pub fn validate_with_report(&mut self) -> Result<CustomPageReport, String> {
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err("名称不能为空".into());
        }
        if self.name.chars().count() > 64 {
            return Err("名称不能超过 64 个字符".into());
        }
        self.remark = self.remark.trim().to_owned();
        if self.remark.chars().count() > 200 {
            return Err("备注不能超过 200 个字符".into());
        }
        match self.source.as_str() {
            "inline" => {
                self.file.clear();
                let (page, report) = crate::runtime::sanitize_custom_page(self.html.as_bytes())?;
                self.html = page;
                Ok(report)
            }
            "file" => {
                self.html.clear();
                self.file = clean_error_page_path(self.file.trim());
                let (_, report) = crate::runtime::read_custom_page_file(&self.file)?;
                Ok(report)
            }
            _ => Err(format!("未知的页面来源 {:?}", self.source)),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PanelLink {
    pub name: String,
    pub url: String,
    pub lan_url: String,
    pub icon: String,
    pub color: String,
    pub description: String,
    pub group: String,
    pub size: String,
    pub alts: Vec<Value>,
    pub auth_only: bool,
    pub mdns: bool,
    pub hide: bool,
    pub hide_name: bool,
    pub hide_desc: bool,
    pub same_tab: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PanelEngine {
    pub name: String,
    pub url: String,
    pub auth_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Panel {
    pub key: String,
    pub name: String,
    pub title: String,
    pub subtitle: String,
    pub description: String,
    pub icon: String,
    pub favicon: String,
    pub background: String,
    pub theme: String,
    pub skin: String,
    pub card_style: String,
    pub columns: i64,
    pub mobile_columns: i64,
    pub gap: i64,
    pub max_width: i64,
    pub icon_size: i64,
    pub bg_blur: i64,
    pub bg_dim: i64,
    pub group: String,
    pub enable: bool,
    pub hide_brand: bool,
    pub hide_footer: bool,
    pub hide_go: bool,
    pub hide_lock: bool,
    pub hide_skin: bool,
    pub hide_app_name: bool,
    pub show_lang: bool,
    pub group_count: bool,
    pub alt_badge: bool,
    pub fold_net: bool,
    pub footer: String,
    pub footer_url: String,
    pub home_icon: String,
    pub default_engine: i64,
    pub lan_cidrs: Vec<String>,
    pub auth_groups: Vec<String>,
    pub links: Vec<PanelLink>,
    pub engines: Vec<PanelEngine>,
    pub remark: String,
}

impl Panel {
    pub fn validate(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err("面板名称不能为空".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LoginPage {
    pub style: String,
    pub color: String,
    pub background: String,
    pub bg_dim: i64,
    pub logo: String,
    pub title: String,
    pub subtitle: String,
    pub css: String,
    pub hide_brand: bool,
}

/// Go `webpage.LoginSkinIDs` 的顺序。
pub const LOGIN_STYLE_IDS: [&str; 9] = [
    "lockscreen",
    "split",
    "minimal",
    "terminal",
    "paper",
    "brutalist",
    "aurora",
    "pixel",
    "blueprint",
];

const LOGIN_STYLE_DEFAULT: &str = "default";
const MAX_LOGIN_LOGO_BYTES: usize = 256 * 1024;
const MAX_LOGIN_TITLE_CHARS: usize = 60;
const MAX_LOGIN_SUBTITLE_CHARS: usize = 160;
const MAX_LOGIN_CSS_BYTES: usize = 32 * 1024;
const MAX_LOGIN_BG_DIM: i64 = 90;
const MAX_PANEL_BACKGROUND_BYTES: usize = 1024 * 1024;
const MAX_PANEL_URL_LEN: usize = 2048;
const LOGIN_DATA_IMAGES: [&str; 5] = [
    "data:image/png;base64,",
    "data:image/jpeg;base64,",
    "data:image/gif;base64,",
    "data:image/webp;base64,",
    "data:image/svg+xml;base64,",
];

impl LoginPage {
    /// Go `LoginPage.validate` 的纯配置实现。
    pub fn validate(&mut self) -> Result<(), String> {
        self.style = self.style.trim().to_owned();
        if self.style == LOGIN_STYLE_DEFAULT {
            self.style.clear();
        }
        if !self.style.is_empty() && !LOGIN_STYLE_IDS.contains(&self.style.as_str()) {
            return Err(format!("未知的登录页样式 {:?}", self.style));
        }
        self.color = self.color.trim().to_ascii_lowercase();
        if !self.color.is_empty() && !valid_hex_color(&self.color) {
            return Err("主色需为 #rrggbb 形式的颜色".into());
        }
        self.background = self.background.trim().to_owned();
        validate_login_background(&self.background)?;
        if !(0..=MAX_LOGIN_BG_DIM).contains(&self.bg_dim) {
            return Err(format!("背景遮罩浓度需在 0-{MAX_LOGIN_BG_DIM} 之间"));
        }
        self.logo = self.logo.trim().to_owned();
        validate_login_logo(&self.logo)?;
        self.title = self.title.trim().to_owned();
        self.subtitle = self.subtitle.trim().to_owned();
        if self.title.chars().count() > MAX_LOGIN_TITLE_CHARS {
            return Err(format!("标题不能超过 {MAX_LOGIN_TITLE_CHARS} 个字符"));
        }
        if self.subtitle.chars().count() > MAX_LOGIN_SUBTITLE_CHARS {
            return Err(format!("说明不能超过 {MAX_LOGIN_SUBTITLE_CHARS} 个字符"));
        }
        if self
            .title
            .chars()
            .chain(self.subtitle.chars())
            .any(|ch| (ch as u32) < 0x20 || ch == '\u{7f}')
        {
            return Err("标题与说明不能包含换行或控制字符".into());
        }
        self.css = self.css.trim().to_owned();
        if self.css.len() > MAX_LOGIN_CSS_BYTES {
            return Err(format!(
                "自定义 CSS 不能超过 {} KB",
                MAX_LOGIN_CSS_BYTES >> 10
            ));
        }
        // Rust String 保证是有效 UTF-8，无需重复 Go 的 utf8.ValidString 检查。
        Ok(())
    }
}

fn valid_hex_color(value: &str) -> bool {
    value.len() == 7
        && value.starts_with('#')
        && value[1..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn valid_base64_payload(payload: &str) -> bool {
    if payload.is_empty() || !payload.len().is_multiple_of(4) {
        return false;
    }
    let padding = payload
        .bytes()
        .rev()
        .take_while(|byte| *byte == b'=')
        .count();
    if padding > 2 {
        return false;
    }
    let core = &payload[..payload.len() - padding];
    if !core
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
    {
        return false;
    }
    let url_safe = core.replace('+', "-").replace('/', "_");
    gately_core::crypto::base64url_decode(&url_safe).is_some()
}

/// 与 Go `bytes.TrimSpace` 等价的 ASCII 空白裁剪。
fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let is_space = |byte: u8| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c);
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && is_space(bytes[start]) {
        start += 1;
    }
    while end > start && is_space(bytes[end - 1]) {
        end -= 1;
    }
    &bytes[start..end]
}

/// 与 Go `sniffIcon` 一致：按文件头识别图标格式。
fn sniff_icon(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Some("image/png");
    }
    if data.starts_with(&[0, 0, 1, 0]) && data.len() >= 6 {
        return Some("image/x-icon");
    }
    if data.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some("image/jpeg");
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    if std::str::from_utf8(data).is_err() {
        return None;
    }
    let head = &data[..data.len().min(1024)];
    let head = trim_ascii_whitespace(head);
    let head = head.strip_prefix(b"\xef\xbb\xbf").unwrap_or(head);
    let lower = String::from_utf8_lossy(head).to_ascii_lowercase();
    if lower.starts_with("<svg")
        || ((lower.starts_with("<?xml")
            || lower.starts_with("<!doctype svg")
            || lower.starts_with("<!--"))
            && lower.contains("<svg"))
    {
        return Some("image/svg+xml");
    }
    None
}

/// 与 Go `parseFavicon` 一致：校验 data: 地址并嗅探图标格式。
fn validate_favicon(uri: &str) -> Result<(), String> {
    let rest = uri
        .strip_prefix("data:")
        .ok_or_else(|| "站点图标需为上传的图片".to_owned())?;
    let (meta, payload) = rest
        .split_once(',')
        .ok_or_else(|| "站点图标格式无效".to_owned())?;
    if !meta.ends_with(";base64") {
        return Err("站点图标格式无效".to_owned());
    }
    if payload.len() > MAX_FAVICON_BYTES * 4 / 3 + 8 {
        return Err("站点图标过大（上限 64 KB）".to_owned());
    }
    let data = decode_standard_base64(payload).ok_or_else(|| "站点图标格式无效".to_owned())?;
    if data.is_empty() {
        return Err("站点图标格式无效".to_owned());
    }
    if data.len() > MAX_FAVICON_BYTES {
        return Err("站点图标过大（上限 64 KB）".to_owned());
    }
    if sniff_icon(&data).is_none() {
        return Err("站点图标需为 PNG、ICO、JPEG、GIF、WebP 或 SVG 图片".to_owned());
    }
    Ok(())
}

/// 标准 base64 解码：校验填充，再转成 url-safe 交给 `base64url_decode`。
fn decode_standard_base64(payload: &str) -> Option<Vec<u8>> {
    if payload.is_empty() || !payload.len().is_multiple_of(4) {
        return None;
    }
    let padding = payload
        .bytes()
        .rev()
        .take_while(|byte| *byte == b'=')
        .count();
    if padding > 2 {
        return None;
    }
    let core = &payload[..payload.len() - padding];
    if !core
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
    {
        return None;
    }
    let url_safe = core.replace('+', "-").replace('/', "_");
    gately_core::crypto::base64url_decode(&url_safe)
}

fn valid_http_prefix(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn validate_http_image_url(value: &str, label: &str) -> Result<(), String> {
    if value.len() > MAX_PANEL_URL_LEN {
        return Err(format!("{label}地址不能超过 {MAX_PANEL_URL_LEN} 个字符"));
    }
    if value
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(format!("{label}地址无效"));
    }
    let Some((_, rest)) = value.split_once("://") else {
        return Err(format!("{label}地址无效"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err(format!("{label}地址无效"));
    }
    let bytes = authority.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return Err(format!("{label}地址无效"));
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    if authority.contains('@') {
        return Err(format!("{label}地址不能包含用户名或密码"));
    }
    Ok(())
}

fn validate_login_image(
    value: &str,
    max_bytes: usize,
    size_error: &str,
    type_error: &str,
    data_error: &str,
) -> Result<(), String> {
    if value.len() > max_bytes {
        return Err(size_error.to_owned());
    }
    let Some(payload) = LOGIN_DATA_IMAGES
        .iter()
        .find_map(|prefix| value.strip_prefix(prefix))
    else {
        return Err(type_error.to_owned());
    };
    if valid_base64_payload(payload) {
        Ok(())
    } else {
        Err(data_error.to_owned())
    }
}

fn validate_login_background(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    if value.starts_with("data:") {
        validate_login_image(
            value,
            MAX_PANEL_BACKGROUND_BYTES,
            "背景图片不能超过 1024 KB，请压缩后再上传，或改用图片地址",
            "背景图片只支持 PNG、JPEG、GIF、WebP、SVG 图片",
            "背景图片的数据无效",
        )
    } else if valid_http_prefix(value) {
        validate_http_image_url(value, "背景图片")
    } else {
        Err("背景图片需为 http(s) 图片地址或上传的图片".into())
    }
}

fn validate_login_logo(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    if value.starts_with("data:") {
        validate_login_image(
            value,
            MAX_LOGIN_LOGO_BYTES,
            "Logo 不能超过 256 KB，请压缩后再上传，或改用图片地址",
            "Logo 只支持 PNG、JPEG、GIF、WebP、SVG 图片",
            "Logo 的数据无效",
        )
    } else if valid_http_prefix(value) {
        validate_http_image_url(value, "Logo")
    } else {
        Err("Logo 需为 http(s) 图片地址或上传的图片".into())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct VisitorSettings {
    pub disable: bool,
    pub days: i64,
    pub max: i64,
}

impl VisitorSettings {
    /// 与 Go `visitors.Settings.Normalize` 一致：0 取默认值，范围为 1..=180 与 100..=100000。
    pub fn normalize(&mut self) -> Result<(), String> {
        if self.days == 0 {
            self.days = 30;
        }
        if self.max == 0 {
            self.max = 10_000;
        }
        if !(1..=180).contains(&self.days) {
            return Err("访客审计的保留天数需在 1~180 之间".into());
        }
        if !(100..=100_000).contains(&self.max) {
            return Err("访客审计的最多访客数需在 100~100000 之间".into());
        }
        Ok(())
    }

    pub fn effective(&self) -> Self {
        let mut normalized = self.clone();
        let _ = normalized.normalize();
        normalized
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ReplaySettings {
    pub enable: bool,
    #[serde(rename = "sizeMB", alias = "sizeMb")]
    pub size_mb: i64,
}

impl ReplaySettings {
    /// 与 Go `ReplaySettings.Normalize` 一致：0 取默认 8 MiB，范围为 1..=256。
    pub fn normalize(&mut self) -> Result<(), String> {
        if self.size_mb == 0 {
            self.size_mb = 8;
        }
        if !(1..=256).contains(&self.size_mb) {
            return Err("回放容量应在 1 到 256 MiB 之间".into());
        }
        Ok(())
    }

    pub fn effective(&self) -> Self {
        let mut normalized = self.clone();
        let _ = normalized.normalize();
        normalized
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileConfig {
    pub settings: Settings,
    pub listeners: Vec<Listener>,
    pub ip_lists: Vec<IPList>,
    pub error_pages: Vec<ErrorPage>,
    pub visitors: VisitorSettings,
    pub replay: ReplaySettings,
    pub panels: Vec<Panel>,
    pub login_page: LoginPage,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_and_keep_secret() {
        assert_eq!(mask(""), "");
        assert_eq!(mask("secret"), SECRET_MASK);
        let mut submitted = SECRET_MASK.to_owned();
        keep_secret("original", &mut submitted);
        assert_eq!(submitted, "original");
        submitted = "new".into();
        keep_secret("original", &mut submitted);
        assert_eq!(submitted, "new");
    }

    #[test]
    fn validate_header_lines_rules() {
        let good = vec![
            "X-Custom: yes".to_owned(),
            "Server:".to_owned(),
            "Content-Security-Policy: default-src 'self'; img-src https://cdn.example.com:8443"
                .to_owned(),
            "Link: <https://x.example/a.css>; rel=preload".to_owned(),
        ];
        assert!(validate_header_lines(&good).is_ok());
        for header in [
            "NoColon",
            ": v",
            "Bad Name: x",
            "X-中文: 1",
            "X-A(b): 1",
            "X-Ctl: a\u{1}b",
        ] {
            assert!(
                validate_header_lines(&[header.to_owned()]).is_err(),
                "{header:?} 应当校验失败"
            );
        }
    }

    fn redirect_site(to: &str) -> Site {
        Site {
            type_: TYPE_REDIRECT.into(),
            redirect_to: to.into(),
            ..Site::default()
        }
    }

    #[test]
    fn redirect_validation_expands_variables_like_go() {
        for target in [
            "https://{host}",
            "https://{host}{path}{args}",
            "https://{host}:{port}{path}{args}",
            "https://{1}.v4.7772888.xyz:{STUN_wz_PORT}{path}{args}",
            "https://{STUN_web_ADDR}/{PATH}",
            "https://{STUN_web_IP}:8443",
            "https://{domainPart1}.example.com/{pathPart1}",
            "https://example.com/{time}",
            "myapp://host",
            "  https://example.com  ",
        ] {
            let mut site = redirect_site(target);
            assert!(site.validate().is_ok(), "{target:?} 应当通过");
        }
        let mut trimmed = redirect_site("  https://example.com  ");
        trimmed.validate().unwrap();
        assert_eq!(trimmed.redirect_to, "https://example.com");

        for target in ["/rel", "{path}", "https://{unknown}", "scheme:", "https://"] {
            let mut site = redirect_site(target);
            assert_eq!(
                site.validate().unwrap_err(),
                "重定向地址需为完整 URL",
                "{target:?} 应当被拒绝"
            );
        }
        let mut extra_wildcard = redirect_site("https://{1}.{2}.example.com");
        assert_eq!(
            extra_wildcard.validate().unwrap_err(),
            "站点域名只支持一个通配符，不能使用 {2}"
        );
    }

    #[test]
    fn redirect_validation_accepts_only_go_status_codes() {
        for code in [301, 302, 307, 308] {
            let mut site = redirect_site("https://example.com");
            site.redirect_code = code;
            assert!(site.validate().is_ok(), "{code} 应当通过");
        }
        for code in [300, 303, 304, 305, 306, 309, 399, -1] {
            let mut site = redirect_site("https://example.com");
            site.redirect_code = code;
            assert_eq!(
                site.validate().unwrap_err(),
                "重定向状态码只能是 301/302/307/308",
                "{code} 应当被拒绝"
            );
        }
        let mut default_code = redirect_site("https://example.com");
        default_code.validate().unwrap();
        assert_eq!(default_code.redirect_code, 302);
    }

    #[test]
    fn redirect_variable_expansion_keeps_unknowns_and_rejects_extra_wildcards() {
        assert_eq!(
            expand_redirect_vars("https://{unknown}").unwrap(),
            "https://{unknown}"
        );
        assert_eq!(expand_redirect_vars("{{host}").unwrap(), "{example.com");
        assert_eq!(
            expand_redirect_vars("https://{2}").unwrap_err(),
            "站点域名只支持一个通配符，不能使用 {2}"
        );
    }

    fn auth_site() -> Site {
        Site {
            type_: TYPE_PROXY.into(),
            targets: vec!["http://127.0.0.1:8080".into()],
            ..Site::default()
        }
    }

    #[test]
    fn site_ip_fields_normalize_like_go() {
        let mut site = auth_site();
        site.ip_sets = vec![" a ".into(), "a".into(), "".into(), " b ".into()];
        site.ip_deny_list = vec![" 192.0.2.1 ".into(), "".into(), " 10.0.0.0/8 ".into()];
        site.ip_deny_sets = vec![" s1 ".into(), "s1".into(), " ".into(), "s2".into()];
        site.validate().unwrap();
        fn as_strings(values: &[String]) -> Vec<&str> {
            values.iter().map(String::as_str).collect()
        }
        assert_eq!(as_strings(&site.ip_sets), ["a", "b"]);
        assert_eq!(as_strings(&site.ip_deny_list), ["192.0.2.1", "10.0.0.0/8"]);
        assert_eq!(as_strings(&site.ip_deny_sets), ["s1", "s2"]);

        let mut default = Site {
            enable: true,
            ..auth_site()
        };
        default.ip_sets = vec![" a ".into(), "a".into()];
        default.ip_deny_list = vec![" 192.0.2.1 ".into()];
        default.ip_deny_sets = vec![" s1 ".into(), "s1".into()];
        default.validate_for_save(true).unwrap();
        assert_eq!(as_strings(&default.ip_sets), ["a"]);
        assert_eq!(as_strings(&default.ip_deny_list), ["192.0.2.1"]);
        assert_eq!(as_strings(&default.ip_deny_sets), ["s1"]);
    }

    #[test]
    fn site_ip_deny_list_is_cleaned_before_parse() {
        let mut site = auth_site();
        site.ip_deny_list = vec!["".into(), " bad ".into()];
        assert_eq!(site.validate().unwrap_err(), "无效的 IP \"bad\"");
    }

    #[test]
    fn site_ip_list_and_rule_fields_normalization_matches_go() {
        let ip_list = vec![" 192.0.2.1 ".into(), "192.0.2.1".into()];
        let rule_ip_list = vec![" 198.51.100.1 ".into(), "198.51.100.1".into()];
        let rule_ip_sets = vec![" r ".into(), "r".into()];
        let mut site = auth_site();
        site.ip_list = ip_list.clone();
        site.rules = vec![PathRule {
            prefix: "/x".into(),
            auth: "".into(),
            ip_mode: "".into(),
            ip_list: rule_ip_list.clone(),
            ip_sets: rule_ip_sets.clone(),
        }];
        site.validate().unwrap();
        // 站点级 ip_list 不写回；路径规则的 ip_list 走 cleanList（仅 trim）、ip_sets 走 uniqueList（trim+去重）。
        assert_eq!(site.ip_list, ip_list);
        assert_eq!(
            site.rules[0].ip_list,
            vec!["198.51.100.1".to_owned(), "198.51.100.1".to_owned()]
        );
        assert_eq!(site.rules[0].ip_sets, vec!["r".to_owned()]);
    }

    #[test]
    fn site_ip_mode_validation_precedes_normalization() {
        let mut site = auth_site();
        site.ip_mode = "bogus".into();
        site.ip_sets = vec![" a ".into()];
        assert_eq!(site.validate().unwrap_err(), "未知的访问控制模式 \"bogus\"");
        assert_eq!(site.ip_sets, vec![" a ".to_owned()]);
    }

    #[test]
    fn site_group_is_trimmed_before_length_check() {
        let mut site = auth_site();
        site.group = format!("  {}  ", "a".repeat(64));
        site.validate().unwrap();
        assert_eq!(site.group, "a".repeat(64));

        let mut long = auth_site();
        long.group = format!("  {}  ", "a".repeat(65));
        assert_eq!(long.validate().unwrap_err(), "分组名称不能超过 64 个字符");
    }

    #[test]
    fn default_site_group_is_cleared_before_validation() {
        let mut default = Site {
            enable: true,
            group: "a".repeat(65),
            targets: vec!["http://127.0.0.1:8080".into()],
            ..Site::default()
        };
        default.validate_for_save(true).unwrap();
        assert!(default.group.is_empty());

        let mut listener = Listener {
            port: 8443,
            default: Site {
                enable: true,
                group: "a".repeat(65),
                targets: vec!["http://127.0.0.1:8080".into()],
                ..Site::default()
            },
            ..Listener::default()
        };
        listener.validate().unwrap();
        assert!(listener.default.group.is_empty());
    }

    #[test]
    fn client_timeouts_validate_go_bounds_without_rewrite() {
        for value in [
            ClientTimeouts {
                read_idle: 0,
                write_idle: 0,
            },
            ClientTimeouts {
                read_idle: 1,
                write_idle: 3600,
            },
            ClientTimeouts {
                read_idle: 3600,
                write_idle: 1,
            },
        ] {
            let mut site = auth_site();
            site.client_timeouts = value.clone();
            site.validate().unwrap();
            assert_eq!(site.client_timeouts, value);
        }

        for read_idle in [-1, 3601] {
            let mut site = auth_site();
            site.client_timeouts.read_idle = read_idle;
            assert_eq!(
                site.validate().unwrap_err(),
                "读取请求体超时需在 1 到 3600 秒之间（0 为默认 60 秒）"
            );
        }
        for write_idle in [-1, 3601] {
            let mut site = auth_site();
            site.client_timeouts.write_idle = write_idle;
            assert_eq!(
                site.validate().unwrap_err(),
                "写出响应超时需在 1 到 3600 秒之间（0 为默认 60 秒）"
            );
        }
    }

    #[test]
    fn backend_timeouts_validate_go_bounds_without_rewrite() {
        for value in [
            BackendTimeouts {
                connect: 0,
                tls_handshake: 0,
                response_header: 0,
            },
            BackendTimeouts {
                connect: 1,
                tls_handshake: 1,
                response_header: 1,
            },
            BackendTimeouts {
                connect: 300,
                tls_handshake: 300,
                response_header: 86400,
            },
        ] {
            let mut site = auth_site();
            site.timeouts = value.clone();
            site.validate().unwrap();
            assert_eq!(site.timeouts, value);
        }

        for connect in [-1, 301] {
            let mut site = auth_site();
            site.timeouts.connect = connect;
            assert_eq!(
                site.validate().unwrap_err(),
                "后端连接超时需在 1 到 300 秒之间（0 为默认 10 秒）"
            );
        }
        for tls_handshake in [-1, 301] {
            let mut site = auth_site();
            site.timeouts.tls_handshake = tls_handshake;
            assert_eq!(
                site.validate().unwrap_err(),
                "后端 TLS 握手超时需在 1 到 300 秒之间（0 为默认 10 秒）"
            );
        }
        for response_header in [-1, 86401] {
            let mut site = auth_site();
            site.timeouts.response_header = response_header;
            assert_eq!(
                site.validate().unwrap_err(),
                "等待后端响应头超时需在 1 到 86400 秒之间（0 为不限）"
            );
        }
    }

    #[test]
    fn site_type_specific_messages_and_target_cleanup_match_go() {
        let mut site = auth_site();
        site.targets = vec!["  http://127.0.0.1:8080  ".into(), "".into(), "   ".into()];
        site.validate().unwrap();
        assert_eq!(site.targets, vec!["http://127.0.0.1:8080".to_owned()]);

        let mut empty = auth_site();
        empty.targets = vec!["".into(), "  ".into()];
        assert_eq!(empty.validate().unwrap_err(), "请填写后端地址");

        let mut text = Site {
            type_: TYPE_TEXT.into(),
            status_code: 99,
            ..Site::default()
        };
        assert_eq!(text.validate().unwrap_err(), "状态码无效");

        let mut unknown = Site {
            type_: "weird".into(),
            ..Site::default()
        };
        assert_eq!(unknown.validate().unwrap_err(), "未知的站点类型 \"weird\"");
    }

    #[test]
    fn site_static_root_checks_fsperm_on_save() {
        let base = std::env::temp_dir().join(format!(
            "gately-static-fsperm-{}-{}",
            std::process::id(),
            line!()
        ));
        let conf = base.join("conf");
        fsperm::protect(&conf.to_string_lossy());
        let outside = base.join("site");

        let mut site = Site {
            type_: TYPE_STATIC.into(),
            root: "relative/site".into(),
            ..Site::default()
        };
        assert_eq!(site.validate().unwrap_err(), "静态文件目录需为绝对路径");

        site.root = conf.join("public").to_string_lossy().into_owned();
        assert!(site.validate().unwrap_err().contains("配置目录"));

        site.root = outside.to_string_lossy().into_owned();
        site.not_found_page = "../secret.html".into();
        assert_eq!(
            site.validate().unwrap_err(),
            "404 页面需为站点目录内的相对路径"
        );

        site.not_found_page = " 404.html ".into();
        site.validate().unwrap();
        assert_eq!(site.not_found_page, "404.html");
    }

    #[test]
    fn site_auth_requires_users_and_validates_oauth_entries() {
        let mut site = auth_site();
        site.basic_auth = true;
        assert_eq!(
            site.validate().unwrap_err(),
            "启用基本认证时至少添加一个用户"
        );
        site.shared_users = true;
        assert!(site.validate().is_ok());

        let mut site = auth_site();
        site.web_auth = true;
        assert_eq!(
            site.validate().unwrap_err(),
            "启用网页认证时至少添加一个用户或第三方登录身份"
        );
        site.oauth_users = vec!["github:alice".into()];
        assert!(site.validate().is_ok());
        site.oauth_users = vec!["github".into()];
        assert_eq!(
            site.validate().unwrap_err(),
            "第三方身份格式应为 提供方:标识，实际 \"github\""
        );
        site.oauth_users = vec![" qq:UID_X  # 备注 ".into()];
        assert!(site.validate().is_ok());
    }

    #[test]
    fn site_forward_auth_validation_and_conflicts() {
        let mut site = auth_site();
        site.forward_auth.url = "ftp://example.com".into();
        assert_eq!(
            site.validate().unwrap_err(),
            "转发认证地址需为完整的 http(s) 地址"
        );

        let mut site = auth_site();
        site.forward_auth.url = "http://auth.example.com".into();
        site.forward_auth.login_url = "relative".into();
        assert_eq!(
            site.validate().unwrap_err(),
            "登录跳转地址需为完整的 http(s) 地址"
        );

        let mut site = auth_site();
        site.forward_auth.url = "http://auth.example.com".into();
        site.forward_auth.copy_headers = vec!["Bad Header".into()];
        assert_eq!(site.validate().unwrap_err(), "头名称 \"Bad Header\" 无效");

        let mut site = auth_site();
        site.forward_auth.url = "http://auth.example.com".into();
        site.basic_auth = true;
        site.users = vec!["bob:pw".into()];
        assert_eq!(
            site.validate().unwrap_err(),
            "转发认证不能与基本认证、网页认证同时启用"
        );
    }

    #[test]
    fn site_users_are_hashed_and_validated() {
        let mut site = auth_site();
        site.basic_auth = true;
        site.users = vec!["bob:plaintext".into()];
        site.validate().unwrap();
        let password = site.users[0].split_once(':').unwrap().1;
        assert_ne!(password, "plaintext");
        assert!(gately_auth::is_valid_bcrypt_hash(password));
        let hashed = site.users.clone();
        site.validate().unwrap();
        assert_eq!(site.users, hashed);

        let mut site = auth_site();
        site.users = vec!["bob:".into()];
        assert_eq!(site.validate().unwrap_err(), "请为站点用户 bob 设置密码");

        let mut site = auth_site();
        let long = format!("bob:{}", "x".repeat(73));
        site.users = vec![long];
        assert_eq!(
            site.validate().unwrap_err(),
            "站点用户 bob 的密码不能超过 72 字节"
        );

        let mut site = auth_site();
        site.users = vec!["bob:$2invalid".into()];
        assert_eq!(site.validate().unwrap_err(), "站点用户 bob 的密码哈希无效");

        for entry in ["bob", ":pw"] {
            let mut site = auth_site();
            site.users = vec![entry.into()];
            assert_eq!(
                site.validate().unwrap_err(),
                format!("用户格式应为 用户名:密码，实际 {entry:?}")
            );
        }

        let mut close = Site {
            type_: TYPE_CLOSE.into(),
            basic_auth: true,
            forward_auth: ForwardAuth {
                url: "ftp://example.com".into(),
                ..ForwardAuth::default()
            },
            ..Site::default()
        };
        assert!(close.validate().is_ok());
    }

    #[test]
    fn masks_site_users_and_passwords() {
        let users = vec!["alice:secret".to_owned(), "bob:".to_owned()];
        assert_eq!(mask_users(&users), vec!["alice:********", "bob:"]);
        let mut submitted = vec!["alice:********".to_owned(), "carol:new".to_owned()];
        keep_users(&users, &mut submitted);
        assert_eq!(submitted, vec!["alice:secret", "carol:new"]);
    }

    #[test]
    fn settings_defaults_and_validation() {
        let mut settings = Settings::default();
        assert!(settings.enable);
        assert_eq!(
            settings.real_ip_headers,
            vec!["X-Forwarded-For", "X-Real-IP"]
        );
        assert!(settings.validate().is_ok());
        settings.auth_marker_key = "short".into();
        assert!(settings.validate().is_err());
        settings.auth_marker_key = "0123456789abcdef".into();
        settings.sso_domain = "example.com".into();
        settings.normalize();
        assert_eq!(settings.sso_domains, vec!["example.com".to_owned()]);
        assert!(settings.sso_domain.is_empty());
    }

    #[test]
    fn settings_view_hides_secrets() {
        let settings = Settings {
            auth_secret: "sig".into(),
            auth_marker_key: "marker-key-0123456789".into(),
            auth_users: vec![AuthUser {
                name: "u".into(),
                password: "pw".into(),
                totp_secret: "totp".into(),
                ..AuthUser::default()
            }],
            ..Settings::default()
        };
        let view = settings.view();
        assert!(view.auth_secret.is_empty());
        assert_eq!(view.auth_marker_key, SECRET_MASK);
        assert_eq!(view.auth_users[0].password, SECRET_MASK);
        assert_eq!(view.auth_users[0].totp_secret, SECRET_MASK);
    }

    #[test]
    fn settings_restore_masked_secrets() {
        let old = Settings {
            auth_secret: "sig".into(),
            auth_marker_key: "marker-key-0123456789".into(),
            oauth_providers: vec![OAuthProvider {
                key: "github".into(),
                client_secret: "cs".into(),
                ..OAuthProvider::default()
            }],
            ..Settings::default()
        };
        let mut updated = old.view();
        updated.auth_secret.clear();
        updated.restore_secrets(&old);
        assert_eq!(updated.auth_secret, "sig");
        assert_eq!(updated.auth_marker_key, "marker-key-0123456789");
        assert_eq!(updated.oauth_providers[0].client_secret, "cs");
    }

    #[test]
    fn site_fill_defaults_and_validate() {
        let mut site = Site {
            domains: vec!["EXAMPLE.COM".into(), "*.example.com".into()],
            targets: vec!["http://127.0.0.1:8080".into()],
            ..Site::default()
        };
        site.validate().unwrap();
        assert_eq!(site.type_, TYPE_PROXY);
        assert_eq!(site.domains, vec!["example.com", "*.example.com"]);
        let mut text = Site {
            type_: TYPE_TEXT.into(),
            ..Site::default()
        };
        text.fill_defaults();
        assert_eq!(text.status_code, 200);
        assert_eq!(text.content_type, "text/plain; charset=utf-8");
    }

    #[test]
    fn site_view_masks_secrets() {
        let site = Site {
            users: vec!["alice:secret".into()],
            upstream_proxy: "http://user:pass@127.0.0.1:1080".into(),
            ..Site::default()
        };
        let view = site.view();
        assert_eq!(view["users"][0], "alice:********");
        assert_eq!(view["upstreamProxy"], "http://user:********@127.0.0.1:1080");
    }

    #[test]
    fn listener_validation_and_site_keys() {
        let mut listener = Listener {
            port: 8443,
            tls: true,
            http_port: 80,
            sites: vec![
                Site {
                    name: "a".into(),
                    domains: vec!["a.example.com".into()],
                    targets: vec!["http://127.0.0.1:8080".into()],
                    ..Site::default()
                },
                Site {
                    name: "b".into(),
                    domains: vec!["b.example.com".into()],
                    targets: vec!["http://127.0.0.1:8081".into()],
                    ..Site::default()
                },
            ],
            ..Listener::default()
        };
        listener.validate().unwrap();
        assert_eq!(listener.network, "tcp");
        assert_eq!(listener.http_port_mode, "redirect");
        assert_eq!(listener.sites[0].key, "s1");
        assert_eq!(listener.sites[1].key, "s2");
        assert_eq!(listener.default.key, "default");
        listener.http3 = true;
        listener.tls = false;
        assert!(listener.validate().is_err());
    }

    #[test]
    fn listener_validation_keeps_unique_site_keys_and_reassigns_duplicates() {
        let mut listener = Listener {
            port: 8443,
            sites: vec![
                Site {
                    key: "keep".into(),
                    name: "a".into(),
                    domains: vec!["a.example.com".into()],
                    targets: vec!["http://127.0.0.1:8080".into()],
                    ..Site::default()
                },
                Site {
                    key: "dup".into(),
                    name: "b".into(),
                    domains: vec!["b.example.com".into()],
                    targets: vec!["http://127.0.0.1:8081".into()],
                    ..Site::default()
                },
                Site {
                    key: "dup".into(),
                    name: "c".into(),
                    domains: vec!["c.example.com".into()],
                    targets: vec!["http://127.0.0.1:8082".into()],
                    ..Site::default()
                },
                Site {
                    name: "d".into(),
                    domains: vec!["d.example.com".into()],
                    targets: vec!["http://127.0.0.1:8083".into()],
                    ..Site::default()
                },
            ],
            ..Listener::default()
        };
        listener.validate().unwrap();
        let keys: Vec<_> = listener
            .sites
            .iter()
            .map(|site| site.key.as_str())
            .collect();
        assert_eq!(keys, ["keep", "dup", "s3", "s4"]);
    }

    #[test]
    fn site_save_validation_requires_domain_only_for_non_default() {
        let mut listener = Listener {
            port: 8443,
            sites: vec![Site {
                name: "a".into(),
                targets: vec!["http://127.0.0.1:8080".into()],
                ..Site::default()
            }],
            ..Listener::default()
        };
        assert_eq!(listener.validate().unwrap_err(), "站点 a: 至少填写一个域名");

        let mut default_only = Listener {
            port: 8443,
            default: Site {
                enable: true,
                targets: vec!["http://127.0.0.1:8080".into()],
                ..Site::default()
            },
            ..Listener::default()
        };
        default_only.validate().unwrap();
        assert!(default_only.default.domains.is_empty());
    }

    #[test]
    fn site_save_validation_clears_close_error_page_except_default() {
        let error_page = ErrorPageOptions {
            style: "custom".into(),
            page: "hidden".into(),
            codes: "404".into(),
            ..ErrorPageOptions::default()
        };
        let mut listener = Listener {
            port: 8443,
            sites: vec![Site {
                name: "close".into(),
                domains: vec!["close.example.com".into()],
                type_: TYPE_CLOSE.into(),
                error_page: error_page.clone(),
                ..Site::default()
            }],
            default: Site {
                enable: true,
                type_: TYPE_CLOSE.into(),
                error_page: error_page.clone(),
                ..Site::default()
            },
            ..Listener::default()
        };
        listener.validate().unwrap();
        assert_eq!(listener.sites[0].error_page, ErrorPageOptions::default());
        assert_eq!(listener.default.error_page, error_page);
    }

    #[test]
    fn site_save_validation_domain_check_precedes_close_type_return() {
        let error_page = ErrorPageOptions {
            style: "custom".into(),
            page: "hidden".into(),
            ..ErrorPageOptions::default()
        };
        let mut site = Site {
            type_: TYPE_CLOSE.into(),
            error_page: error_page.clone(),
            ..Site::default()
        };
        assert_eq!(
            site.validate_for_save(false).unwrap_err(),
            "至少填写一个域名"
        );
        assert_eq!(site.error_page, ErrorPageOptions::default());

        let mut plain = Site {
            type_: TYPE_CLOSE.into(),
            error_page: error_page.clone(),
            ..Site::default()
        };
        plain.validate().unwrap();
        assert_eq!(plain.error_page, error_page);
    }

    fn knock_site() -> Site {
        Site {
            domains: vec!["a.example.com".into(), "*.example.com".into()],
            targets: vec!["http://127.0.0.1:8080".into()],
            ..Site::default()
        }
    }

    fn knock_grant_site() -> Site {
        let mut site = knock_site();
        site.basic_auth = true;
        site.users = vec!["a:pw".into()];
        site.knock_grant.rule = "k".into();
        site
    }

    #[test]
    fn validate_knock_clears_disabled_state_and_normalizes_cidrs() {
        let mut site = knock_site();
        site.knock_lan = true;
        site.knock_lan_cidrs = vec![" 100.64.0.0/10 ".into(), "100.64.0.0/10".into()];
        site.validate().unwrap();
        assert!(!site.knock_lan);
        assert!(site.knock_lan_cidrs.is_empty());

        let mut site = knock_site();
        site.knock = " k ".into();
        site.knock_lan = true;
        site.knock_lan_cidrs = vec![" 100.64.0.0/10 ".into(), "100.64.0.0/10".into(), "".into()];
        site.validate().unwrap();
        assert_eq!(site.knock, "k");
        assert_eq!(site.knock_lan_cidrs, vec!["100.64.0.0/10".to_owned()]);

        let mut bad = knock_site();
        bad.knock = "k".into();
        bad.knock_lan = true;
        bad.knock_lan_cidrs = vec!["bad".into()];
        assert!(bad.validate().is_err());
    }

    #[test]
    fn validate_knock_grant_requires_auth_and_rejects_default() {
        let mut site = knock_site();
        site.knock_grant.rule = " k ".into();
        assert_eq!(
            site.validate().unwrap_err(),
            "放行入口需要启用基本认证或网页认证"
        );

        site.basic_auth = true;
        site.users = vec!["a:pw".into()];
        site.validate().unwrap();
        assert_eq!(site.knock_grant.rule, "k");
        assert_eq!(site.knock_grant.minutes, DEFAULT_KNOCK_MINUTES);
        assert_eq!(site.knock_grant.v6_prefix, DEFAULT_KNOCK_V6_PREFIX);

        let mut default = knock_grant_site();
        assert_eq!(
            default.validate_for_save(true).unwrap_err(),
            "默认站点不能作为放行入口"
        );

        let mut with_knock_only = knock_site();
        with_knock_only.knock = "k".into();
        with_knock_only.knock_lan = true;
        with_knock_only.validate_for_save(true).unwrap();
        assert!(with_knock_only.knock_lan);
    }

    #[test]
    fn validate_knock_rejects_same_rule_and_out_of_range_settings() {
        let mut site = knock_grant_site();
        site.knock = "k".into();
        assert_eq!(
            site.validate().unwrap_err(),
            "放行入口不能要求同一条敲门规则的准入，否则未放行的访客无法登录"
        );

        let mut site = knock_grant_site();
        site.knock_grant.minutes = 4;
        assert_eq!(
            site.validate().unwrap_err(),
            "放行时长应在 5～10080 分钟之间"
        );
        site.knock_grant.minutes = 10081;
        assert_eq!(
            site.validate().unwrap_err(),
            "放行时长应在 5～10080 分钟之间"
        );

        let mut site = knock_grant_site();
        site.knock_grant.v6_prefix = 47;
        assert_eq!(
            site.validate().unwrap_err(),
            "IPv6 放行的前缀长度应在 48～128 之间"
        );
        site.knock_grant.v6_prefix = 129;
        assert_eq!(
            site.validate().unwrap_err(),
            "IPv6 放行的前缀长度应在 48～128 之间"
        );

        let mut site = knock_grant_site();
        site.knock_grant.minutes = MAX_KNOCK_MINUTES;
        site.knock_grant.v6_prefix = 128;
        site.validate().unwrap();
    }

    #[test]
    fn validate_knock_probe_hosts_must_match_site_domains() {
        let mut site = knock_grant_site();
        site.knock_grant.probe_v4 = "*.example.com".into();
        assert_eq!(
            site.validate().unwrap_err(),
            "探测域名 \"*.example.com\" 格式错误"
        );

        let mut site = knock_grant_site();
        site.knock_grant.probe_v4 = "other.test".into();
        assert_eq!(
            site.validate().unwrap_err(),
            "探测域名 other.test 需要添加到本站点的域名中"
        );

        let mut site = knock_grant_site();
        site.knock_grant.probe_v4 = " b.example.com ".into();
        site.knock_grant.probe_v6 = "b.example.com".into();
        assert_eq!(
            site.validate().unwrap_err(),
            "IPv4 与 IPv6 探测域名不能相同"
        );

        let mut site = knock_grant_site();
        site.knock_grant.probe_v4 = " b.example.com ".into();
        site.knock_grant.probe_v6 = "A.EXAMPLE.COM".into();
        site.validate().unwrap();
        assert_eq!(site.knock_grant.probe_v4, "b.example.com");
        assert_eq!(site.knock_grant.probe_v6, "a.example.com");
    }

    #[test]
    fn validate_knock_empty_grant_resets_and_close_skips_knock() {
        let mut site = knock_site();
        site.knock_grant = KnockGrant {
            rule: "  ".into(),
            minutes: 9,
            v6_prefix: 47,
            probe_v4: "x".into(),
            probe_v6: "y".into(),
        };
        site.validate().unwrap();
        assert_eq!(site.knock_grant, KnockGrant::default());

        let mut close = Site {
            type_: TYPE_CLOSE.into(),
            knock_grant: KnockGrant {
                rule: "k".into(),
                minutes: 1,
                ..KnockGrant::default()
            },
            ..Site::default()
        };
        assert!(close.validate().is_ok());
    }

    #[test]
    fn oidc_secrets_are_masked_and_restored() {
        let old = OIDCSettings {
            signing_key: "signing".into(),
            clients: vec![OIDCClient {
                id: "app".into(),
                secret: "cs".into(),
                ..OIDCClient::default()
            }],
            ..OIDCSettings::default()
        };
        let mut updated = mask_oidc(&old);
        assert_eq!(updated.signing_key, SECRET_MASK);
        assert_eq!(updated.clients[0].secret, SECRET_MASK);
        keep_oidc(&old, &mut updated);
        assert_eq!(updated.signing_key, "signing");
        assert_eq!(updated.clients[0].secret, "cs");
    }

    #[test]
    fn file_config_json_round_trip() {
        let config = FileConfig {
            settings: Settings::default(),
            listeners: vec![Listener {
                key: "l1".into(),
                port: 80,
                ..Listener::default()
            }],
            ..FileConfig::default()
        };
        let json = serde_json::to_string(&config).unwrap();
        assert!(json.contains("\"listeners\""));
        let restored: FileConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.listeners.len(), 1);
    }

    #[test]
    fn visitor_settings_normalize_and_validate() {
        let mut settings = VisitorSettings::default();
        settings.normalize().unwrap();
        assert_eq!(
            settings,
            VisitorSettings {
                disable: false,
                days: 30,
                max: 10_000,
            }
        );

        settings.days = 181;
        assert_eq!(
            settings.normalize().unwrap_err(),
            "访客审计的保留天数需在 1~180 之间"
        );
        settings.days = 180;
        settings.max = 99;
        assert_eq!(
            settings.normalize().unwrap_err(),
            "访客审计的最多访客数需在 100~100000 之间"
        );
        settings.max = 100_000;
        assert!(settings.normalize().is_ok());
    }

    #[test]
    fn error_page_options_normalize_and_validate() {
        let mut options = ErrorPageOptions {
            codes: "404，500-502;4xx".into(),
            ..ErrorPageOptions::default()
        };
        options.validate().unwrap();
        assert_eq!(options.codes, "404, 500-502, 400-499");

        options.intercept = true;
        options.codes = "abc".into();
        assert!(options.validate().is_err());
        options.codes = "399".into();
        assert!(options.validate().is_err());
        options.codes.clear();
        assert!(options.validate().is_err());

        options.intercept = false;
        options.codes = "abc".into();
        options.validate().unwrap();
        assert!(options.codes.is_empty());

        let mut custom = ErrorPageOptions {
            style: "custom".into(),
            page: " ".into(),
            ..ErrorPageOptions::default()
        };
        assert!(custom.validate().is_err());
        custom.page = "p1".into();
        custom.validate().unwrap();

        let mut styled = ErrorPageOptions {
            style: "minimal".into(),
            page: "p1".into(),
            ..ErrorPageOptions::default()
        };
        styled.validate().unwrap();
        assert!(styled.page.is_empty());
        styled.style = "unknown".into();
        assert!(styled.validate().is_err());
    }

    #[test]
    fn login_page_validate_normalizes_and_rejects_invalid_values() {
        let mut page = LoginPage {
            style: " default ".into(),
            color: " #AABBCC ".into(),
            background: " https://example.test/bg.png ".into(),
            bg_dim: 40,
            logo: "data:image/png;base64,AA==".into(),
            title: " 标题 ".into(),
            subtitle: " 说明 ".into(),
            css: " body{} ".into(),
            ..LoginPage::default()
        };
        page.validate().unwrap();
        assert_eq!(page.style, "");
        assert_eq!(page.color, "#aabbcc");
        assert_eq!(page.background, "https://example.test/bg.png");
        assert_eq!(page.title, "标题");
        assert_eq!(page.css, "body{}");

        for invalid in [
            LoginPage {
                style: "unknown".into(),
                ..page.clone()
            },
            LoginPage {
                color: "#abc".into(),
                ..page.clone()
            },
            LoginPage {
                background: "/local.png".into(),
                ..page.clone()
            },
            LoginPage {
                bg_dim: 91,
                ..page.clone()
            },
            LoginPage {
                logo: "https://user@example.test/logo.png".into(),
                ..page.clone()
            },
            LoginPage {
                title: "a\nb".into(),
                ..page.clone()
            },
            LoginPage {
                css: "a".repeat(33 * 1024),
                ..page.clone()
            },
        ] {
            let mut invalid = invalid;
            assert!(invalid.validate().is_err(), "意外接受 {invalid:?}");
        }
    }

    #[test]
    fn site_validate_accepts_only_known_login_styles() {
        let mut site = Site {
            targets: vec!["http://127.0.0.1:8080".into()],
            login_style: LOGIN_STYLE_IDS[0].into(),
            ..Site::default()
        };
        site.validate().unwrap();
        site.login_style = "default".into();
        site.validate().unwrap();
        site.login_style = "unknown".into();
        assert!(site.validate().is_err());
    }

    #[test]
    fn cache_rules_validate_paths_and_duplicates() {
        for valid in ["/", "/a", "/a/*", "/a/b/"] {
            validate_cache_path(valid).unwrap();
        }
        for invalid in [
            "a", "/a b", "/a?b", "/a#b", "/a%2Fb", "/a//b", "/a/./b", "/a/../b",
        ] {
            assert!(
                validate_cache_path(invalid).is_err(),
                "意外接受 {invalid:?}"
            );
        }

        let mut config = CacheConfig {
            enable: true,
            max_mb: 8,
            rules: vec![
                CacheRule {
                    path: " /a/* ".into(),
                    ttl: 10,
                    ..CacheRule::default()
                },
                CacheRule {
                    path: "/b".into(),
                    no_cache: true,
                    ttl: 10,
                    override_: true,
                },
            ],
            ..CacheConfig::default()
        };
        config.validate().unwrap();
        assert_eq!(config.rules[0].path, "/a/*");
        assert_eq!(config.rules[1].ttl, 0);
        assert!(!config.rules[1].override_);

        config.rules[1].path = "/a/*".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn proxy_defaults_and_extras_match_go() {
        let mut site = auth_site();
        site.upstream_proxy = " Direct ".into();
        site.health.enable = true;
        site.rate_limit.enable = true;
        site.rate_limit.rate = 3.5;
        site.cache.enable = true;
        site.cache.max_mb = 0;
        site.rewrites.push(Rewrite {
            pattern: "  /old/(.*)  ".into(),
            to: "/new/$1".into(),
            ..Rewrite::default()
        });
        site.rewrites.push(Rewrite {
            pattern: "/jump".into(),
            to: "https://example.com".into(),
            redirect: true,
            ..Rewrite::default()
        });
        site.validate().unwrap();
        assert_eq!(site.upstream_proxy, "");
        assert_eq!(site.health.mode, "http");
        assert_eq!(site.health.path, "/");
        assert_eq!(site.health.interval, 10);
        assert_eq!(site.health.timeout, 3);
        assert_eq!(site.health.fails, 3);
        assert_eq!(site.health.passes, 2);
        assert_eq!(site.rate_limit.burst, 4);
        assert_eq!(site.cache.max_mb, 64);
        assert_eq!(site.rewrites[0].pattern, "/old/(.*)");
        assert_eq!(site.rewrites[1].code, 302);

        let mut invalid = auth_site();
        invalid.lb_policy = "roundrobin".into();
        assert_eq!(
            invalid.validate().unwrap_err(),
            "未知的负载均衡策略 \"roundrobin\""
        );

        let mut invalid = auth_site();
        invalid.timeouts.connect = -1;
        assert_eq!(
            invalid.validate().unwrap_err(),
            "后端连接超时需在 1 到 300 秒之间（0 为默认 10 秒）"
        );

        let mut invalid = auth_site();
        invalid.upstream_proxy = "ftp://127.0.0.1:1080".into();
        assert_eq!(invalid.validate().unwrap_err(), PROXY_INVALID_MESSAGE);

        let mut invalid = auth_site();
        invalid.upstream_proxy = " UPDATE ".into();
        invalid.validate().unwrap();
        assert_eq!(invalid.upstream_proxy, "update");

        let mut invalid = auth_site();
        invalid.health.enable = true;
        invalid.health.mode = "ping".into();
        assert_eq!(
            invalid.validate().unwrap_err(),
            "未知的健康检查方式 \"ping\""
        );

        let mut invalid = auth_site();
        invalid.health.enable = true;
        invalid.health.path = "health".into();
        assert_eq!(invalid.validate().unwrap_err(), "健康检查路径需以 / 开头");

        let mut invalid = auth_site();
        invalid.rate_limit.enable = true;
        assert_eq!(
            invalid.validate().unwrap_err(),
            "限流需要设置每秒请求数或并发上限"
        );

        let mut invalid = auth_site();
        invalid.cache.enable = true;
        invalid.cache.ttl = MAX_CACHE_TTL + 1;
        assert_eq!(
            invalid.validate().unwrap_err(),
            "缓存时间需在 0 到 30 天之间"
        );

        let mut invalid = auth_site();
        invalid.rewrites.push(Rewrite {
            pattern: " ".into(),
            to: "/new".into(),
            ..Rewrite::default()
        });
        assert_eq!(
            invalid.validate().unwrap_err(),
            "重写规则 \"\" 不是有效的正则表达式"
        );

        let mut invalid = auth_site();
        invalid.rewrites.push(Rewrite {
            pattern: "/old".into(),
            to: "new".into(),
            ..Rewrite::default()
        });
        assert_eq!(
            invalid.validate().unwrap_err(),
            "重写目标 \"new\" 需以 / 开头"
        );
    }

    #[test]
    fn rewrite_regex_validation_matches_go() {
        use regex::Regex;

        let mut invalid = auth_site();
        invalid.rewrites.push(Rewrite {
            pattern: "([a-z".into(),
            to: "/new".into(),
            ..Rewrite::default()
        });
        assert_eq!(
            invalid.validate().unwrap_err(),
            "重写规则 \"([a-z\" 不是有效的正则表达式"
        );

        for pattern in [
            "^/api/(.*)$",
            "/old",
            r"^/(?:a|b)\d+$",
            r"^(?<name>[a-z]+)/?$",
            "^/x{1,3}$",
        ] {
            assert!(Regex::new(pattern).is_ok(), "{pattern}");
            let mut site = auth_site();
            site.rewrites.push(Rewrite {
                pattern: pattern.into(),
                to: "/new".into(),
                ..Rewrite::default()
            });
            site.validate().unwrap_or_else(|e| panic!("{pattern}: {e}"));
        }
    }

    #[test]
    fn site_files_robots_validation_matches_go() {
        let mut site = auth_site();
        site.robots = " custom ".into();
        site.robots_text = "User-agent: *\r\nDisallow: /".into();
        site.validate().unwrap();
        assert_eq!(site.robots, "custom");
        assert_eq!(site.robots_text, "User-agent: *\nDisallow: /\n");

        let mut disabled = auth_site();
        disabled.robots = " disallow ".into();
        disabled.robots_text = "hidden".into();
        disabled.validate().unwrap();
        assert_eq!(disabled.robots, "disallow");
        assert_eq!(disabled.robots_text, "");

        let mut empty = auth_site();
        empty.robots = "custom".into();
        empty.robots_text = "  ".into();
        assert_eq!(
            empty.validate().unwrap_err(),
            "自定义 robots.txt 的内容不能为空"
        );

        let mut long = auth_site();
        long.robots = "custom".into();
        long.robots_text = "a".repeat(MAX_ROBOTS_TEXT + 1);
        assert_eq!(
            long.validate().unwrap_err(),
            "自定义 robots.txt 内容过长（上限 16 KB）"
        );

        let mut nul = auth_site();
        nul.robots = "custom".into();
        nul.robots_text = "a\0b".into();
        assert_eq!(
            nul.validate().unwrap_err(),
            "自定义 robots.txt 需为 UTF-8 文本"
        );

        let mut unknown = auth_site();
        unknown.robots = "all".into();
        assert_eq!(unknown.validate().unwrap_err(), "robots.txt 设置无效");
    }

    fn base64_standard(data: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let value = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((value >> 18) & 63) as usize] as char);
            out.push(TABLE[((value >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((value >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(value & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    #[test]
    fn site_country_normalization_matches_go() {
        let mut site = auth_site();
        site.country_mode = "allow".into();
        site.countries = vec![
            " cn ".into(),
            "CN".into(),
            "".into(),
            "us".into(),
            "US".into(),
        ];
        assert!(site.validate().is_ok());
        assert_eq!(site.countries, vec!["CN".to_owned(), "US".to_owned()]);

        let mut upper = auth_site();
        upper.country_mode = "deny".into();
        upper.countries = vec!["de".into()];
        upper.validate().unwrap();
        assert_eq!(upper.countries, vec!["DE".to_owned()]);

        let mut bad = auth_site();
        bad.countries = vec!["C".into()];
        assert_eq!(
            bad.validate().unwrap_err(),
            "国家代码 \"C\" 无效，需为两位 ISO 代码（如 CN、US）"
        );
        let mut bad = auth_site();
        bad.countries = vec!["12".into()];
        assert_eq!(
            bad.validate().unwrap_err(),
            "国家代码 \"12\" 无效，需为两位 ISO 代码（如 CN、US）"
        );

        let mut empty = auth_site();
        empty.country_mode = "allow".into();
        assert_eq!(
            empty.validate().unwrap_err(),
            "启用国家过滤时至少填写一个国家代码"
        );

        let mut off = auth_site();
        off.countries = vec!["cn".into()];
        off.validate().unwrap();
        assert_eq!(off.countries, vec!["CN".to_owned()]);

        let mut unknown = auth_site();
        unknown.country_mode = "bogus".into();
        assert_eq!(
            unknown.validate().unwrap_err(),
            "未知的国家过滤模式 \"bogus\""
        );
    }

    #[test]
    fn site_path_rules_validation_matches_go() {
        let mut site = auth_site();
        site.rules = vec![PathRule {
            prefix: " /api/ ".into(),
            auth: "off".into(),
            ip_mode: "whitelist".into(),
            ip_list: vec![" 10.0.0.0/8 ".into()],
            ip_sets: vec![" s1 ".into(), "s1".into()],
        }];
        site.validate().unwrap();
        assert_eq!(site.rules[0].prefix, "/api");
        assert_eq!(site.rules[0].ip_list, vec!["10.0.0.0/8".to_owned()]);
        assert_eq!(site.rules[0].ip_sets, vec!["s1".to_owned()]);

        let mut root = auth_site();
        root.rules = vec![PathRule {
            prefix: " / ".into(),
            ..PathRule::default()
        }];
        root.validate().unwrap();
        assert_eq!(root.rules[0].prefix, "/");

        for prefix in ["api", "", "  "] {
            let mut bad = auth_site();
            bad.rules = vec![PathRule {
                prefix: prefix.into(),
                ..PathRule::default()
            }];
            assert_eq!(
                bad.validate().unwrap_err(),
                format!("路径规则 {:?} 需以 / 开头", prefix.trim())
            );
        }

        let mut dup = auth_site();
        dup.rules = vec![
            PathRule {
                prefix: "/a/".into(),
                ..PathRule::default()
            },
            PathRule {
                prefix: "/a".into(),
                ..PathRule::default()
            },
        ];
        assert_eq!(dup.validate().unwrap_err(), "路径规则 /a 重复");

        let mut bad_auth = auth_site();
        bad_auth.rules = vec![PathRule {
            prefix: "/a".into(),
            auth: "yes".into(),
            ..PathRule::default()
        }];
        assert_eq!(
            bad_auth.validate().unwrap_err(),
            "路径规则 /a 的认证设置无效"
        );

        let mut bad_mode = auth_site();
        bad_mode.rules = vec![PathRule {
            prefix: "/a".into(),
            ip_mode: "bogus".into(),
            ..PathRule::default()
        }];
        assert_eq!(
            bad_mode.validate().unwrap_err(),
            "路径规则 /a 的访问控制模式无效"
        );

        let mut bad_ip = auth_site();
        bad_ip.rules = vec![PathRule {
            prefix: "/a".into(),
            ip_list: vec!["bad".into()],
            ..PathRule::default()
        }];
        assert_eq!(
            bad_ip.validate().unwrap_err(),
            "路径规则 /a: 无效的 IP \"bad\""
        );
    }

    #[test]
    fn site_auth_mutual_exclusion_matches_go() {
        let mut site = auth_site();
        site.pass_auth_cookies = true;
        site.basic_auth = true;
        site.shared_users = true;
        assert_eq!(
            site.validate().unwrap_err(),
            "转发 Gately 登录 Cookie 时本站点不能启用认证，认证由后端 Gately 负责"
        );

        let mut site = auth_site();
        site.pass_auth_cookies = true;
        site.forward_auth.url = "http://auth.example.com".into();
        assert_eq!(
            site.validate().unwrap_err(),
            "转发 Gately 登录 Cookie 时本站点不能启用认证，认证由后端 Gately 负责"
        );

        let mut site = auth_site();
        site.admin_pass = true;
        site.trust_auth_users = true;
        site.trust_backend_auth = true;
        site.validate().unwrap();
        assert!(!site.admin_pass);
        assert!(!site.trust_auth_users);
        assert!(site.trust_backend_auth);

        let mut site = auth_site();
        site.basic_auth = true;
        site.shared_users = true;
        site.admin_pass = true;
        site.trust_auth_users = true;
        site.trust_backend_auth = true;
        site.validate().unwrap();
        assert!(site.admin_pass);
        assert!(site.trust_auth_users);
        assert!(!site.trust_backend_auth);

        let mut site = auth_site();
        site.type_ = TYPE_TEXT.into();
        site.status_code = 200;
        site.trust_backend_auth = true;
        site.validate().unwrap();
        assert!(!site.trust_backend_auth);

        let mut optional = auth_site();
        optional.auth_optional = true;
        assert_eq!(
            optional.validate().unwrap_err(),
            "仅对指定路径认证需要先启用基本认证、网页认证或转发认证"
        );

        let mut share = auth_site();
        share.share_links = vec![ShareLink::default()];
        assert_eq!(
            share.validate().unwrap_err(),
            "分享链接用于绕过认证，请先启用基本认证、网页认证或转发认证"
        );
    }

    #[test]
    fn iplist_validate_defaults_and_proxy_match_go() {
        let mut list = IPList {
            name: " trusted ".into(),
            url: " https://example.com/list.txt ".into(),
            proxy: " Direct ".into(),
            ..IPList::default()
        };
        list.validate().unwrap();
        assert_eq!(list.name, "trusted");
        assert_eq!(list.url, "https://example.com/list.txt");
        assert_eq!(list.proxy, "direct");
        assert_eq!(list.refresh_hours, 24);

        let mut bad = IPList {
            name: "x".into(),
            url: "ftp://example.com".into(),
            ..IPList::default()
        };
        assert_eq!(bad.validate().unwrap_err(), "下载地址需以 http(s):// 开头");

        let mut bad_hours = IPList {
            name: "x".into(),
            url: "https://example.com".into(),
            refresh_hours: 721,
            ..IPList::default()
        };
        assert_eq!(bad_hours.validate().unwrap_err(), "刷新间隔应为 1~720 小时");
    }

    #[test]
    fn share_links_generate_keys_and_tokens_and_validate_like_go() {
        let mut site = auth_site();
        site.basic_auth = true;
        site.users = vec!["alice:secret".into()];
        site.share_links = vec![
            ShareLink {
                name: " a ".into(),
                ..ShareLink::default()
            },
            ShareLink {
                name: "b".into(),
                key: "a".into(),
                token: "aaaaaaaaaaaaaaaaaaaa".into(),
                ..ShareLink::default()
            },
        ];
        site.validate().unwrap();
        assert_eq!(site.share_links[0].name, "a");
        assert_eq!(site.share_links[0].key.len(), 8);
        assert_eq!(site.share_links[0].token.len(), 32);
        assert_ne!(site.share_links[0].key, site.share_links[1].key);
        assert_eq!(site.share_links[1].key, "a");
        assert_eq!(site.share_links[1].token.len(), 20);

        let mut duplicate_token = site.clone();
        duplicate_token.share_links[1].token = duplicate_token.share_links[0].token.clone();
        assert_eq!(
            duplicate_token.validate().unwrap_err(),
            "分享链接 b 的令牌重复"
        );

        let mut negative = site.clone();
        negative.share_links[0].max_uses = -1;
        assert_eq!(negative.validate().unwrap_err(), "可用次数不能为负数");

        let mut bad_path = site.clone();
        bad_path.share_links[0].path_prefix = "docs".into();
        assert_eq!(
            bad_path.validate().unwrap_err(),
            "分享链接路径 \"docs\" 需以 / 开头"
        );

        let mut trimmed_path = site.clone();
        trimmed_path.share_links[0].path_prefix = " /docs/ ".into();
        trimmed_path.validate().unwrap();
        assert_eq!(trimmed_path.share_links[0].path_prefix, "/docs/");
    }

    #[test]
    fn site_locations_validation_matches_go() {
        let mut site = auth_site();
        site.locations = vec![Location {
            prefix: " /api ".into(),
            targets: vec![" http://127.0.0.1:8081 ".into()],
            request_headers: vec![" X-Test: 1 ".into()],
            strip_prefix: true,
            ..Location::default()
        }];
        site.validate().unwrap();
        assert_eq!(site.locations[0].prefix, "/api");
        assert_eq!(
            site.locations[0].targets,
            vec!["http://127.0.0.1:8081".to_owned()]
        );
        assert_eq!(
            site.locations[0].request_headers,
            vec!["X-Test: 1".to_owned()]
        );

        let mut non_proxy = Site {
            type_: TYPE_TEXT.into(),
            status_code: 200,
            locations: vec![Location {
                prefix: "/api".into(),
                targets: vec!["http://127.0.0.1:8081".into()],
                ..Location::default()
            }],
            ..Site::default()
        };
        assert_eq!(
            non_proxy.validate().unwrap_err(),
            "分路径后端仅适用于反向代理站点"
        );

        for prefix in ["api", "/a b", "/a?b", "/a#b"] {
            let mut bad = auth_site();
            bad.locations = vec![Location {
                prefix: prefix.into(),
                targets: vec!["http://127.0.0.1:8081".into()],
                ..Location::default()
            }];
            assert_eq!(
                bad.validate().unwrap_err(),
                format!("路径前缀 {:?} 需以 / 开头且不含空格、? 或 #", prefix)
            );
        }

        let mut dup = auth_site();
        dup.locations = vec![
            Location {
                prefix: "/api".into(),
                targets: vec!["http://127.0.0.1:8081".into()],
                ..Location::default()
            },
            Location {
                prefix: "/api".into(),
                targets: vec!["http://127.0.0.1:8082".into()],
                ..Location::default()
            },
        ];
        assert_eq!(dup.validate().unwrap_err(), "路径前缀 /api 重复");

        let mut bad_target = auth_site();
        bad_target.locations = vec![Location {
            prefix: "/api".into(),
            targets: vec!["ftp://example.com".into()],
            ..Location::default()
        }];
        assert_eq!(
            bad_target.validate().unwrap_err(),
            "后端地址 \"ftp://example.com\" 需为 http(s)://主机:端口"
        );

        let mut bad_header = auth_site();
        bad_header.locations = vec![Location {
            prefix: "/api".into(),
            request_headers: vec!["Bad Header: x".into()],
            ..Location::default()
        }];
        assert_eq!(
            bad_header.validate().unwrap_err(),
            "请求头名称 \"Bad Header\" 含有非法字符"
        );

        let mut empty = auth_site();
        empty.locations = vec![Location {
            prefix: "/api".into(),
            ..Location::default()
        }];
        assert_eq!(
            empty.validate().unwrap_err(),
            "路径 /api 需要填写后端、请求头、h2c 设置或开启去掉前缀"
        );
    }

    #[test]
    fn site_user_routes_and_identity_headers_match_go() {
        let mut site = auth_site();
        site.user_routes = vec![UserRoute {
            users: vec![" alice ".into(), "".into()],
            targets: vec![" http://127.0.0.1:8081 ".into()],
        }];
        site.basic_auth = true;
        site.shared_users = true;
        site.user_header = " X-Remote-User ".into();
        site.validate().unwrap();
        assert_eq!(site.user_routes[0].users, vec!["alice".to_owned()]);
        assert_eq!(
            site.user_routes[0].targets,
            vec!["http://127.0.0.1:8081".to_owned()]
        );
        assert!(site.user_header.is_empty());
        assert_eq!(site.identity_headers[0].header, "X-Remote-User");
        assert_eq!(site.identity_headers[0].field, "user");

        let mut no_auth = auth_site();
        no_auth.user_routes = vec![UserRoute {
            users: vec!["alice".into()],
            targets: vec!["http://127.0.0.1:8081".into()],
        }];
        assert_eq!(
            no_auth.validate().unwrap_err(),
            "按用户分流与传递身份信息需要先启用基本认证、网页认证或转发认证"
        );

        let mut non_proxy = Site {
            type_: TYPE_TEXT.into(),
            status_code: 200,
            identity_headers: vec![IdentityHeader {
                header: "X-User".into(),
                field: "user".into(),
            }],
            ..Site::default()
        };
        assert_eq!(
            non_proxy.validate().unwrap_err(),
            "非反向代理站点需要先添加按用户分流规则才能传递身份信息"
        );

        // 断开连接站点在 validate 的类型分支提前返回，不进入 validateUserRoutes。
        let mut close = Site {
            type_: TYPE_CLOSE.into(),
            identity_headers: vec![IdentityHeader {
                header: "X-User".into(),
                field: "user".into(),
            }],
            ..Site::default()
        };
        assert!(close.validate().is_ok());

        let mut no_users = auth_site();
        no_users.basic_auth = true;
        no_users.shared_users = true;
        no_users.user_routes = vec![UserRoute {
            users: vec![],
            targets: vec!["http://127.0.0.1:8081".into()],
        }];
        assert_eq!(
            no_users.validate().unwrap_err(),
            "第 1 条按用户分流规则需要填写用户"
        );

        let mut no_targets = auth_site();
        no_targets.basic_auth = true;
        no_targets.shared_users = true;
        no_targets.user_routes = vec![UserRoute {
            users: vec!["alice".into()],
            targets: vec![],
        }];
        assert_eq!(
            no_targets.validate().unwrap_err(),
            "第 1 条按用户分流规则需要填写后端"
        );

        let mut dup_user = auth_site();
        dup_user.basic_auth = true;
        dup_user.shared_users = true;
        dup_user.user_routes = vec![
            UserRoute {
                users: vec!["alice".into()],
                targets: vec!["http://127.0.0.1:8081".into()],
            },
            UserRoute {
                users: vec!["alice".into()],
                targets: vec!["http://127.0.0.1:8082".into()],
            },
        ];
        assert_eq!(
            dup_user.validate().unwrap_err(),
            "用户 alice 出现在多条按用户分流规则中"
        );

        let mut bad_target = auth_site();
        bad_target.basic_auth = true;
        bad_target.shared_users = true;
        bad_target.user_routes = vec![UserRoute {
            users: vec!["alice".into()],
            targets: vec!["ftp://example.com".into()],
        }];
        assert_eq!(
            bad_target.validate().unwrap_err(),
            "后端地址 \"ftp://example.com\" 需为 http(s)://主机:端口"
        );

        let mut bad_header = auth_site();
        bad_header.basic_auth = true;
        bad_header.shared_users = true;
        bad_header.user_routes = vec![UserRoute {
            users: vec!["alice".into()],
            targets: vec!["http://127.0.0.1:8081".into()],
        }];
        bad_header.identity_headers = vec![IdentityHeader {
            header: "Authorization".into(),
            field: "user".into(),
        }];
        assert_eq!(
            bad_header.validate().unwrap_err(),
            "不能用 Authorization 传递身份信息"
        );

        let mut bad_field = auth_site();
        bad_field.basic_auth = true;
        bad_field.shared_users = true;
        bad_field.user_routes = vec![UserRoute {
            users: vec!["alice".into()],
            targets: vec!["http://127.0.0.1:8081".into()],
        }];
        bad_field.identity_headers = vec![IdentityHeader {
            header: "X-Role".into(),
            field: "role".into(),
        }];
        assert_eq!(
            bad_field.validate().unwrap_err(),
            "身份请求头 X-Role 的字段 \"role\" 无效"
        );

        let mut needs_shared = auth_site();
        needs_shared.basic_auth = true;
        needs_shared.users = vec!["alice:pw".into()];
        needs_shared.user_routes = vec![UserRoute {
            users: vec!["alice".into()],
            targets: vec!["http://127.0.0.1:8081".into()],
        }];
        needs_shared.identity_headers = vec![IdentityHeader {
            header: "X-Email".into(),
            field: "email".into(),
        }];
        assert_eq!(
            needs_shared.validate().unwrap_err(),
            "传递邮箱、显示名或分组需要启用共享用户或转发认证"
        );

        let mut conflict = auth_site();
        conflict.basic_auth = true;
        conflict.shared_users = true;
        conflict.user_routes = vec![UserRoute {
            users: vec!["alice".into()],
            targets: vec!["http://127.0.0.1:8081".into()],
        }];
        conflict.identity_headers = vec![IdentityHeader {
            header: "X-User".into(),
            field: "user".into(),
        }];
        conflict.request_headers = vec!["X_User: fixed".into()];
        assert_eq!(
            conflict.validate().unwrap_err(),
            "身份请求头 X-User 与站点的请求头设置冲突"
        );

        let mut cleared = auth_site();
        cleared.basic_auth = true;
        cleared.shared_users = true;
        cleared.identity_headers = vec![IdentityHeader {
            header: "X-User".into(),
            field: "user".into(),
        }];
        cleared.validate().unwrap();
        assert_eq!(cleared.identity_headers.len(), 1);
        assert_eq!(cleared.identity_headers[0].header, "X-User");
    }

    #[test]
    fn site_files_favicon_validation_matches_go() {
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR";
        let mut site = auth_site();
        site.favicon = format!(" data:image/png;base64,{} ", base64_standard(png));
        site.validate().unwrap();
        assert_eq!(
            site.favicon,
            format!("data:image/png;base64,{}", base64_standard(png))
        );

        let ico = b"\x00\x00\x01\x00\x01\x00\x10\x10";
        let mut site = auth_site();
        site.favicon = format!("data:image/x-icon;base64,{}", base64_standard(ico));
        site.validate().unwrap();

        let jpeg = b"\xff\xd8\xff\xe0\x00\x10JFIF";
        let mut site = auth_site();
        site.favicon = format!("data:image/jpeg;base64,{}", base64_standard(jpeg));
        site.validate().unwrap();

        let gif = b"GIF89a\x01\x00\x01\x00";
        let mut site = auth_site();
        site.favicon = format!("data:image/gif;base64,{}", base64_standard(gif));
        site.validate().unwrap();

        let webp = b"RIFF\x1a\x00\x00\x00WEBPVP8 ";
        let mut site = auth_site();
        site.favicon = format!("data:image/webp;base64,{}", base64_standard(webp));
        site.validate().unwrap();

        let svg = b"\xef\xbb\xbf<?xml version=\"1.0\"?>\n  <svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
        let mut site = auth_site();
        site.favicon = format!("data:image/svg+xml;base64,{}", base64_standard(svg));
        site.validate().unwrap();

        let mut no_data = auth_site();
        no_data.favicon = "https://example.com/favicon.ico".into();
        assert_eq!(no_data.validate().unwrap_err(), "站点图标需为上传的图片");

        let mut no_meta = auth_site();
        no_meta.favicon = format!("data:{}", base64_standard(png));
        assert_eq!(no_meta.validate().unwrap_err(), "站点图标格式无效");

        let mut bad_b64 = auth_site();
        bad_b64.favicon = "data:image/png;base64,@@@@".into();
        assert_eq!(bad_b64.validate().unwrap_err(), "站点图标格式无效");

        let mut empty_data = auth_site();
        empty_data.favicon = "data:image/png;base64,".into();
        assert_eq!(empty_data.validate().unwrap_err(), "站点图标格式无效");

        let mut unknown_type = auth_site();
        unknown_type.favicon = format!("data:image/png;base64,{}", base64_standard(b"hello world"));
        assert_eq!(
            unknown_type.validate().unwrap_err(),
            "站点图标需为 PNG、ICO、JPEG、GIF、WebP 或 SVG 图片"
        );

        let mut too_large = auth_site();
        too_large.favicon = format!(
            "data:image/png;base64,{}",
            base64_standard(&vec![b'x'; MAX_FAVICON_BYTES + 1])
        );
        assert_eq!(
            too_large.validate().unwrap_err(),
            "站点图标过大（上限 64 KB）"
        );
    }

    #[test]
    fn parse_upstream_error_messages_match_go() {
        assert_eq!(
            crate::runtime::parse_upstream("   ").unwrap_err(),
            "后端地址为空"
        );
        assert_eq!(
            crate::runtime::parse_upstream("ftp://example.com").unwrap_err(),
            "后端地址 \"ftp://example.com\" 需为 http(s)://主机:端口"
        );
        assert_eq!(
            crate::runtime::parse_upstream("http://x:bad").unwrap_err(),
            "后端地址 \"http://x:bad\" 需为 http(s)://主机:端口"
        );
        assert_eq!(
            crate::runtime::parse_upstream("http://x:99999").unwrap_err(),
            "后端地址 \"http://x:99999\" 需为 http(s)://主机:端口"
        );
        assert_eq!(
            crate::runtime::parse_upstream("http://x weight=0").unwrap_err(),
            "权重 \"weight=0\" 需为 1-100 的整数"
        );
        assert_eq!(
            crate::runtime::parse_upstream("http://x weight=101").unwrap_err(),
            "权重 \"weight=101\" 需为 1-100 的整数"
        );
        assert_eq!(
            crate::runtime::parse_upstream("http://x weight=abc").unwrap_err(),
            "权重 \"weight=abc\" 需为 1-100 的整数"
        );
        assert_eq!(
            crate::runtime::parse_upstream("http://x foo=1").unwrap_err(),
            "无法识别的后端参数 \"foo=1\"（支持 weight=N、backup）"
        );
        assert_eq!(
            crate::runtime::parse_upstream("http://x # note").unwrap_err(),
            "无法识别的后端参数 \"#\"（支持 weight=N、backup）"
        );
        let spec = crate::runtime::parse_upstream("HTTP://127.0.0.1:8080 weight=2 backup").unwrap();
        assert_eq!(spec.weight, 2);
        assert!(spec.backup);
        let spec = crate::runtime::parse_upstream("https://[::1]:8443").unwrap();
        assert_eq!(spec.url, "https://[::1]:8443");
    }
}
