//! Go 版 `internal/modules/webterminal` 的可测试纯函数边界与模块骨架。
//!
//! 已迁移：设置与连接默认值/校验、代理与认证预设、密钥脱敏合并、协议门禁状态、
//! 会话帧/回放/过期规则、SFTP 路径安全与排序、主机密钥展示规则、完整路由契约。
//! SSH/Telnet/本机 Shell/SFTP 的真实执行器、WebSocket 与 HTTP 处理器留到执行器阶段。

use gately_module::Route;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::{self, Write as FmtWrite};
use std::time::{Duration, SystemTime};

mod executor;
mod runtime;
mod session;
pub use runtime::Module;

pub const ID: &str = "webterminal";
pub const TITLE: &str = "Web 终端";

pub const TYPE_SSH: &str = "ssh";
pub const TYPE_TELNET: &str = "telnet";
pub const TYPE_LOCAL: &str = "local";

pub const AUTH_PASSWORD: &str = "password";
pub const AUTH_KEY: &str = "key";
pub const AUTH_CREDENTIAL: &str = "credential";

pub const PROXY_SOCKS5: &str = "socks5";
pub const PROXY_HTTP: &str = "http";

pub const SECRET_MASK: &str = "********";
pub const MAX_GROUP_LEN: usize = 64;
pub const DEFAULT_MAX_SESSIONS: i32 = 20;
pub const MAX_SESSIONS: i32 = 1000;
pub const DEFAULT_BUFFER_KB: i32 = 256;
pub const MAX_BUFFER_KB: i32 = 16384;
pub const DEFAULT_HEARTBEAT_SECS: i32 = 30;
pub const MAX_HEARTBEAT_SECS: i32 = 600;
pub const MAX_KEEP_ALIVE_MINUTES: i32 = 7 * 24 * 60;
pub const DEFAULT_CONNECT_TIMEOUT_SECS: i32 = 15;
pub const MAX_CONNECT_TIMEOUT_SECS: i32 = 120;
pub const MAX_SHORTCUTS: usize = 500;
pub const CLIENT_QUEUE_SIZE: usize = 1024;
pub const REPLAY_FRAME_CHUNK: usize = 32 * 1024;
pub const DEFAULT_COLS: i32 = 80;
pub const DEFAULT_ROWS: i32 = 24;
pub const VERIFY_TTL: Duration = Duration::from_secs(30 * 60);
pub const VERIFY_LOCKOUT: Duration = Duration::from_secs(60);
pub const MAX_VERIFY_FAILS: usize = 5;

pub const ARCHIVE_ZIP: &str = "zip";
pub const ARCHIVE_TAR: &str = "tar";
pub const ARCHIVE_TAR_GZ: &str = "tar.gz";
pub const PREVIEW_ARCHIVE_MAX: usize = 10000;

pub const KEY_ALGO_ED25519: &str = "ssh-ed25519";
pub const KEY_ALGO_RSA: &str = "ssh-rsa";
pub const KEY_ALGO_ECDSA_256: &str = "ecdsa-sha2-nistp256";
pub const KEY_ALGO_ECDSA_384: &str = "ecdsa-sha2-nistp384";
pub const KEY_ALGO_ECDSA_521: &str = "ecdsa-sha2-nistp521";
pub const KEY_ALGO_RSA_SHA256: &str = "rsa-sha2-256";
pub const KEY_ALGO_RSA_SHA512: &str = "rsa-sha2-512";
pub const CERT_ALGO_ED25519: &str = "ssh-ed25519-cert-v01@openssh.com";
pub const CERT_ALGO_RSA: &str = "ssh-rsa-cert-v01@openssh.com";
pub const CERT_ALGO_ECDSA_256: &str = "ecdsa-sha2-nistp256-cert-v01@openssh.com";
pub const CERT_ALGO_ECDSA_384: &str = "ecdsa-sha2-nistp384-cert-v01@openssh.com";
pub const CERT_ALGO_ECDSA_521: &str = "ecdsa-sha2-nistp521-cert-v01@openssh.com";
pub const CERT_SUFFIX: &str = "-cert-v01@openssh.com";

mod raw_json {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(raw: &str, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let value: serde_json::Value = serde_json::from_str(raw).unwrap_or(serde_json::Value::Null);
        value.serialize(serializer)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<String, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(value.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebTerminalError(pub String);

impl WebTerminalError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for WebTerminalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WebTerminalError {}

fn mask(secret: &str) -> String {
    if secret.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_string()
    }
}

fn keep_secret(old: &str, updated: &mut String) {
    if updated == SECRET_MASK {
        *updated = old.to_string();
    }
}

fn normalize_group(group: &mut String) -> Result<(), WebTerminalError> {
    *group = group.trim().to_string();
    if group.chars().count() > MAX_GROUP_LEN {
        return Err(WebTerminalError::new(format!(
            "分组名称不能超过 {} 个字符",
            MAX_GROUP_LEN
        )));
    }
    Ok(())
}

/// Go 的 `Settings.normalize`：补默认值并把数值限制在合理范围内。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub allow_local_shell: bool,
    pub max_sessions: i32,
    pub idle_timeout: i32,
    pub buffer_size: i32,
    pub heartbeat_interval: i32,
    pub session_keep_alive: i32,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            allow_local_shell: false,
            max_sessions: DEFAULT_MAX_SESSIONS,
            idle_timeout: 0,
            buffer_size: DEFAULT_BUFFER_KB,
            heartbeat_interval: DEFAULT_HEARTBEAT_SECS,
            session_keep_alive: 0,
        }
    }
}

impl Settings {
    pub fn normalize(&mut self) {
        if self.max_sessions <= 0 {
            self.max_sessions = DEFAULT_MAX_SESSIONS;
        }
        if self.max_sessions > MAX_SESSIONS {
            self.max_sessions = MAX_SESSIONS;
        }
        if self.idle_timeout < 0 {
            self.idle_timeout = 0;
        }
        if self.buffer_size <= 0 {
            self.buffer_size = DEFAULT_BUFFER_KB;
        }
        if self.buffer_size > MAX_BUFFER_KB {
            self.buffer_size = MAX_BUFFER_KB;
        }
        if self.heartbeat_interval <= 0 {
            self.heartbeat_interval = DEFAULT_HEARTBEAT_SECS;
        }
        if self.heartbeat_interval > MAX_HEARTBEAT_SECS {
            self.heartbeat_interval = MAX_HEARTBEAT_SECS;
        }
        self.session_keep_alive = self.session_keep_alive.clamp(0, MAX_KEEP_ALIVE_MINUTES);
    }

    pub fn normalized(mut self) -> Self {
        self.normalize();
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Proxy {
    pub enabled: bool,
    #[serde(rename = "type")]
    pub typ: String,
    pub host: String,
    pub port: i32,
    pub username: String,
    pub password: String,
}

impl Proxy {
    /// 未启用的代理保持原样；已启用时只补空类型与端口。
    pub fn fill_defaults(&mut self) {
        if !self.enabled {
            return;
        }
        if self.typ.is_empty() {
            self.typ = PROXY_SOCKS5.to_string();
        }
        if self.port == 0 {
            self.port = if self.typ == PROXY_HTTP { 8080 } else { 1080 };
        }
    }

    pub fn validate(&mut self) -> Result<(), WebTerminalError> {
        if !self.enabled {
            return Ok(());
        }
        self.fill_defaults();
        match self.typ.as_str() {
            PROXY_SOCKS5 | PROXY_HTTP => {}
            other => return Err(WebTerminalError::new(format!("未知的代理类型 {:?}", other))),
        }
        if self.host.is_empty() {
            return Err(WebTerminalError::new("请填写代理地址"));
        }
        if !(1..=65535).contains(&self.port) {
            return Err(WebTerminalError::new("代理端口无效"));
        }
        Ok(())
    }

    fn masked(&self) -> Self {
        let mut out = self.clone();
        out.password = mask(&self.password);
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SSHConfig {
    pub host: String,
    pub port: i32,
    pub username: String,
    pub auth_type: String,
    pub credential_key: String,
    pub password: String,
    pub private_key: String,
    pub key_file: String,
    pub passphrase: String,
    pub host_key: String,
    pub host_key_type: String,
    pub keep_alive: i32,
    pub work_dir: String,
    pub timeout: i32,
    pub proxy: Proxy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TelnetConfig {
    pub host: String,
    pub port: i32,
    pub username: String,
    pub password: String,
    pub timeout: i32,
    pub proxy: Proxy,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LocalConfig {
    pub shell: String,
    pub work_dir: String,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Connection {
    pub key: String,
    pub name: String,
    pub group: String,
    #[serde(rename = "type")]
    pub typ: String,
    pub ssh: SSHConfig,
    pub telnet: TelnetConfig,
    pub local: LocalConfig,
    pub remark: String,
    pub enable: bool,
    /// `None` 表示编辑请求未携带该字段；Go 侧对应 nil slice。
    pub quick_access_dirs: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Credential {
    pub key: String,
    pub name: String,
    pub auth_type: String,
    pub username: String,
    pub password: String,
    pub private_key: String,
    pub key_file: String,
    pub passphrase: String,
    pub remark: String,
    pub enable: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Shortcut {
    pub name: String,
    pub command: String,
    pub send_enter: bool,
}

/// Go 的 `fileConfig`；`split_layout` 保存原始 JSON 文本。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileConfig {
    pub settings: Settings,
    pub connections: Vec<Connection>,
    pub shortcuts: Vec<Shortcut>,
    #[serde(with = "raw_json")]
    pub split_layout: String,
    pub security: Security,
    pub credentials: Vec<Credential>,
}

impl Default for FileConfig {
    fn default() -> Self {
        Self {
            settings: Settings::default(),
            connections: Vec::new(),
            shortcuts: Vec::new(),
            split_layout: "null".to_string(),
            security: Security::default(),
            credentials: Vec::new(),
        }
    }
}

impl FileConfig {
    /// 对应 Go `Init` 中的内存补默认值，不回写配置文件。
    pub fn normalize_loaded(&mut self) {
        self.settings.normalize();
        for connection in &mut self.connections {
            connection.fill_defaults();
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Security {
    pub agreement_accepted: bool,
    #[serde(rename = "twoFAEnable")]
    pub two_fa_enable: bool,
    #[serde(rename = "twoFAKey")]
    pub two_fa_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessDecision {
    Allow,
    NeedAgreement,
    NeedTwoFactor,
}

pub fn access_decision(security: &Security, verified: bool) -> AccessDecision {
    if !security.agreement_accepted {
        AccessDecision::NeedAgreement
    } else if security.two_fa_enable && !security.two_fa_key.is_empty() && !verified {
        AccessDecision::NeedTwoFactor
    } else {
        AccessDecision::Allow
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityView {
    pub agreement_accepted: bool,
    pub two_fa_enable: bool,
    pub verified: bool,
}

pub fn security_view(security: &Security, verified: bool) -> SecurityView {
    SecurityView {
        agreement_accepted: security.agreement_accepted,
        two_fa_enable: security.two_fa_enable,
        verified,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FailState {
    count: usize,
    until: SystemTime,
}

/// 二次验证的纯状态机；真实 TOTP 校验由后续 HTTP 阶段接入。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TwoFactorState {
    verified: BTreeMap<String, SystemTime>,
    fails: BTreeMap<String, FailState>,
}

impl TwoFactorState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_verified(&mut self, key: &str, now: SystemTime) -> bool {
        let Some(expires) = self.verified.get(key).copied() else {
            return false;
        };
        if now > expires {
            self.verified.remove(key);
            return false;
        }
        true
    }

    pub fn mark(&mut self, key: &str, now: SystemTime) {
        self.verified.retain(|_, expires| now <= *expires);
        let expires = now.checked_add(VERIFY_TTL).unwrap_or(now);
        self.verified.insert(key.to_string(), expires);
        self.fails.remove(key);
    }

    pub fn clear(&mut self) {
        self.verified.clear();
        self.fails.clear();
    }

    pub fn is_locked(&self, key: &str, now: SystemTime) -> bool {
        self.fails.get(key).is_some_and(|state| now < state.until)
    }

    pub fn fail(&mut self, key: &str, now: SystemTime) {
        let state = self.fails.entry(key.to_string()).or_insert(FailState {
            count: 0,
            until: SystemTime::UNIX_EPOCH,
        });
        state.count += 1;
        if state.count >= MAX_VERIFY_FAILS {
            state.count = 0;
            state.until = now.checked_add(VERIFY_LOCKOUT).unwrap_or(now);
        }
    }
}

/// 去除空白与重复目录；顺序按首次出现保留。
pub fn clean_dirs(dirs: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(dirs.len());
    let mut seen = std::collections::BTreeSet::new();
    for dir in dirs {
        let dir = dir.trim();
        if dir.is_empty() || !seen.insert(dir.to_string()) {
            continue;
        }
        out.push(dir.to_string());
    }
    out
}

pub fn clamp_timeout(value: i32) -> i32 {
    if value <= 0 {
        DEFAULT_CONNECT_TIMEOUT_SECS
    } else {
        value.min(MAX_CONNECT_TIMEOUT_SECS)
    }
}

/// P0 只做密钥材料的形状校验；真实密码学解析留到 SSH 执行器阶段。
fn valid_private_key(key: &str, passphrase: &str) -> bool {
    let key = key.trim();
    if key.is_empty() {
        return false;
    }
    let upper = key.to_ascii_uppercase();
    let has_pem = upper.contains("-----BEGIN ")
        && upper.contains("PRIVATE KEY-----")
        && upper.contains("-----END ")
        && upper.contains("PRIVATE KEY-----");
    if !has_pem {
        return false;
    }
    passphrase.is_empty() || upper.contains("ENCRYPTED")
}

impl Proxy {
    pub fn masked_connection_proxy(&self) -> Self {
        self.masked()
    }
}

impl Connection {
    pub fn fill_defaults(&mut self) {
        if self.typ.is_empty() {
            self.typ = TYPE_SSH.to_string();
        }
        match self.typ.as_str() {
            TYPE_SSH => {
                if self.ssh.port == 0 {
                    self.ssh.port = 22;
                }
                if self.ssh.auth_type.is_empty() {
                    self.ssh.auth_type = AUTH_PASSWORD.to_string();
                }
                self.ssh.proxy.fill_defaults();
            }
            TYPE_TELNET => {
                if self.telnet.port == 0 {
                    self.telnet.port = 23;
                }
                self.telnet.proxy.fill_defaults();
            }
            _ => {}
        }
    }

    pub fn validate(&mut self) -> Result<(), WebTerminalError> {
        self.fill_defaults();
        normalize_group(&mut self.group)?;
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err(WebTerminalError::new("名称不能为空"));
        }
        self.quick_access_dirs = Some(clean_dirs(self.quick_access_dirs.as_deref().unwrap_or(&[])));
        match self.typ.as_str() {
            TYPE_SSH => self.validate_ssh()?,
            TYPE_TELNET => {
                self.telnet.host = self.telnet.host.trim().to_string();
                if self.telnet.host.is_empty() {
                    return Err(WebTerminalError::new("请填写主机"));
                }
                if !(1..=65535).contains(&self.telnet.port) {
                    return Err(WebTerminalError::new("端口无效"));
                }
                self.telnet.timeout = clamp_timeout(self.telnet.timeout);
                self.telnet.proxy.validate()?;
            }
            TYPE_LOCAL => {
                let mut env = BTreeMap::new();
                for (key, value) in &self.local.env {
                    let key = key.trim();
                    if key.is_empty() || key.contains('=') {
                        continue;
                    }
                    env.insert(key.to_string(), value.clone());
                }
                self.local.env = env;
            }
            other => return Err(WebTerminalError::new(format!("未知的连接类型 {:?}", other))),
        }
        self.enable = true;
        Ok(())
    }

    fn validate_ssh(&mut self) -> Result<(), WebTerminalError> {
        let ssh = &mut self.ssh;
        ssh.host = ssh.host.trim().to_string();
        ssh.username = ssh.username.trim().to_string();
        if ssh.host.is_empty() {
            return Err(WebTerminalError::new("请填写主机"));
        }
        if ssh.username.is_empty() && ssh.auth_type != AUTH_CREDENTIAL {
            return Err(WebTerminalError::new("请填写主机与用户名"));
        }
        if !(1..=65535).contains(&ssh.port) {
            return Err(WebTerminalError::new("端口无效"));
        }
        ssh.timeout = clamp_timeout(ssh.timeout);
        ssh.key_file = ssh.key_file.trim().to_string();
        if ssh.auth_type != AUTH_CREDENTIAL {
            ssh.credential_key.clear();
        }
        match ssh.auth_type.as_str() {
            AUTH_PASSWORD => {}
            AUTH_CREDENTIAL => {
                if ssh.credential_key.is_empty() {
                    return Err(WebTerminalError::new("请选择认证预设"));
                }
                ssh.password.clear();
                ssh.private_key.clear();
                ssh.key_file.clear();
                ssh.passphrase.clear();
            }
            AUTH_KEY => {
                if ssh.private_key.is_empty() && ssh.key_file.is_empty() {
                    return Err(WebTerminalError::new("请填写私钥或私钥文件路径"));
                }
                if !ssh.private_key.is_empty()
                    && ssh.private_key != SECRET_MASK
                    && !valid_private_key(&ssh.private_key, &ssh.passphrase)
                {
                    return Err(WebTerminalError::new("私钥无效"));
                }
            }
            other => return Err(WebTerminalError::new(format!("未知的认证方式 {:?}", other))),
        }
        ssh.proxy.validate()
    }
}

/// Go 的 `mergeSecrets`：占位符沿用旧值，主机或端口变化时清空已信任指纹。
pub fn merge_secrets(old: &Connection, updated: &mut Connection) {
    keep_secret(&old.ssh.password, &mut updated.ssh.password);
    keep_secret(&old.ssh.private_key, &mut updated.ssh.private_key);
    keep_secret(&old.ssh.passphrase, &mut updated.ssh.passphrase);
    keep_secret(&old.ssh.proxy.password, &mut updated.ssh.proxy.password);
    keep_secret(&old.telnet.password, &mut updated.telnet.password);
    keep_secret(
        &old.telnet.proxy.password,
        &mut updated.telnet.proxy.password,
    );

    if old.ssh.host != updated.ssh.host || old.ssh.port != updated.ssh.port {
        updated.ssh.host_key.clear();
        updated.ssh.host_key_type.clear();
    } else if updated.ssh.host_key.is_empty() || updated.ssh.host_key == old.ssh.host_key {
        updated.ssh.host_key = old.ssh.host_key.clone();
        updated.ssh.host_key_type = old.ssh.host_key_type.clone();
    } else if updated.ssh.host_key_type == old.ssh.host_key_type {
        updated.ssh.host_key_type.clear();
    }

    if updated.quick_access_dirs.is_none() {
        updated.quick_access_dirs = old.quick_access_dirs.clone();
    }
}

pub fn copy_connection(source: &Connection, destination: &mut Connection) {
    merge_secrets(source, destination);
    destination.quick_access_dirs = destination.quick_access_dirs.clone();
}

pub fn view_connection(connection: &Connection) -> Connection {
    let mut view = connection.clone();
    view.ssh.password = mask(&connection.ssh.password);
    view.ssh.private_key = mask(&connection.ssh.private_key);
    view.ssh.passphrase = mask(&connection.ssh.passphrase);
    view.ssh.proxy = connection.ssh.proxy.masked();
    view.telnet.password = mask(&connection.telnet.password);
    view.telnet.proxy = connection.telnet.proxy.masked();
    view.quick_access_dirs.get_or_insert_with(Vec::new);
    view
}

pub fn connection_secrets(connection: &Connection) -> BTreeMap<String, String> {
    let mut secrets = BTreeMap::new();
    secrets.insert("ssh.password".to_string(), connection.ssh.password.clone());
    secrets.insert(
        "ssh.passphrase".to_string(),
        connection.ssh.passphrase.clone(),
    );
    secrets.insert(
        "ssh.proxy.password".to_string(),
        connection.ssh.proxy.password.clone(),
    );
    secrets.insert(
        "telnet.password".to_string(),
        connection.telnet.password.clone(),
    );
    secrets.insert(
        "telnet.proxy.password".to_string(),
        connection.telnet.proxy.password.clone(),
    );
    secrets
}

impl Credential {
    pub fn validate(&mut self) -> Result<(), WebTerminalError> {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err(WebTerminalError::new("名称不能为空"));
        }
        self.username = self.username.trim().to_string();
        self.key_file = self.key_file.trim().to_string();
        match self.auth_type.as_str() {
            "" | AUTH_PASSWORD => self.auth_type = AUTH_PASSWORD.to_string(),
            AUTH_KEY => {
                if self.private_key.is_empty() && self.key_file.is_empty() {
                    return Err(WebTerminalError::new("请填写私钥或私钥文件路径"));
                }
                if !self.private_key.is_empty()
                    && self.private_key != SECRET_MASK
                    && !valid_private_key(&self.private_key, &self.passphrase)
                {
                    return Err(WebTerminalError::new("私钥无效"));
                }
            }
            other => return Err(WebTerminalError::new(format!("未知的认证方式 {:?}", other))),
        }
        self.enable = true;
        Ok(())
    }
}

pub fn merge_credential_secrets(old: &Credential, updated: &mut Credential) {
    keep_secret(&old.password, &mut updated.password);
    keep_secret(&old.private_key, &mut updated.private_key);
    keep_secret(&old.passphrase, &mut updated.passphrase);
}

pub fn view_credential(credential: &Credential) -> Credential {
    let mut view = credential.clone();
    view.password = mask(&credential.password);
    view.private_key = mask(&credential.private_key);
    view.passphrase = mask(&credential.passphrase);
    view
}

pub fn credential_secrets(credential: &Credential) -> BTreeMap<String, String> {
    let mut secrets = BTreeMap::new();
    secrets.insert("password".to_string(), credential.password.clone());
    secrets.insert("passphrase".to_string(), credential.passphrase.clone());
    secrets
}

/// 把引用预设的 SSH 配置替换为预设中的实际凭据，不修改预设。
pub fn resolve_credential(
    ssh: &mut SSHConfig,
    credentials: &[Credential],
) -> Result<(), WebTerminalError> {
    if ssh.auth_type != AUTH_CREDENTIAL {
        return Ok(());
    }
    let Some(credential) = credentials
        .iter()
        .find(|item| item.key == ssh.credential_key)
    else {
        return Err(WebTerminalError::new("所选认证预设不存在，请重新选择"));
    };
    ssh.auth_type = credential.auth_type.clone();
    ssh.password = credential.password.clone();
    ssh.private_key = credential.private_key.clone();
    ssh.key_file = credential.key_file.clone();
    ssh.passphrase = credential.passphrase.clone();
    if ssh.username.is_empty() {
        ssh.username = credential.username.clone();
    }
    if ssh.username.is_empty() {
        return Err(WebTerminalError::new(
            "请填写用户名，或在认证预设中设置默认用户名",
        ));
    }
    Ok(())
}

pub fn credential_users(connections: &[Connection], key: &str) -> Vec<String> {
    connections
        .iter()
        .filter(|connection| {
            connection.typ == TYPE_SSH
                && connection.ssh.auth_type == AUTH_CREDENTIAL
                && connection.ssh.credential_key == key
        })
        .map(|connection| connection.name.clone())
        .collect()
}

pub fn validate_credential_removal(
    connections: &[Connection],
    key: &str,
) -> Result<(), WebTerminalError> {
    let names = credential_users(connections, key);
    if names.is_empty() {
        Ok(())
    } else {
        Err(WebTerminalError::new(format!(
            "认证预设正被以下连接使用，请先修改这些连接：{}",
            names.join("、")
        )))
    }
}

/// 保存快捷命令：上限 500，名称与命令不能为空。
pub fn normalize_shortcuts(shortcuts: &[Shortcut]) -> Result<Vec<Shortcut>, WebTerminalError> {
    if shortcuts.len() > MAX_SHORTCUTS {
        return Err(WebTerminalError::new("快捷命令最多 500 条"));
    }
    let mut out = Vec::with_capacity(shortcuts.len());
    for shortcut in shortcuts {
        let mut item = shortcut.clone();
        item.name = item.name.trim().to_string();
        if item.name.is_empty() || item.command.is_empty() {
            return Err(WebTerminalError::new("快捷命令的名称与命令不能为空"));
        }
        out.push(item);
    }
    Ok(out)
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                let _ = write!(&mut out, "\\u{:04x}", ch as u32);
            }
            other if (other as u32) < 0x20 => {
                let _ = write!(&mut out, "\\u{:04x}", other as u32);
            }
            other => out.push(other),
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub binary: bool,
    pub data: Vec<u8>,
}

/// Go 的 `textFrame` 使用 map 编码，键按字典序输出，空数据字段被省略。
pub fn text_frame(typ: &str, data: &str) -> Frame {
    let json = if data.is_empty() {
        format!("{{\"t\":\"{}\"}}", json_escape(typ))
    } else {
        format!(
            "{{\"d\":\"{}\",\"t\":\"{}\"}}",
            json_escape(data),
            json_escape(typ)
        )
    };
    Frame {
        binary: false,
        data: json.into_bytes(),
    }
}

pub fn replay_snapshot(ring: &[u8]) -> Vec<u8> {
    let mut skip = 0;
    while skip < ring.len() && skip < 3 && ring[skip] & 0xC0 == 0x80 {
        skip += 1;
    }
    ring[skip..].to_vec()
}

pub fn parse_size(cols: Option<&str>, rows: Option<&str>) -> (i32, i32) {
    let cols = cols
        .and_then(|value| value.parse::<i32>().ok())
        .unwrap_or(0);
    let rows = rows
        .and_then(|value| value.parse::<i32>().ok())
        .unwrap_or(0);
    if cols <= 0 || rows <= 0 {
        return (0, 0);
    }
    (cols, rows)
}

pub fn terminal_size(cols: i32, rows: i32) -> (i32, i32) {
    if cols <= 0 || rows <= 0 {
        (DEFAULT_COLS, DEFAULT_ROWS)
    } else {
        (cols, rows)
    }
}

pub fn can_reserve(sessions: usize, reserved: usize, max: i32) -> bool {
    sessions + reserved < max.max(0) as usize
}

pub struct ExpiryState {
    pub ended: bool,
    pub attached: usize,
    pub last_active: SystemTime,
    pub detached_at: Option<SystemTime>,
}

/// Go 的 `hubSession.expireCheck`：空闲优先于断线保留，严格大于阈值才过期。
pub fn expire_reason(
    state: &ExpiryState,
    now: SystemTime,
    idle_minutes: i32,
    keep_minutes: i32,
) -> Option<&'static str> {
    if state.ended {
        return None;
    }
    let idle_expired = idle_minutes > 0
        && state
            .last_active
            .checked_add(Duration::from_secs(idle_minutes as u64 * 60))
            .is_some_and(|expires| now > expires);
    if idle_expired {
        return Some("空闲超时，会话已结束");
    }
    if state.attached == 0 && keep_minutes > 0 {
        let keep_expired = state.detached_at.and_then(|detached| {
            detached
                .checked_add(Duration::from_secs(keep_minutes as u64 * 60))
                .map(|expires| now > expires)
        });
        if keep_expired == Some(true) {
            return Some("断线保留超时，会话已结束");
        }
    }
    None
}

pub fn ring_buffer_append(ring: &mut Vec<u8>, data: &[u8], capacity: i32) {
    ring.extend_from_slice(data);
    let capacity = capacity.max(1) as usize;
    if ring.len() > 2 * capacity {
        let split = ring.len() - capacity;
        ring.drain(..split);
    }
}

fn posix_clean(path: &str) -> String {
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    if rooted {
        if joined.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", joined)
        }
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

fn posix_join(root: &str, child: &str) -> String {
    if root == "/" {
        child.to_string()
    } else {
        posix_clean(&format!(
            "{}/{}",
            root.trim_end_matches('/'),
            child.trim_start_matches('/')
        ))
    }
}

pub fn is_within(root: &str, path: &str) -> bool {
    if root == "/" {
        return true;
    }
    path == root || path.starts_with(&format!("{}/", root))
}

/// 校验并规范化客户端传入的 POSIX 绝对路径。
pub fn clean_path(path: &str) -> Result<String, WebTerminalError> {
    if path.trim().is_empty() {
        return Err(WebTerminalError::new("路径不能为空"));
    }
    if path.contains('\0') {
        return Err(WebTerminalError::new("路径包含非法字符"));
    }
    if !path.starts_with('/') {
        return Err(WebTerminalError::new("路径必须是以 / 开头的绝对路径"));
    }
    Ok(posix_clean(path))
}

pub fn safe_rel_path(relative: &str) -> Result<String, WebTerminalError> {
    let relative = relative.replace('\\', "/");
    if relative.contains('\0') {
        return Err(WebTerminalError::new("文件名包含非法字符"));
    }
    let mut parts = Vec::new();
    for segment in relative.split('/') {
        match segment {
            "" | "." => {}
            ".." => return Err(WebTerminalError::new("文件路径不允许包含 ..")),
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Err(WebTerminalError::new("文件名为空"));
    }
    Ok(parts.join("/"))
}

pub fn is_binary(data: &[u8]) -> bool {
    data.contains(&0) || std::str::from_utf8(data).is_err()
}

/// 归档条目映射到目标目录内部；空串表示条目指向目录自身，应忽略。
pub fn safe_entry_path(destination: &str, name: &str) -> Result<String, WebTerminalError> {
    let name = name.replace('\\', "/");
    if name.split('/').any(|segment| segment == "..") {
        return Err(WebTerminalError::new(format!(
            "压缩包包含非法路径: {}",
            name
        )));
    }
    let cleaned = posix_clean(&format!("/{}", name));
    if cleaned == "/" {
        return Ok(String::new());
    }
    let target = posix_join(destination, &cleaned);
    if !is_within(destination, &target) {
        return Err(WebTerminalError::new(format!(
            "压缩包包含非法路径: {}",
            name
        )));
    }
    Ok(target)
}

pub fn archive_format(name: &str) -> &'static str {
    let name = name.to_lowercase();
    if name.ends_with(".zip") {
        ARCHIVE_ZIP
    } else if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        ARCHIVE_TAR_GZ
    } else if name.ends_with(".tar") {
        ARCHIVE_TAR
    } else {
        ""
    }
}

pub fn archive_suffix(format: &str) -> &'static str {
    if format == ARCHIVE_ZIP {
        ".zip"
    } else {
        ".tar.gz"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_link: bool,
    pub size: i64,
    pub mode: u32,
    pub mode_str: String,
    pub mod_time: SystemTime,
    pub owner: String,
}

/// 目录在前，同类按名称（忽略大小写）排序，大小写相同时按原值排序。
pub fn sort_entries(entries: &mut [FileEntry]) {
    entries.sort_by(|left, right| {
        if left.is_dir != right.is_dir {
            return right.is_dir.cmp(&left.is_dir);
        }
        let left_lower = left.name.to_lowercase();
        let right_lower = right.name.to_lowercase();
        left_lower
            .cmp(&right_lower)
            .then_with(|| left.name.cmp(&right.name))
    });
}

pub fn plain_host_key_label(typ: &str) -> &'static str {
    match typ {
        KEY_ALGO_ED25519 => "ED25519",
        KEY_ALGO_RSA => "RSA",
        KEY_ALGO_ECDSA_256 => "ECDSA",
        KEY_ALGO_ECDSA_384 => "ECDSA",
        KEY_ALGO_ECDSA_521 => "ECDSA",
        _ => "UNKNOWN",
    }
}

pub fn host_key_type_label(typ: &str) -> String {
    let (base, certificate) = match typ.strip_suffix(CERT_SUFFIX) {
        Some(base) => (base, true),
        None => (typ, false),
    };
    let label = plain_host_key_label(base);
    if label == "UNKNOWN" {
        return typ.to_string();
    }
    if certificate {
        format!("{}-CERT", label)
    } else {
        label.to_string()
    }
}

pub fn describe_host_key(typ: &str, fingerprint: &str) -> String {
    if typ.is_empty() {
        fingerprint.to_string()
    } else {
        format!("{} {}", host_key_type_label(typ), fingerprint)
    }
}

pub fn host_key_algorithms(format: &str) -> Vec<&str> {
    match format {
        KEY_ALGO_RSA => vec![KEY_ALGO_RSA_SHA256, KEY_ALGO_RSA_SHA512, KEY_ALGO_RSA],
        CERT_ALGO_RSA => vec![
            "rsa-sha2-256-cert-v01@openssh.com",
            "rsa-sha2-512-cert-v01@openssh.com",
            CERT_ALGO_RSA,
        ],
        other => vec![other],
    }
}

/// 用单引号包裹字符串，供拼接到 Shell 命令中。
pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn duration_secs(now: SystemTime, created: SystemTime) -> i64 {
    now.duration_since(created)
        .unwrap_or_default()
        .as_secs()
        .min(i64::MAX as u64) as i64
}

fn connection_routes() -> Vec<Route> {
    vec![
        Route::new("GET", "connections"),
        Route::new("POST", "connections"),
        Route::new("POST", "connections/{key}/copy"),
        Route::new("PUT", "connections/{key}"),
        Route::new("DELETE", "connections/{key}"),
        Route::new("PUT", "connections/{key}/enable"),
        Route::new("PUT", "connections-order"),
        Route::new("PUT", "connections-enable"),
        Route::new("POST", "connections-delete"),
        Route::new("PUT", "connections-group"),
        Route::new("GET", "connections/{key}/secrets"),
        Route::new("DELETE", "connections/{key}/hostkey"),
        Route::new("POST", "connections/{key}/test"),
        Route::new("POST", "connections/test"),
        Route::new("PUT", "connections/{key}/quickaccess"),
    ]
}

fn credential_routes() -> Vec<Route> {
    vec![
        Route::new("GET", "credentials"),
        Route::new("POST", "credentials"),
        Route::new("POST", "credentials/{key}/copy"),
        Route::new("PUT", "credentials/{key}"),
        Route::new("DELETE", "credentials/{key}"),
        Route::new("PUT", "credentials/{key}/enable"),
        Route::new("PUT", "credentials-order"),
        Route::new("PUT", "credentials-enable"),
        Route::new("POST", "credentials-delete"),
        Route::new("GET", "credentials/{key}/secrets"),
    ]
}

fn session_routes() -> Vec<Route> {
    vec![
        Route::new("GET", "connections/{key}/ws"),
        Route::new("GET", "sessions/{id}/ws"),
        Route::new("GET", "sessions"),
        Route::new("GET", "sessions/{id}"),
        Route::new("PUT", "sessions/{id}/remark"),
        Route::new("GET", "sessions/{id}/stats"),
        Route::new("DELETE", "sessions/{id}"),
    ]
}

fn security_routes() -> Vec<Route> {
    vec![
        Route::new("GET", "security"),
        Route::new("POST", "security/agreement"),
        Route::new("POST", "security/2fa/setup"),
        Route::new("POST", "security/2fa/enable"),
        Route::new("POST", "security/2fa/disable"),
        Route::new("POST", "security/verify2fa"),
        Route::new("GET", "security/check2fa"),
    ]
}

fn sftp_routes() -> Vec<Route> {
    vec![
        Route::new("GET", "sftp/{key}/list"),
        Route::new("GET", "sftp/{key}/read"),
        Route::new("POST", "sftp/{key}/write"),
        Route::new("POST", "sftp/{key}/upload"),
        Route::new("POST", "sftp/{key}/mkdir"),
        Route::new("POST", "sftp/{key}/touch"),
        Route::new("POST", "sftp/{key}/rename"),
        Route::new("POST", "sftp/{key}/copy"),
        Route::new("POST", "sftp/{key}/chmod"),
        Route::new("DELETE", "sftp/{key}/remove"),
        Route::new("POST", "sftp/{key}/compress"),
        Route::new("POST", "sftp/{key}/decompress"),
        Route::new("GET", "sftp/{key}/preview-archive"),
    ]
}

fn settings_routes() -> Vec<Route> {
    vec![
        Route::new("GET", "settings"),
        Route::new("PUT", "settings"),
        Route::new("GET", "shells"),
        Route::new("GET", "globalshortcuts"),
        Route::new("PUT", "globalshortcuts"),
        Route::new("GET", "splitlayout"),
        Route::new("PUT", "splitlayout"),
        Route::new("DELETE", "splitlayout"),
    ]
}

/// 对应 Go `Module.Routes`，注册顺序与 Go 一致。
pub fn routes() -> Vec<Route> {
    let mut all = connection_routes();
    all.extend(credential_routes());
    all.extend(session_routes());
    all.extend(security_routes());
    all.extend(sftp_routes());
    all.extend(settings_routes());
    all
}

// 运行时 Module、配置持久化与 HTTP 处理器位于 `runtime.rs`。

#[cfg(test)]
mod tests {
    use super::*;
    use gately_module::Module as _;

    fn key_material() -> String {
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACBb\n-----END OPENSSH PRIVATE KEY-----\n".to_string()
    }

    #[test]
    fn settings_normalize_matches_go_defaults_and_bounds() {
        let settings = Settings::default();
        assert_eq!(settings.max_sessions, 20);
        assert_eq!(settings.buffer_size, 256);
        assert_eq!(settings.heartbeat_interval, 30);

        let normalized = Settings {
            max_sessions: 2000,
            idle_timeout: -1,
            buffer_size: 0,
            heartbeat_interval: 1000,
            session_keep_alive: 20_000,
            ..Settings::default()
        }
        .normalized();
        assert_eq!(normalized.max_sessions, 1000);
        assert_eq!(normalized.idle_timeout, 0);
        assert_eq!(normalized.buffer_size, 256);
        assert_eq!(normalized.heartbeat_interval, 600);
        assert_eq!(normalized.session_keep_alive, 7 * 24 * 60);
    }

    #[test]
    fn clean_dirs_trims_deduplicates_and_preserves_order() {
        let dirs = vec![
            " /etc ".to_string(),
            "".to_string(),
            "/etc".to_string(),
            "/var/log".to_string(),
        ];
        assert_eq!(clean_dirs(&dirs), vec!["/etc", "/var/log"]);
    }

    #[test]
    fn connection_defaults_match_loaded_and_saved_paths() {
        let mut ssh = Connection {
            name: "ssh".to_string(),
            ssh: SSHConfig {
                host: "10.0.0.2".to_string(),
                username: "root".to_string(),
                proxy: Proxy {
                    enabled: true,
                    host: "10.0.0.9".to_string(),
                    ..Proxy::default()
                },
                ..SSHConfig::default()
            },
            ..Connection::default()
        };
        ssh.validate().unwrap();
        assert_eq!(ssh.typ, TYPE_SSH);
        assert_eq!(ssh.ssh.port, 22);
        assert_eq!(ssh.ssh.auth_type, AUTH_PASSWORD);
        assert_eq!(ssh.ssh.proxy.typ, PROXY_SOCKS5);
        assert_eq!(ssh.ssh.proxy.port, 1080);
        assert_eq!(ssh.ssh.timeout, 15);

        let mut telnet = Connection {
            name: "t".to_string(),
            typ: TYPE_TELNET.to_string(),
            telnet: TelnetConfig {
                host: "10.0.0.3".to_string(),
                proxy: Proxy {
                    enabled: true,
                    typ: PROXY_HTTP.to_string(),
                    host: "10.0.0.9".to_string(),
                    ..Proxy::default()
                },
                ..TelnetConfig::default()
            },
            ..Connection::default()
        };
        telnet.validate().unwrap();
        assert_eq!(telnet.telnet.port, 23);
        assert_eq!(telnet.telnet.proxy.port, 8080);

        let mut local = Connection {
            typ: TYPE_LOCAL.to_string(),
            ..Connection::default()
        };
        local.fill_defaults();
        assert_eq!(local.ssh.port, 0);
        assert_eq!(local.telnet.port, 0);
    }

    #[test]
    fn proxy_validation_rejects_bad_type_host_and_port() {
        let mut proxy = Proxy {
            enabled: true,
            typ: "socks4".to_string(),
            host: "p".to_string(),
            port: 1080,
            ..Proxy::default()
        };
        assert!(proxy.validate().is_err());
        proxy.typ.clear();
        proxy.host.clear();
        assert_eq!(proxy.validate().unwrap_err().0, "请填写代理地址");
        assert_eq!(proxy.typ, PROXY_SOCKS5);
        assert_eq!(proxy.port, 1080);
        proxy.host = "p".to_string();
        proxy.port = 70000;
        assert_eq!(proxy.validate().unwrap_err().0, "代理端口无效");

        let disabled = Proxy {
            enabled: false,
            typ: "odd".to_string(),
            port: 0,
            ..Proxy::default()
        };
        let mut disabled = disabled;
        assert!(disabled.validate().is_ok());
        assert_eq!(disabled.typ, "odd");
    }

    #[test]
    fn ssh_validation_covers_auth_types_and_secret_clearing() {
        let invalid = [
            Connection::default(),
            Connection {
                name: "a".to_string(),
                ssh: SSHConfig {
                    host: "h".to_string(),
                    ..SSHConfig::default()
                },
                ..Connection::default()
            },
            Connection {
                name: "a".to_string(),
                ssh: SSHConfig {
                    host: "h".to_string(),
                    username: "u".to_string(),
                    auth_type: AUTH_KEY.to_string(),
                    private_key: "garbage".to_string(),
                    ..SSHConfig::default()
                },
                ..Connection::default()
            },
            Connection {
                name: "a".to_string(),
                typ: TYPE_TELNET.to_string(),
                ..Connection::default()
            },
        ];
        for mut connection in invalid {
            assert!(connection.validate().is_err());
        }

        let mut connection = Connection {
            name: "a".to_string(),
            ssh: SSHConfig {
                host: " h ".to_string(),
                username: " u ".to_string(),
                auth_type: AUTH_KEY.to_string(),
                private_key: key_material(),
                ..SSHConfig::default()
            },
            ..Connection::default()
        };
        connection.validate().unwrap();
        assert_eq!(connection.ssh.host, "h");
        assert_eq!(connection.ssh.username, "u");
        assert_eq!(connection.ssh.port, 22);
        assert!(connection.enable);

        let mut credential_connection = Connection {
            name: "c".to_string(),
            ssh: SSHConfig {
                host: "h".to_string(),
                auth_type: AUTH_CREDENTIAL.to_string(),
                credential_key: "k".to_string(),
                password: "leftover".to_string(),
                private_key: "leftover".to_string(),
                key_file: "leftover".to_string(),
                passphrase: "leftover".to_string(),
                ..SSHConfig::default()
            },
            ..Connection::default()
        };
        credential_connection.validate().unwrap();
        assert!(credential_connection.ssh.password.is_empty());
        assert!(credential_connection.ssh.private_key.is_empty());
        assert!(credential_connection.ssh.key_file.is_empty());
        assert!(credential_connection.ssh.passphrase.is_empty());
    }

    #[test]
    fn local_env_drops_empty_and_invalid_keys() {
        let mut connection = Connection {
            name: "local".to_string(),
            typ: TYPE_LOCAL.to_string(),
            local: LocalConfig {
                shell: "/bin/sh".to_string(),
                env: BTreeMap::from([
                    (" A ".to_string(), "1".to_string()),
                    ("".to_string(), "x".to_string()),
                    ("B=C".to_string(), "y".to_string()),
                ]),
                ..LocalConfig::default()
            },
            ..Connection::default()
        };
        connection.validate().unwrap();
        assert_eq!(connection.local.env.len(), 1);
        assert_eq!(connection.local.env.get("A").map(String::as_str), Some("1"));
    }

    #[test]
    fn merge_secrets_restores_masks_and_handles_host_key() {
        let source = Connection {
            quick_access_dirs: Some(vec!["/a".to_string()]),
            ssh: SSHConfig {
                host: "10.0.0.1".to_string(),
                port: 22,
                password: "pw".to_string(),
                private_key: "pk".to_string(),
                passphrase: "ph".to_string(),
                host_key: "SHA256:x".to_string(),
                host_key_type: KEY_ALGO_ED25519.to_string(),
                proxy: Proxy {
                    password: "sp".to_string(),
                    ..Proxy::default()
                },
                ..SSHConfig::default()
            },
            telnet: TelnetConfig {
                password: "tp".to_string(),
                proxy: Proxy {
                    password: "tpp".to_string(),
                    ..Proxy::default()
                },
                ..TelnetConfig::default()
            },
            ..Connection::default()
        };
        let mut copy = Connection {
            ssh: SSHConfig {
                host: "10.0.0.1".to_string(),
                port: 22,
                password: SECRET_MASK.to_string(),
                private_key: SECRET_MASK.to_string(),
                passphrase: SECRET_MASK.to_string(),
                host_key: "SHA256:x".to_string(),
                host_key_type: KEY_ALGO_ED25519.to_string(),
                proxy: Proxy {
                    password: SECRET_MASK.to_string(),
                    ..Proxy::default()
                },
                ..SSHConfig::default()
            },
            telnet: TelnetConfig {
                password: SECRET_MASK.to_string(),
                proxy: Proxy {
                    password: SECRET_MASK.to_string(),
                    ..Proxy::default()
                },
                ..TelnetConfig::default()
            },
            ..Connection::default()
        };
        copy_connection(&source, &mut copy);
        assert_eq!(copy.ssh.password, "pw");
        assert_eq!(copy.ssh.private_key, "pk");
        assert_eq!(copy.ssh.passphrase, "ph");
        assert_eq!(copy.ssh.proxy.password, "sp");
        assert_eq!(copy.telnet.password, "tp");
        assert_eq!(copy.telnet.proxy.password, "tpp");
        assert_eq!(copy.ssh.host_key, "SHA256:x");
        assert_eq!(copy.quick_access_dirs, source.quick_access_dirs);
        copy.quick_access_dirs.as_mut().unwrap()[0] = "/changed".to_string();
        assert_eq!(source.quick_access_dirs.as_ref().unwrap()[0], "/a");

        let mut moved = Connection {
            ssh: SSHConfig {
                host: "10.0.0.2".to_string(),
                port: 22,
                host_key: "SHA256:x".to_string(),
                ..SSHConfig::default()
            },
            ..Connection::default()
        };
        merge_secrets(&source, &mut moved);
        assert!(moved.ssh.host_key.is_empty());
        assert!(moved.ssh.host_key_type.is_empty());
    }

    #[test]
    fn view_and_secrets_mask_only_designated_fields() {
        let connection = Connection {
            ssh: SSHConfig {
                password: "sp".to_string(),
                private_key: "pk".to_string(),
                passphrase: "ph".to_string(),
                proxy: Proxy {
                    password: "pp".to_string(),
                    ..Proxy::default()
                },
                ..SSHConfig::default()
            },
            telnet: TelnetConfig {
                password: "tp".to_string(),
                proxy: Proxy {
                    password: "tpp".to_string(),
                    ..Proxy::default()
                },
                ..TelnetConfig::default()
            },
            ..Connection::default()
        };
        let view = view_connection(&connection);
        assert_eq!(view.ssh.password, SECRET_MASK);
        assert_eq!(view.ssh.private_key, SECRET_MASK);
        assert_eq!(view.ssh.passphrase, SECRET_MASK);
        assert_eq!(view.ssh.proxy.password, SECRET_MASK);
        assert_eq!(view.telnet.password, SECRET_MASK);
        assert_eq!(view.telnet.proxy.password, SECRET_MASK);
        assert_eq!(view.quick_access_dirs, Some(Vec::new()));
        assert_eq!(connection_secrets(&connection)["ssh.password"], "sp");
        assert_eq!(connection_secrets(&connection)["ssh.proxy.password"], "pp");
        assert_eq!(connection_secrets(&connection)["telnet.password"], "tp");
        assert!(!connection_secrets(&connection).contains_key("ssh.privateKey"));
    }

    #[test]
    fn credential_validation_merge_view_and_resolution() {
        let mut credential = Credential {
            name: " nas key ".to_string(),
            auth_type: AUTH_KEY.to_string(),
            username: " root ".to_string(),
            private_key: key_material(),
            password: "pw".to_string(),
            passphrase: String::new(),
            ..Credential::default()
        };
        credential.validate().unwrap();
        assert_eq!(credential.name, "nas key");
        assert_eq!(credential.auth_type, AUTH_KEY);
        assert_eq!(credential.username, "root");
        assert!(credential.enable);
        assert_eq!(view_credential(&credential).private_key, SECRET_MASK);

        let mut updated = Credential {
            password: SECRET_MASK.to_string(),
            private_key: SECRET_MASK.to_string(),
            passphrase: "new".to_string(),
            ..Credential::default()
        };
        merge_credential_secrets(&credential, &mut updated);
        assert_eq!(updated.password, "pw");
        assert_eq!(updated.private_key, key_material());
        assert_eq!(updated.passphrase, "new");

        let mut ssh = SSHConfig {
            auth_type: AUTH_CREDENTIAL.to_string(),
            credential_key: "k".to_string(),
            ..SSHConfig::default()
        };
        let credential = Credential {
            key: "k".to_string(),
            auth_type: AUTH_PASSWORD.to_string(),
            username: "admin".to_string(),
            password: "secret".to_string(),
            enable: true,
            ..Credential::default()
        };
        resolve_credential(&mut ssh, std::slice::from_ref(&credential)).unwrap();
        assert_eq!(ssh.username, "admin");
        assert_eq!(ssh.password, "secret");
        assert_eq!(ssh.auth_type, AUTH_PASSWORD);

        let mut empty_user = SSHConfig {
            auth_type: AUTH_CREDENTIAL.to_string(),
            credential_key: "k".to_string(),
            ..SSHConfig::default()
        };
        let no_user = Credential {
            key: "k".to_string(),
            auth_type: AUTH_PASSWORD.to_string(),
            enable: true,
            ..Credential::default()
        };
        assert_eq!(
            resolve_credential(&mut empty_user, &[no_user])
                .unwrap_err()
                .0,
            "请填写用户名，或在认证预设中设置默认用户名"
        );
    }

    #[test]
    fn credential_usage_blocks_removal() {
        let connections = vec![
            Connection {
                name: "nas".to_string(),
                typ: TYPE_SSH.to_string(),
                ssh: SSHConfig {
                    auth_type: AUTH_CREDENTIAL.to_string(),
                    credential_key: "k".to_string(),
                    ..SSHConfig::default()
                },
                ..Connection::default()
            },
            Connection {
                name: "other".to_string(),
                typ: TYPE_SSH.to_string(),
                ..Connection::default()
            },
        ];
        assert_eq!(credential_users(&connections, "k"), vec!["nas"]);
        assert_eq!(
            validate_credential_removal(&connections, "k")
                .unwrap_err()
                .0,
            "认证预设正被以下连接使用，请先修改这些连接：nas"
        );
        assert!(validate_credential_removal(&connections, "missing").is_ok());
    }

    #[test]
    fn shortcuts_validate_name_command_and_limit() {
        let shortcuts = vec![Shortcut {
            name: " 磁盘 ".to_string(),
            command: "df -h".to_string(),
            send_enter: true,
        }];
        let normalized = normalize_shortcuts(&shortcuts).unwrap();
        assert_eq!(normalized[0].name, "磁盘");
        assert!(normalized[0].send_enter);

        let empty_name = vec![Shortcut {
            name: " ".to_string(),
            command: "x".to_string(),
            send_enter: false,
        }];
        assert_eq!(
            normalize_shortcuts(&empty_name).unwrap_err().0,
            "快捷命令的名称与命令不能为空"
        );
        let too_many = vec![Shortcut::default(); MAX_SHORTCUTS + 1];
        assert_eq!(
            normalize_shortcuts(&too_many).unwrap_err().0,
            "快捷命令最多 500 条"
        );
    }

    #[test]
    fn access_gate_and_two_factor_state_match_go_rules() {
        let security = Security::default();
        assert_eq!(
            access_decision(&security, true),
            AccessDecision::NeedAgreement
        );
        let security = Security {
            agreement_accepted: true,
            two_fa_enable: true,
            two_fa_key: "JBSWY3DPEHPK3PXP".to_string(),
        };
        assert_eq!(
            access_decision(&security, false),
            AccessDecision::NeedTwoFactor
        );
        assert_eq!(access_decision(&security, true), AccessDecision::Allow);
        let view = security_view(&security, true);
        assert!(view.verified && view.two_fa_enable);

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let mut state = TwoFactorState::new();
        assert!(!state.is_verified("t:token", now));
        state.mark("t:token", now);
        assert!(state.is_verified("t:token", now + VERIFY_TTL));
        assert!(!state.is_verified("t:token", now + VERIFY_TTL + Duration::from_secs(1)));
        for _ in 0..MAX_VERIFY_FAILS - 1 {
            state.fail("ip:1.2.3.4", now);
        }
        assert!(!state.is_locked("ip:1.2.3.4", now));
        state.fail("ip:1.2.3.4", now);
        assert!(state.is_locked("ip:1.2.3.4", now));
        assert!(!state.is_locked("ip:1.2.3.4", now + VERIFY_LOCKOUT));
        state.mark("t:token", now);
        state.clear();
        assert!(!state.is_verified("t:token", now));
    }

    #[test]
    fn text_frame_json_matches_go_map_encoding() {
        assert_eq!(text_frame("p", "").data, br#"{"t":"p"}"#);
        assert_eq!(text_frame("s", "abc").data, br#"{"d":"abc","t":"s"}"#);
        assert_eq!(
            text_frame("n", "a\"b\\c\nd").data,
            br#"{"d":"a\"b\\c\nd","t":"n"}"#
        );
        assert_eq!(
            text_frame("x", "<>&").data,
            br#"{"d":"\u003c\u003e\u0026","t":"x"}"#
        );
    }

    #[test]
    fn replay_snapshot_skips_leading_continuation_bytes() {
        assert_eq!(replay_snapshot("中字".as_bytes()), "中字".as_bytes());
        assert_eq!(replay_snapshot(&[0x96, 0xad, b'a', b'b', b'c']), b"abc");
        assert_eq!(
            replay_snapshot(&[0x80, 0x80, 0x80, 0x80, b'x']),
            &[0x80, b'x']
        );
    }

    #[test]
    fn session_size_reservation_and_expiry_rules() {
        assert_eq!(parse_size(Some("100"), Some("30")), (100, 30));
        assert_eq!(parse_size(Some("0"), Some("30")), (0, 0));
        assert_eq!(parse_size(Some("bad"), Some("30")), (0, 0));
        assert_eq!(terminal_size(0, 0), (80, 24));
        assert!(can_reserve(0, 0, 1));
        assert!(!can_reserve(1, 0, 1));
        assert!(!can_reserve(0, 1, 1));

        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(10_000);
        let state = ExpiryState {
            ended: false,
            attached: 1,
            last_active: now - Duration::from_secs(600),
            detached_at: None,
        };
        assert_eq!(expire_reason(&state, now, 0, 1), None);
        assert_eq!(
            expire_reason(&state, now, 1, 0),
            Some("空闲超时，会话已结束")
        );
        let detached = ExpiryState {
            attached: 0,
            detached_at: Some(now - Duration::from_secs(30)),
            ..state
        };
        assert_eq!(expire_reason(&detached, now, 0, 1), None);
        let expired = ExpiryState {
            detached_at: Some(now - Duration::from_secs(120)),
            ..detached
        };
        assert_eq!(
            expire_reason(&expired, now, 0, 1),
            Some("断线保留超时，会话已结束")
        );
        let ended = ExpiryState {
            ended: true,
            ..expired
        };
        assert_eq!(expire_reason(&ended, now, 1, 1), None);
    }

    #[test]
    fn ring_buffer_trims_to_capacity() {
        let mut ring = Vec::new();
        for _ in 0..5 {
            ring_buffer_append(&mut ring, b"0123456789", 8);
        }
        assert!(ring.len() <= 16);
        assert_eq!(&ring[ring.len() - 8..], b"23456789");
    }

    #[test]
    fn clean_path_requires_absolute_posix_path() {
        assert_eq!(clean_path("/a/../b//c/.").unwrap(), "/b/c");
        assert_eq!(clean_path("/../a").unwrap(), "/a");
        assert_eq!(clean_path("/").unwrap(), "/");
        assert_eq!(
            clean_path("a").unwrap_err().0,
            "路径必须是以 / 开头的绝对路径"
        );
        assert_eq!(clean_path(" ").unwrap_err().0, "路径不能为空");
        assert_eq!(clean_path("/a\0b").unwrap_err().0, "路径包含非法字符");
    }

    #[test]
    fn safe_relative_path_blocks_traversal() {
        assert_eq!(safe_rel_path("a\\b/./c").unwrap(), "a/b/c");
        assert_eq!(safe_rel_path("").unwrap_err().0, "文件名为空");
        assert_eq!(safe_rel_path(".").unwrap_err().0, "文件名为空");
        assert_eq!(
            safe_rel_path("../a").unwrap_err().0,
            "文件路径不允许包含 .."
        );
        assert_eq!(
            safe_rel_path("a/../b").unwrap_err().0,
            "文件路径不允许包含 .."
        );
        assert_eq!(safe_rel_path("a\0b").unwrap_err().0, "文件名包含非法字符");
    }

    #[test]
    fn binary_detection_and_entry_sorting() {
        assert!(is_binary(&[0]));
        assert!(is_binary(&[0xff, 0xfe]));
        assert!(!is_binary("你好 gately".as_bytes()));

        let mut entries = vec![
            FileEntry {
                name: "b.txt".to_string(),
                is_dir: false,
                ..entry("b.txt")
            },
            FileEntry {
                name: "B.txt".to_string(),
                is_dir: false,
                ..entry("B.txt")
            },
            FileEntry {
                name: "z".to_string(),
                is_dir: true,
                ..entry("z")
            },
            FileEntry {
                name: "a".to_string(),
                is_dir: true,
                ..entry("a")
            },
        ];
        sort_entries(&mut entries);
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            vec!["a", "z", "B.txt", "b.txt"]
        );
    }

    fn entry(name: &str) -> FileEntry {
        FileEntry {
            name: name.to_string(),
            path: format!("/{}", name),
            is_dir: false,
            is_link: false,
            size: 0,
            mode: 0o644,
            mode_str: "-rw-r--r--".to_string(),
            mod_time: SystemTime::UNIX_EPOCH,
            owner: String::new(),
        }
    }

    #[test]
    fn archive_helpers_and_zip_slip_guard() {
        assert_eq!(archive_format("A.ZIP"), ARCHIVE_ZIP);
        assert_eq!(archive_format("a.tgz"), ARCHIVE_TAR_GZ);
        assert_eq!(archive_format("a.tar.gz"), ARCHIVE_TAR_GZ);
        assert_eq!(archive_format("a.tar"), ARCHIVE_TAR);
        assert_eq!(archive_format("a.txt"), "");
        assert_eq!(archive_suffix(ARCHIVE_ZIP), ".zip");
        assert_eq!(archive_suffix(ARCHIVE_TAR), ".tar.gz");
        assert_eq!(safe_entry_path("/dest", "./").unwrap(), "");
        assert_eq!(
            safe_entry_path("/dest", "a/../b").unwrap_err().0,
            "压缩包包含非法路径: a/../b"
        );
        assert_eq!(
            safe_entry_path("/dest", "..\\b").unwrap_err().0,
            "压缩包包含非法路径: ../b"
        );
        assert_eq!(
            safe_entry_path("/dest", "sub/a.txt").unwrap(),
            "/dest/sub/a.txt"
        );
        assert_eq!(safe_entry_path("/", "a").unwrap(), "/a");
    }

    #[test]
    fn host_key_labels_and_shell_quote_match_go() {
        assert_eq!(plain_host_key_label(KEY_ALGO_ED25519), "ED25519");
        assert_eq!(plain_host_key_label(KEY_ALGO_RSA), "RSA");
        assert_eq!(plain_host_key_label(KEY_ALGO_ECDSA_256), "ECDSA");
        assert_eq!(plain_host_key_label("ssh-unknown"), "UNKNOWN");
        assert_eq!(host_key_type_label(CERT_ALGO_ED25519), "ED25519-CERT");
        assert_eq!(
            host_key_type_label("custom-cert-v01@openssh.com"),
            "custom-cert-v01@openssh.com"
        );
        assert_eq!(describe_host_key("", "SHA256:x"), "SHA256:x");
        assert_eq!(
            describe_host_key(KEY_ALGO_ED25519, "SHA256:x"),
            "ED25519 SHA256:x"
        );
        assert_eq!(
            host_key_algorithms(KEY_ALGO_RSA),
            vec![KEY_ALGO_RSA_SHA256, KEY_ALGO_RSA_SHA512, KEY_ALGO_RSA]
        );
        assert_eq!(
            host_key_algorithms(KEY_ALGO_ED25519),
            vec![KEY_ALGO_ED25519]
        );
        assert_eq!(shell_quote("/data/it's"), "'/data/it'\\''s'");
    }

    #[test]
    fn loaded_config_fill_defaults_without_validation() {
        let mut config = FileConfig {
            settings: Settings {
                max_sessions: 5,
                ..Settings::default()
            },
            connections: vec![
                Connection {
                    name: "ssh".to_string(),
                    ssh: SSHConfig {
                        host: "h".to_string(),
                        ..SSHConfig::default()
                    },
                    ..Connection::default()
                },
                Connection {
                    name: "telnet".to_string(),
                    typ: TYPE_TELNET.to_string(),
                    telnet: TelnetConfig {
                        host: "h".to_string(),
                        ..TelnetConfig::default()
                    },
                    ..Connection::default()
                },
            ],
            ..FileConfig::default()
        };
        config.normalize_loaded();
        assert_eq!(config.settings.max_sessions, 5);
        assert_eq!(config.settings.buffer_size, 256);
        assert_eq!(config.connections[0].typ, TYPE_SSH);
        assert_eq!(config.connections[0].ssh.port, 22);
        assert_eq!(config.connections[1].telnet.port, 23);
    }

    #[test]
    fn module_exposes_go_route_contract() {
        let module = Module::new();
        assert_eq!(module.id(), ID);
        assert_eq!(module.title(), "Web 终端");
        let all = module.routes();
        assert_eq!(all.len(), 60);
        assert_eq!(all[0], Route::new("GET", "connections"));
        assert!(all.contains(&Route::new("POST", "connections/test")));
        assert!(all.contains(&Route::new("GET", "connections/{key}/secrets")));
        assert!(all.contains(&Route::new("POST", "security/verify2fa")));
        assert!(all.contains(&Route::new("GET", "sftp/{key}/preview-archive")));
        assert!(all.contains(&Route::new("DELETE", "splitlayout")));
    }
}
