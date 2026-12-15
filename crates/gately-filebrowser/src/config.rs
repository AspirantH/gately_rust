//! File Browser 配置模型与校验，对应 Go `internal/modules/filebrowser/instance.go`。

use gately_crud::CrudRecord;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const SECRET_MASK: &str = "********";
pub const AUTH_PASSWORD: &str = "password";
pub const AUTH_PROXY: &str = "proxy";
pub const AUTH_NONE: &str = "noauth";
pub const DEFAULT_ADMIN_USER: &str = "admin";
pub const DEFAULT_PROXY_HEADER: &str = "Remote-User";
pub const MIN_ADMIN_PASSWORD: usize = 8;
pub const DEFAULT_TOKEN_HOURS: i32 = 2;
pub const MAX_ACCESS_URLS: usize = 10;
const MAX_GROUP_LEN: usize = 64;

const LOCALES: &[&str] = &[
    "ar", "bg", "cz", "de", "el", "en", "es", "fr", "he", "hu", "it", "ja", "ko", "nl-be", "nl",
    "pl", "pt-br", "pt", "ro", "ru", "sk", "sv-se", "tr", "ua", "zh-cn", "zh-tw",
];

/// 模块级设置，字段对齐 Go `filebrowser.Settings`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub bin_path: String,
}

/// 在线安装设置，字段对齐 Go `binstall.Config`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallConfig {
    pub proxy: String,
}

/// 一个共享目录，字段对齐 Go `filebrowser.Source`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Source {
    pub path: String,
    pub name: String,
    pub read_only: bool,
}

/// 一个 File Browser 实例，字段对齐 Go `filebrowser.Instance`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Instance {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub listen_ip: String,
    pub port: i32,
    pub base_url: String,
    pub sources: Vec<Source>,
    pub auth_method: String,
    pub proxy_header: String,
    pub admin_user: String,
    pub admin_password: String,
    pub trust_proxy_headers: bool,
    pub disable_web_dav: bool,
    pub locale: String,
    pub token_hours: i32,
    pub access_urls: Vec<String>,
    pub extra_config: String,
    pub remark: String,
}

impl CrudRecord for Instance {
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
    fn order(&self) -> u64 {
        0
    }
    fn set_order(&mut self, _order: u64) {}
}

/// 模块的完整配置文件，对应 Go `fileConfig`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileConfig {
    pub settings: Settings,
    pub install: InstallConfig,
    pub instances: Vec<Instance>,
}

pub fn mask(value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_owned()
    }
}

/// 修改时沿用仍为占位符的管理员密码，对应 Go `crud.KeepSecret`。
pub fn keep_secret(old: &str, updated: &mut String) {
    if updated == SECRET_MASK {
        *updated = old.to_owned();
    }
}

pub fn normalize_group(group: &mut String) -> Result<(), String> {
    *group = group.trim().to_owned();
    if group.chars().count() > MAX_GROUP_LEN {
        return Err(format!("分组名称不能超过 {MAX_GROUP_LEN} 个字符"));
    }
    Ok(())
}

fn default_source_name(path: &str) -> String {
    let trimmed = path.trim().trim_end_matches(['/', '\\']);
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or("");
    if base.is_empty() {
        "root".to_owned()
    } else {
        base.to_owned()
    }
}

impl Instance {
    /// 为留空参数补默认值；保存与加载时都调用。
    pub fn fill_defaults(&mut self) {
        self.base_url = self.base_url.trim().to_owned();
        if self.base_url.is_empty() {
            self.base_url = "/".into();
        }
        if self.auth_method.is_empty() {
            self.auth_method = AUTH_PASSWORD.into();
        }
        self.proxy_header = self.proxy_header.trim().to_owned();
        if self.auth_method == AUTH_PROXY && self.proxy_header.is_empty() {
            self.proxy_header = DEFAULT_PROXY_HEADER.into();
        }
        self.admin_user = self.admin_user.trim().to_owned();
        if self.admin_user.is_empty() {
            self.admin_user = DEFAULT_ADMIN_USER.into();
        }
        for source in &mut self.sources {
            source.name = source.name.trim().to_owned();
            if source.name.is_empty() {
                source.name = default_source_name(&source.path);
            }
        }
    }

    /// 校验并规范化实例配置，对应 Go `Instance.Validate`。
    pub fn validate_mut(&mut self) -> Result<(), String> {
        self.fill_defaults();
        normalize_group(&mut self.group)?;
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err("实例名称不能为空".into());
        }
        self.listen_ip = self.listen_ip.trim().trim_matches(['[', ']']).to_owned();
        if !self.listen_ip.is_empty() && self.listen_ip.parse::<std::net::IpAddr>().is_err() {
            return Err(format!("监听地址 {:?} 不是有效的 IP", self.listen_ip));
        }
        if !(1..=65535).contains(&self.port) {
            return Err("端口应在 1-65535 之间".into());
        }
        if !self.base_url.starts_with('/') {
            self.base_url = format!("/{}", self.base_url);
        }
        if !valid_base_url(&self.base_url) {
            return Err(format!("访问路径 {:?} 无效，应类似 /files", self.base_url));
        }
        self.validate_sources()?;
        match self.auth_method.as_str() {
            AUTH_PASSWORD | AUTH_PROXY | AUTH_NONE => {}
            method => return Err(format!("不支持的登录方式 {method:?}")),
        }
        if self.auth_method == AUTH_PROXY
            && !self
                .proxy_header
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(format!("用户名请求头 {:?} 无效", self.proxy_header));
        }
        if self
            .admin_user
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, ':' | '/' | '\\'))
        {
            return Err("管理员用户名不能包含空格、冒号或斜杠".into());
        }
        if self.auth_method == AUTH_PASSWORD && self.admin_password.is_empty() {
            return Err("请设置管理员密码".into());
        }
        if self.admin_password == SECRET_MASK {
            return Err("请重新填写管理员密码".into());
        }
        if !self.admin_password.is_empty()
            && self.admin_password.chars().count() < MIN_ADMIN_PASSWORD
        {
            return Err(format!("管理员密码至少 {MIN_ADMIN_PASSWORD} 位"));
        }
        self.locale = self.locale.trim().to_lowercase();
        if !self.locale.is_empty() && !LOCALES.contains(&self.locale.as_str()) {
            return Err(format!("不支持的界面语言 {:?}", self.locale));
        }
        if !(0..=8760).contains(&self.token_hours) {
            return Err("登录有效期应在 1-8760 小时之间".into());
        }
        self.extra_config = self.extra_config.trim().to_owned();
        validate_extra_config(&self.extra_config)?;
        self.validate_access_urls()
    }

    fn validate_sources(&mut self) -> Result<(), String> {
        if self.sources.is_empty() {
            return Err("请至少添加一个共享目录".into());
        }
        for source in &mut self.sources {
            source.path = source.path.trim().to_owned();
            if source.path.is_empty() || !is_abs_path(&source.path) {
                return Err(format!("共享目录 {:?} 必须是绝对路径", source.path));
            }
            source.path = normalize_path(&source.path);
            if source.name.is_empty() {
                return Err("目录名称不能为空".into());
            }
            if source.name.contains(['/', '\\']) {
                return Err(format!("目录名称 {:?} 不能包含斜杠", source.name));
            }
        }
        let mut seen: Vec<String> = Vec::new();
        for source in &self.sources {
            let key = source.name.to_lowercase();
            if seen.iter().any(|name| name == &key) {
                return Err(format!("目录名称 {:?} 重复", source.name));
            }
            seen.push(key);
        }
        Ok(())
    }

    fn validate_access_urls(&mut self) -> Result<(), String> {
        let mut out = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for raw in &self.access_urls {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            if !valid_access_url(raw) {
                return Err(format!(
                    "访问地址 {:?} 无效，应类似 https://files.example.com/",
                    raw
                ));
            }
            let key = raw.to_lowercase();
            if seen.iter().any(|item| item == &key) {
                continue;
            }
            seen.push(key);
            out.push(raw.to_owned());
        }
        if out.len() > MAX_ACCESS_URLS {
            return Err(format!("访问地址最多 {MAX_ACCESS_URLS} 个"));
        }
        self.access_urls = out;
        Ok(())
    }

    /// 第一个访问地址的协议、主机与端口，写入 File Browser 的 http.externalUrl。
    pub fn external_url(&self) -> String {
        let Some(raw) = self.access_urls.first() else {
            return String::new();
        };
        let Some((scheme, rest)) = raw.split_once("://") else {
            return String::new();
        };
        let host = rest.split('/').next().unwrap_or("");
        format!("{scheme}://{host}")
    }

    /// 生成 FileBrowser Quantum 配置 JSON；管理员密码通过环境变量传递。
    pub fn config_json(&self, data_dir: &Path) -> Value {
        let hours = if self.token_hours <= 0 {
            DEFAULT_TOKEN_HOURS
        } else {
            self.token_hours
        };
        let sources: Vec<Value> = self
            .sources
            .iter()
            .map(|source| {
                json!({
                    "path": source.path,
                    "name": source.name,
                    "config": {"defaultEnabled": true, "readOnly": source.read_only}
                })
            })
            .collect();
        let mut out = json!({
            "http": {
                "listen": self.listen_ip,
                "port": self.port,
                "baseURL": self.base_url,
                "externalUrl": self.external_url(),
                "trustProxyHeaders": self.trust_proxy_headers,
                "disableWebDAV": self.disable_web_dav
            },
            "server": {
                "database": {"path": data_dir.join("filebrowser.sqlite").to_string_lossy()},
                "cacheDir": data_dir.join("cache").to_string_lossy(),
                "logging": [{"levels": "info|warning|error", "apiLevels": "warning|error", "noColors": true}],
                "sources": sources
            },
            "auth": {
                "adminUsername": self.admin_user,
                "tokenExpirationHours": hours,
                "methods": {
                    "password": {
                        "enabled": self.auth_method == AUTH_PASSWORD,
                        "minLength": 5,
                        "signup": false
                    },
                    "proxy": {"enabled": false, "createUser": false},
                    "noauth": self.auth_method == AUTH_NONE
                }
            }
        });
        if self.auth_method == AUTH_PROXY {
            out["auth"]["methods"]["proxy"] = json!({
                "enabled": true,
                "header": self.proxy_header,
                "createUser": true
            });
        }
        if !self.locale.is_empty() {
            out["userDefaults"] = json!({"ui": {"locale": self.locale}});
        }
        out
    }

    /// 管理员密码经环境变量传递，不出现在配置文件与进程列表中。
    pub fn env(&self) -> Vec<(String, String)> {
        if self.admin_password.is_empty() {
            Vec::new()
        } else {
            vec![(
                "FILEBROWSER_ADMIN_PASSWORD".into(),
                self.admin_password.clone(),
            )]
        }
    }

    /// 实例的数据目录，存放数据库、缓存与生成的配置。
    pub fn data_dir(&self, config_dir: &Path) -> PathBuf {
        config_dir.join("filebrowser").join(&self.key)
    }
}

fn is_abs_path(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with('\\') {
        return true;
    }
    let bytes = path.as_bytes();
    bytes.len() >= 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn normalize_path(path: &str) -> String {
    let mut out = path.trim().replace('/', "\\");
    while out.ends_with('\\') && out.len() > 1 {
        out.pop();
    }
    out
}

fn valid_base_url(value: &str) -> bool {
    if !value.starts_with('/')
        || value.contains("//")
        || value.contains("/../")
        || value.ends_with("/..")
    {
        return false;
    }
    value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '/' | '-'))
}

fn valid_access_url(raw: &str) -> bool {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return false;
    };
    if !matches!(scheme, "http" | "https") || rest.is_empty() {
        return false;
    }
    if raw.contains('@') || raw.contains('?') || raw.contains('#') {
        return false;
    }
    let host = rest.split('/').next().unwrap_or("");
    !host.is_empty()
}

/// 附加配置不能覆盖表单管理的字段；这里只做关键键检查（完整 YAML 深度合并超出占位实现范围）。
fn validate_extra_config(extra: &str) -> Result<(), String> {
    const RESERVED: &[&str] = &[
        "http.listen",
        "http.port",
        "http.baseURL",
        "http.externalUrl",
        "http.trustProxyHeaders",
        "http.disableWebDAV",
        "server.database",
        "server.cacheDir",
        "server.logging",
        "server.sources",
        "auth.adminUsername",
        "auth.adminPassword",
        "auth.tokenExpirationHours",
        "auth.methods.password.enabled",
        "auth.methods.proxy",
        "auth.methods.noauth",
        "userDefaults.ui.locale",
    ];
    for line in extra.lines() {
        let line = line.trim();
        if line.starts_with('#') || !line.contains(':') {
            continue;
        }
        let key = line
            .split_once(':')
            .map(|(key, _)| key.trim())
            .unwrap_or("");
        if RESERVED.contains(&key)
            || key.starts_with("server.listen")
            || key.starts_with("server.port")
        {
            return Err(format!("附加配置不能设置由 Gately 管理的字段 {key}"));
        }
    }
    Ok(())
}

/// 判断目录是否位于 `base` 之内，用于拒绝把配置目录作为共享目录。
pub fn inside_dir(path: &str, base: &Path) -> bool {
    let base = normalize_path(&base.to_string_lossy());
    let path = normalize_path(path);
    !base.is_empty() && (path == base || path.starts_with(&(base.clone() + "\\")))
}
