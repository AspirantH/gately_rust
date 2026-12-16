//! FTP 配置模型、校验与共享用户语义（对应 Go `internal/modules/ftp` 与 `internal/fileusers`）。

use serde::{Deserialize, Serialize};
use serde_json::Map;
use std::path::Path;

pub const DEFAULT_PORT: i32 = 2121;
pub const TLSOPTIONAL: i32 = 0;
pub const TLSMANDATORY: i32 = 1;
pub const TLSIMPLICIT: i32 = 2;
pub const SECRET_MASK: &str = "********";
const MAX_REMARK: usize = 200;

/// 虚拟根目录下的一个挂载目录，字段对齐 Go `mountfs.Mount`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Mount {
    pub name: String,
    pub path: String,
    pub read_only: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// 一个 FTP 账号；结构对齐 Go `ftp.User`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct User {
    pub name: String,
    pub password: String,
    pub root: String,
    pub read_only: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub mounts: Vec<Mount>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub remark: String,
    #[serde(skip_serializing_if = "is_false")]
    pub disabled: bool,
}

/// 模块配置，字段对齐 Go `ftp.Settings`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub enable: bool,
    pub listen_ip: String,
    pub port: i32,
    pub passive_start: i32,
    pub passive_end: i32,
    pub public_host: String,
    pub tls_mode: i32,
    pub mdns: bool,
    pub mdns_name: String,
    pub idle_timeout: i32,
    pub connection_timeout: i32,
    pub disable_active_mode: bool,
    pub users: Vec<User>,
    pub shared_users: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            listen_ip: String::new(),
            port: DEFAULT_PORT,
            passive_start: 0,
            passive_end: 0,
            public_host: String::new(),
            tls_mode: TLSOPTIONAL,
            mdns: false,
            mdns_name: String::new(),
            idle_timeout: 900,
            connection_timeout: 30,
            disable_active_mode: false,
            users: Vec::new(),
            shared_users: false,
        }
    }
}

/// `fileusers.json` 的内容；WebDAV、FTP、SMB 共用同一份文件。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SharedFile {
    pub users: Vec<User>,
    #[serde(rename = "selfService", alias = "self_service")]
    #[serde(skip_serializing_if = "is_false")]
    pub self_service: bool,
}

/// 两种路径写法都接受，避免测试在不同平台上对绝对路径的判定不一致。
pub fn is_abs_path(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with('\\') {
        return true;
    }
    let bytes = path.as_bytes();
    bytes.len() >= 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn norm_path(path: &str) -> String {
    let mut out = path.trim().replace('/', "\\");
    while out.ends_with('\\') && out.len() > 1 {
        out.pop();
    }
    out.to_lowercase()
}

/// 判断目录是否位于 `base` 之内（含其自身），用于拒绝把配置目录暴露给文件服务用户。
pub fn inside_dir(path: &str, base: &Path) -> bool {
    let base = norm_path(&base.to_string_lossy());
    let path = norm_path(path);
    !base.is_empty() && (path == base || path.starts_with(&(base.clone() + "\\")))
}

pub fn mask(value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_owned()
    }
}

pub fn is_mask(value: &str) -> bool {
    value == SECRET_MASK
}

/// 去空白并检查备注长度，对应 Go `fileusers.NormalizeRemark`。
pub fn normalize_remark(name: &str, remark: &mut String) -> Result<(), String> {
    *remark = remark.trim().to_owned();
    if remark.chars().count() > MAX_REMARK {
        return Err(format!("用户 {name} 的备注不能超过 {MAX_REMARK} 个字符"));
    }
    Ok(())
}

/// 校验挂载列表，对应 Go `mountfs.Validate`。
pub fn validate_mounts(mounts: &mut [Mount]) -> Result<(), String> {
    let mut seen: Vec<String> = Vec::new();
    for mount in mounts.iter_mut() {
        mount.name = mount.name.trim().to_owned();
        mount.path = mount.path.trim().to_owned();
        if mount.name.is_empty() {
            return Err("挂载名称不能为空".into());
        }
        if mount.name == "." || mount.name == ".." || mount.name.contains(['/', '\\']) {
            return Err(format!("挂载名称 {:?} 无效", mount.name));
        }
        if seen.iter().any(|name| name == &mount.name) {
            return Err(format!("挂载名称 {} 重复", mount.name));
        }
        seen.push(mount.name.clone());
        if !is_abs_path(&mount.path) {
            return Err(format!("挂载 {} 的目录需为绝对路径", mount.name));
        }
    }
    Ok(())
}

impl Settings {
    /// 规范化：补默认端口/超时，去监听地址方括号与首尾空白、去广播名与公网 IP 空白。
    pub fn normalize(&mut self) {
        if self.port == 0 {
            self.port = DEFAULT_PORT;
        }
        if self.idle_timeout == 0 {
            self.idle_timeout = 900;
        }
        if self.connection_timeout == 0 {
            self.connection_timeout = 30;
        }
        self.listen_ip = self.listen_ip.trim().trim_matches(['[', ']']).to_owned();
        self.mdns_name = self.mdns_name.trim().to_owned();
        self.public_host = self.public_host.trim().to_owned();
    }

    /// 校验配置，对应 Go `ftp.Settings.Validate`。
    pub fn validate(&mut self) -> Result<(), String> {
        self.normalize();
        if !(1..=65535).contains(&self.port) {
            return Err("端口无效".into());
        }
        if !self.listen_ip.is_empty() && self.listen_ip.parse::<std::net::IpAddr>().is_err() {
            return Err("监听地址无效".into());
        }
        validate_mdns_name(&self.mdns_name)?;
        if !self.public_host.is_empty() && self.public_host.parse::<std::net::IpAddr>().is_err() {
            return Err("被动模式对外 IP 无效，仅支持 IP 地址".into());
        }
        if (self.passive_start != 0 || self.passive_end != 0)
            && (self.passive_start < 1
                || self.passive_end > 65535
                || self.passive_start > self.passive_end)
        {
            return Err("被动端口范围无效".into());
        }
        if !(TLSOPTIONAL..=TLSIMPLICIT).contains(&self.tls_mode) {
            return Err("TLS 模式无效".into());
        }
        if self.idle_timeout < 0 || self.connection_timeout < 0 {
            return Err("超时时间不能为负数".into());
        }
        let mut seen: Vec<String> = Vec::new();
        for user in &mut self.users {
            user.name = user.name.trim().to_owned();
            if user.name.is_empty() || user.password.is_empty() {
                return Err("用户名和密码不能为空".into());
            }
            if seen.iter().any(|name| name == &user.name) {
                return Err(format!("用户 {} 重复", user.name));
            }
            seen.push(user.name.clone());
            normalize_remark(&user.name, &mut user.remark)?;
            if !user.mounts.is_empty() {
                // 多目录模式下根目录为虚拟目录，清空单目录字段，避免两套配置并存。
                user.root.clear();
                user.read_only = false;
                validate_mounts(&mut user.mounts)
                    .map_err(|error| format!("用户 {}: {error}", user.name))?;
                continue;
            }
            if !is_abs_path(&user.root) {
                return Err(format!("用户 {} 的目录需为绝对路径", user.name));
            }
        }
        // 停用的用户只是暂停登录，仍算作已添加的用户。
        if self.enable && self.users.is_empty() && !self.shared_users {
            return Err("启用 FTP 时至少添加一个用户".into());
        }
        Ok(())
    }

    /// 保存前拒绝用户目录位于配置目录之内，对应 Go `ftp.Settings.checkDirs`。
    pub fn check_dirs(&self, config_dir: Option<&Path>) -> Result<(), String> {
        let Some(config_dir) = config_dir else {
            return Ok(());
        };
        for user in &self.users {
            if !user.mounts.is_empty() {
                for mount in &user.mounts {
                    if inside_dir(&mount.path, config_dir) {
                        return Err(format!(
                            "用户 {}: 目录 {} 不能位于配置目录内",
                            user.name, mount.path
                        ));
                    }
                }
            } else if inside_dir(&user.root, config_dir) {
                return Err(format!(
                    "用户 {}: 目录 {} 不能位于配置目录内",
                    user.name, user.root
                ));
            }
        }
        Ok(())
    }

    /// 生成 GET /settings 的响应：用户密码脱敏，附加运行状态。
    pub fn view(&self, running: bool, error: &str) -> serde_json::Value {
        let mut value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let Some(users) = value
            .get_mut("users")
            .and_then(serde_json::Value::as_array_mut)
        {
            for user in users {
                if let Some(object) = user.as_object_mut() {
                    let plain = object
                        .get("password")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    object.insert("password".into(), serde_json::Value::String(mask(plain)));
                }
            }
        }
        let mut out = serde_json::Map::new();
        out.insert("settings".into(), value);
        out.insert("running".into(), serde_json::Value::Bool(running));
        out.insert("error".into(), serde_json::Value::String(error.to_owned()));
        serde_json::Value::Object(out)
    }
}

/// mDNS 广播名校验，对应 Go `mdns.ValidateName`。
pub fn validate_mdns_name(name: &str) -> Result<(), String> {
    if name.len() > 63 {
        return Err("广播名称不能超过 63 字节（约 21 个汉字）".into());
    }
    if name.chars().any(|c| c == '.' || c.is_control()) {
        return Err("广播名称不能包含点号或控制字符".into());
    }
    Ok(())
}

/// 用户密码明文，按用户名索引，对应 Go `userPasswords`。
pub fn user_passwords(users: &[User]) -> Map<String, serde_json::Value> {
    let mut out = Map::new();
    for user in users {
        out.insert(
            user.name.clone(),
            serde_json::Value::String(user.password.clone()),
        );
    }
    out
}

/// 把提交中仍为占位符的密码恢复为原值，对应 Go `crud.KeepSecrets`。
pub fn keep_secrets(old: &[User], updated: &mut [User]) {
    let mut by_name: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for user in old {
        by_name.insert(user.name.trim().to_owned(), user.password.clone());
    }
    let new_names: std::collections::HashSet<String> = updated
        .iter()
        .map(|user| user.name.trim().to_owned())
        .collect();
    let updated_len = updated.len();
    for (index, user) in updated.iter_mut().enumerate() {
        if !is_mask(&user.password) {
            continue;
        }
        let key = user.name.trim().to_owned();
        let mut prev = by_name.get(&key).cloned().unwrap_or_default();
        if !by_name.contains_key(&key)
            && old.len() == updated_len
            && old
                .get(index)
                .is_some_and(|item| !new_names.contains(item.name.trim()))
        {
            prev = old[index].password.clone();
        }
        user.password = prev;
    }
}

/// 共享用户校验，对应 Go `fileusers.Validate`。
pub fn validate_shared(users: &mut [User]) -> Result<(), String> {
    let mut seen: Vec<String> = Vec::new();
    for user in users.iter_mut() {
        user.name = user.name.trim().to_owned();
        if user.name.is_empty() || user.password.is_empty() {
            return Err("共享用户的用户名和密码不能为空".into());
        }
        if user.name.contains(':') {
            return Err(format!("共享用户名 {:?} 不能包含冒号", user.name));
        }
        let key = user.name.to_lowercase();
        if seen.iter().any(|name| name == &key) {
            return Err(format!("共享用户 {} 重复（不区分大小写）", user.name));
        }
        seen.push(key);
        normalize_remark(&user.name, &mut user.remark)?;
        if !user.mounts.is_empty() {
            user.root.clear();
            user.read_only = false;
            validate_mounts(&mut user.mounts)
                .map_err(|error| format!("共享用户 {}: {error}", user.name))?;
            continue;
        }
        user.root = user.root.trim().to_owned();
        if !is_abs_path(&user.root) {
            return Err(format!("共享用户 {} 的目录需为绝对路径", user.name));
        }
    }
    Ok(())
}

/// 共享用户视图：密码脱敏。
pub fn masked_shared(users: &[User]) -> Vec<User> {
    users
        .iter()
        .map(|user| User {
            password: mask(&user.password),
            ..user.clone()
        })
        .collect()
}

/// 开启共享用户后实际可登录的共享用户数；与本地用户同名时只按本地用户计算。
pub fn count_shared(local: &[String], shared: &[User], fold: bool) -> usize {
    let key = |name: &str| {
        if fold {
            name.to_lowercase()
        } else {
            name.to_owned()
        }
    };
    let names: std::collections::HashSet<String> = local.iter().map(|name| key(name)).collect();
    shared
        .iter()
        .filter(|user| !names.contains(&key(&user.name)))
        .count()
}

/// 不含密码的用户列表指纹；相同表示一次修改只改了密码。
pub fn shape(users: &[User]) -> String {
    let mut out = String::new();
    for user in users {
        out.push_str(&format!(
            "{:?}\0{:?}\0{}\0",
            user.name, user.root, user.read_only
        ));
        for mount in &user.mounts {
            out.push_str(&format!(
                "{:?}\u{1}{:?}\u{1}{}\0",
                mount.name, mount.path, mount.read_only
            ));
        }
        out.push('\n');
    }
    out
}

/// 返回密码发生变化的用户名（区分大小写）。
pub fn password_changed(old: &[User], updated: &[User]) -> Vec<String> {
    let mut prev = std::collections::HashMap::new();
    for user in old {
        prev.insert(user.name.clone(), user.password.clone());
    }
    let mut out = Vec::new();
    for user in updated {
        match prev.get(&user.name) {
            Some(password) if password == &user.password => {}
            _ => out.push(user.name.clone()),
        }
    }
    out
}
