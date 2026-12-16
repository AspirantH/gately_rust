//! SMB 配置模型、校验与共享用户语义（对应 Go `internal/modules/smb` 与 `internal/fileusers`）。

use serde::{Deserialize, Serialize};
use serde_json::Map;
use std::path::Path;

pub const DEFAULT_PORT: i32 = 445;
pub const SECRET_MASK: &str = "********";
pub const ISSUE_NAME: &str = "name";
pub const ISSUE_BCRYPT: &str = "bcrypt";
pub const ISSUE_SHARE: &str = "share";
const INVALID_NAME_CHARS: &str = r#""/\[]:;|=,+*?<>"#;
const MAX_REMARK: usize = 200;

/// 虚拟文件系统中的一个挂载目录，字段对齐 Go `mountfs.Mount`。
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

/// 一个 SMB 账号；结构对齐 Go `smb.User`。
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

/// 用户可见的一个共享，对应 Go `smb.Share`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Share {
    pub name: String,
    pub path: String,
    pub read_only: bool,
}

impl User {
    /// 单目录模式下一个以用户名命名的共享，多目录模式下每个挂载是一个共享。
    pub fn shares(&self) -> Vec<Share> {
        if self.mounts.is_empty() {
            return vec![Share {
                name: self.name.clone(),
                path: self.root.clone(),
                read_only: self.read_only,
            }];
        }
        self.mounts
            .iter()
            .map(|mount| Share {
                name: mount.name.clone(),
                path: mount.path.clone(),
                read_only: mount.read_only,
            })
            .collect()
    }
}

/// 模块配置，字段对齐 Go `smb.Settings`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub enable: bool,
    pub listen_ip: String,
    pub port: i32,
    pub require_encryption: bool,
    pub mdns: bool,
    pub mdns_name: String,
    pub users: Vec<User>,
    pub shared_users: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            listen_ip: String::new(),
            port: DEFAULT_PORT,
            require_encryption: false,
            mdns: false,
            mdns_name: String::new(),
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

/// 无法用于 SMB 的共享用户及原因代码，对应 Go `fileusers.Issue`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Issue {
    pub name: String,
    pub reason: String,
}

/// 当前平台能否运行内置的 SMB 服务：Go 版只支持 Linux 与 macOS。
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub const SUPPORTED: bool = true;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub const SUPPORTED: bool = false;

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

/// 判断目录是否位于 `base` 之内（含其自身）。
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

/// 用户名或共享名能否被 Windows、macOS 与 Linux 客户端使用，对应 Go `smb.validName`。
pub fn valid_name(name: &str) -> bool {
    if name.is_empty()
        || name.chars().count() > 80
        || name.chars().any(|c| INVALID_NAME_CHARS.contains(c))
    {
        return false;
    }
    if name.chars().any(|c| c < '\u{20}' || c == '\u{7f}') {
        return false;
    }
    !name.eq_ignore_ascii_case("IPC$") && !name.starts_with('.') && !name.ends_with('.')
}

fn is_bcrypt(password: &str) -> bool {
    password.starts_with("$2") && password.len() == 60
}

/// 检查共享用户能否用于 SMB，返回原因代码（空串表示可用），对应 Go `smb.sharedIssue`。
pub fn shared_issue(user: &User) -> &'static str {
    if !valid_name(&user.name) {
        return ISSUE_NAME;
    }
    if is_bcrypt(&user.password) {
        return ISSUE_BCRYPT;
    }
    let mut names: Vec<String> = Vec::new();
    for mount in &user.mounts {
        if !valid_name(&mount.name)
            || names
                .iter()
                .any(|name| name.eq_ignore_ascii_case(&mount.name))
        {
            return ISSUE_SHARE;
        }
        names.push(mount.name.clone());
    }
    ""
}

/// 生成实际使用的账号：本地用户 + 可用于 SMB 的共享用户；返回问题列表与因停用跳过的用户数。
/// 与本地用户同名（不区分大小写）的共享用户只按本地用户校验。
pub fn build_accounts(settings: &Settings, shared: &[User]) -> (Vec<User>, Vec<Issue>, usize) {
    let mut out = Vec::new();
    let mut issues = Vec::new();
    let mut disabled = 0;
    let mut local: Vec<String> = Vec::new();
    for user in &settings.users {
        local.push(user.name.to_lowercase());
        if user.disabled {
            disabled += 1;
            continue;
        }
        out.push(user.clone());
    }
    if !settings.shared_users {
        return (out, issues, disabled);
    }
    for user in shared {
        if local.iter().any(|name| name == &user.name.to_lowercase()) {
            continue;
        }
        let reason = shared_issue(user);
        if !reason.is_empty() {
            issues.push(Issue {
                name: user.name.clone(),
                reason: reason.to_owned(),
            });
            continue;
        }
        if user.disabled {
            disabled += 1;
            continue;
        }
        out.push(user.clone());
    }
    (out, issues, disabled)
}

/// 不含密码的账号集合指纹；用户名按不区分大小写比较。
pub fn accounts_shape(accounts: &[User]) -> String {
    let mut out = String::new();
    for account in accounts {
        out.push_str(&format!("{}\0", account.name.to_lowercase()));
        for share in account.shares() {
            out.push_str(&format!(
                "{}\u{1}{}\u{1}{}\0",
                share.name.to_lowercase(),
                share.path,
                share.read_only
            ));
        }
        out.push('\n');
    }
    out
}

/// 返回密码发生变化的用户名（按不区分大小写比较）。
pub fn password_changed(old: &[User], updated: &[User]) -> Vec<String> {
    let mut prev: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for user in old {
        prev.insert(user.name.to_lowercase(), user.password.clone());
    }
    let mut out = Vec::new();
    for user in updated {
        match prev.get(&user.name.to_lowercase()) {
            Some(password) if password == &user.password => {}
            _ => out.push(user.name.clone()),
        }
    }
    out
}

impl Settings {
    /// 规范化：补默认端口、去监听地址方括号与首尾空白、去广播名空白。
    pub fn normalize(&mut self) {
        if self.port == 0 {
            self.port = DEFAULT_PORT;
        }
        self.listen_ip = self.listen_ip.trim().trim_matches(['[', ']']).to_owned();
        self.mdns_name = self.mdns_name.trim().to_owned();
    }

    /// 校验配置，对应 Go `smb.Settings.Validate`。
    pub fn validate(&mut self) -> Result<(), String> {
        self.normalize();
        if !(1..=65535).contains(&self.port) {
            return Err("端口无效".into());
        }
        if !self.listen_ip.is_empty() && self.listen_ip.parse::<std::net::IpAddr>().is_err() {
            return Err("监听地址无效".into());
        }
        validate_mdns_name(&self.mdns_name)?;
        // SMB 客户端按不区分大小写匹配用户名与共享名，重复检查也不区分大小写。
        let mut seen: Vec<String> = Vec::new();
        for user in &mut self.users {
            user.name = user.name.trim().to_owned();
            if user.name.is_empty() || user.password.is_empty() {
                return Err("用户名和密码不能为空".into());
            }
            if !valid_name(&user.name) {
                return Err(format!(
                    "用户名 {:?} 无效，不能包含 {} 等字符",
                    user.name, INVALID_NAME_CHARS
                ));
            }
            let key = user.name.to_lowercase();
            if seen.iter().any(|name| name == &key) {
                return Err(format!("用户 {} 重复", user.name));
            }
            seen.push(key);
            normalize_remark(&user.name, &mut user.remark)?;
            // NTLM 认证需要明文密码计算 NT 哈希，bcrypt 哈希无法使用。
            if is_bcrypt(&user.password) {
                return Err(format!(
                    "用户 {} 的密码是 bcrypt 哈希，SMB 需要明文密码，请重新设置",
                    user.name
                ));
            }
            if !user.mounts.is_empty() {
                user.root.clear();
                user.read_only = false;
                validate_mounts(&mut user.mounts)
                    .map_err(|error| format!("用户 {}: {error}", user.name))?;
                let mut names: Vec<String> = Vec::new();
                for mount in &user.mounts {
                    if !valid_name(&mount.name) {
                        return Err(format!(
                            "用户 {} 的共享名 {:?} 无效，不能包含 {} 等字符",
                            user.name, mount.name, INVALID_NAME_CHARS
                        ));
                    }
                    if names
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(&mount.name))
                    {
                        return Err(format!(
                            "用户 {} 的共享名 {} 重复（不区分大小写）",
                            user.name, mount.name
                        ));
                    }
                    names.push(mount.name.clone());
                }
                continue;
            }
            user.root = user.root.trim().to_owned();
            if !is_abs_path(&user.root) {
                return Err(format!("用户 {} 的目录需为绝对路径", user.name));
            }
        }
        let (accounts, _, disabled) = build_accounts(self, &[]);
        if self.enable && accounts.len() + disabled == 0 {
            return Err("启用 SMB 时至少添加一个用户".into());
        }
        Ok(())
    }

    /// 保存前拒绝用户目录位于配置目录之内，对应 Go `smb.Settings.checkDirs`。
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

    /// 生成 GET /settings 的响应：用户密码脱敏，附加运行状态与 supported 字段。
    pub fn view(&self, running: bool, error: &str, supported: bool) -> serde_json::Value {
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
        out.insert("supported".into(), serde_json::Value::Bool(supported));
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

/// 开启共享用户后实际可登录的共享用户数；SMB 按不区分大小写比较本地用户名。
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
