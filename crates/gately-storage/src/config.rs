//! 存储挂载的配置模型与纯函数校验，对应 Go `internal/modules/storage` 的 Mount / RCloneOptions。
//!
//! fork 特有：内置 WebDAV 类型统一迁移为 rclone；挂载内路径使用 `safe_path` 归一化，
//! 不允许通过 `..`、反斜杠或重复分隔符越出挂载根。

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const SECRET_MASK: &str = "********";
pub const MAX_GROUP_LEN: usize = 64;
pub const TYPE_LOCAL: &str = "local";
pub const TYPE_SMB: &str = "smb";
pub const TYPE_RCLONE: &str = "rclone";
const LEGACY_TYPE_WEBDAV: &str = "webdav";
/// 旧版内置 WebDAV 类型值，加载与写入时统一迁移为 rclone。
pub const LEGACY_TYPE_WEBDAV_NAME: &str = LEGACY_TYPE_WEBDAV;

/// rclone mount 常用选项。字段名与 Go 的 JSON 标签一一对应。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RCloneOptions {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vendor: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub root_path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bearer_token: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub bearer_token_command: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub encoding: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub headers: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pacer_min_sleep: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub chunk_size: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub unix_socket: String,

    #[serde(skip_serializing_if = "String::is_empty")]
    pub vfs_cache_mode: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vfs_cache_max_size: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vfs_cache_max_age: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vfs_cache_min_free: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub dir_cache_time: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub poll_interval: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub read_chunk_size: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub read_chunk_size_max: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub read_chunk_streams: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub read_ahead: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub write_wait: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub write_back: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub read_wait: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub disk_space_total: String,
    pub vfs_used_is_size: bool,
    pub vfs_links: bool,

    #[serde(skip_serializing_if = "String::is_empty")]
    pub uid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub gid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub umask: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub dir_perms: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub file_perms: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub link_perms: String,
    pub allow_other: bool,
    pub allow_non_empty: bool,
    pub allow_root: bool,
    pub default_permissions: bool,
    pub writeback_cache: bool,
    #[serde(rename = "directIO")]
    pub direct_io: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub async_read: String,
    #[serde(rename = "debugFUSE")]
    pub debug_fuse: bool,
    pub case_insensitive: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub max_readahead: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub vol_name: String,

    #[serde(skip_serializing_if = "String::is_empty")]
    pub dev_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fuse_extra_options: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub extra_flags: String,

    #[serde(skip_serializing_if = "String::is_empty")]
    pub timeout: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub attr_timeout: String,
    pub retries: i32,
    pub no_checksum: bool,
    pub no_seek: bool,
    pub no_mod_time: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub extra_args: String,
}

impl RCloneOptions {
    /// 与 Go `applyRCloneDefaults` 对齐：留空项填入常用默认值。
    pub fn apply_defaults(&mut self) {
        if self.vfs_cache_mode.is_empty() {
            self.vfs_cache_mode = "minimal".into();
        }
        if self.vfs_cache_max_size.is_empty() {
            self.vfs_cache_max_size = "2G".into();
        }
        if self.dir_cache_time.is_empty() {
            self.dir_cache_time = "5m".into();
        }
        if self.write_wait.is_empty() {
            self.write_wait = "1s".into();
        }
        if self.write_back.is_empty() {
            self.write_back = "5s".into();
        }
        if self.timeout.is_empty() {
            self.timeout = "1h".into();
        }
    }
}

/// rclone 可执行程序的共用配置。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RCloneInstallConfig {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub binary: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub proxy: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cache_dir: String,
}

/// 一个存储挂载点。`options` 在 JSON 中与 Mount 平铺，与 Go 的内嵌结构一致。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Mount {
    pub key: String,
    pub name: String,
    pub group: String,
    #[serde(rename = "type")]
    pub typ: String,
    pub remark: String,
    pub enable: bool,
    pub read_only: bool,
    pub path: String,
    pub url: String,
    pub username: String,
    pub password: String,
    pub skip_verify: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub domain: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mount_point: String,
    #[serde(flatten)]
    pub options: RCloneOptions,
}

/// 持久化的 storage.json 顶层结构。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileConfig {
    pub mounts: Vec<Mount>,
    #[serde(skip_serializing_if = "RCloneInstallConfig::is_empty")]
    pub install: RCloneInstallConfig,
}

impl RCloneInstallConfig {
    pub fn is_empty(&self) -> bool {
        self.binary.is_empty() && self.proxy.is_empty() && self.cache_dir.is_empty()
    }
}

impl Mount {
    /// 返回需要脱敏的字段副本；列表视图使用。
    pub fn masked(&self) -> Self {
        let mut out = self.clone();
        out.password = mask(&self.password);
        out.options.bearer_token = mask(&self.options.bearer_token);
        out.options.bearer_token_command = mask(&self.options.bearer_token_command);
        out.options.headers = mask(&self.options.headers);
        out
    }

    /// 明文凭据视图，供 /mounts/{key}/secrets 使用。
    pub fn secrets(&self) -> serde_json::Value {
        serde_json::json!({
            "password": self.password,
            "bearerToken": self.options.bearer_token,
            "bearerTokenCommand": self.options.bearer_token_command,
            "headers": self.options.headers,
        })
    }

    /// 修改时沿用被脱敏提交的旧值（掩码代表“保持不变”）。
    pub fn merge_secret(&mut self, old: &Self) {
        keep_secret(&old.password, &mut self.password);
        keep_secret(&old.options.bearer_token, &mut self.options.bearer_token);
        keep_secret(
            &old.options.bearer_token_command,
            &mut self.options.bearer_token_command,
        );
        keep_secret(&old.options.headers, &mut self.options.headers);
    }

    /// 校验并规范化；与 Go `Mount.Validate` 对齐，跳过需要真实系统状态的 fsperm/MkdirAll。
    pub fn validate_mut(&mut self) -> Result<(), String> {
        normalize_group(&mut self.group)?;
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err("名称不能为空".into());
        }
        if self.typ == LEGACY_TYPE_WEBDAV {
            self.typ = TYPE_RCLONE.into();
            if self.mount_point.trim().is_empty() {
                self.mount_point = legacy_webdav_mount_point(self);
            }
        }
        let mount_point = self.mount_point.clone();
        let options = self.options.clone();
        self.mount_point.clear();
        self.options = RCloneOptions::default();
        match self.typ.as_str() {
            TYPE_LOCAL => {
                self.path = self.path.trim().to_owned();
                if !is_absolute(&self.path) || !Path::new(&self.path).is_dir() {
                    return Err("本地目录需为已存在的绝对路径".into());
                }
                self.url.clear();
                self.username.clear();
                self.password.clear();
                self.skip_verify = false;
                self.domain.clear();
            }
            TYPE_SMB => {
                let (addr, share, sub) = parse_smb(&self.url)?;
                let mut rebuilt = format!("smb://{addr}/{share}");
                if !sub.is_empty() {
                    rebuilt.push('/');
                    rebuilt.push_str(&sub);
                }
                self.url = rebuilt;
                self.domain = self.domain.trim().to_owned();
                self.path.clear();
                self.skip_verify = false;
            }
            TYPE_RCLONE => {
                self.mount_point = mount_point;
                self.options = options;
                validate_rclone(self)?;
            }
            _ => return Err("存储类型无效".into()),
        }
        Ok(())
    }
}

fn legacy_webdav_mount_point(mount: &Mount) -> String {
    let slug: String = mount
        .name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("/mnt/gately/{slug}")
}

fn validate_rclone(mount: &mut Mount) -> Result<(), String> {
    mount.url = parse_http_url(mount.url.trim())?;
    if mount.url.is_empty() {
        return Err("WebDAV 地址不能为空".into());
    }
    mount.mount_point = mount.mount_point.trim().to_owned();
    if !is_absolute(&mount.mount_point) {
        return Err("挂载点需为绝对路径（Linux 如 /x，Windows 如 C:\\mount）".into());
    }
    mount.path.clear();
    mount.domain.clear();
    mount.username = mount.username.trim().to_owned();
    let options = &mut mount.options;
    options.apply_defaults();
    options.vfs_cache_mode = options.vfs_cache_mode.trim().to_ascii_lowercase();
    if !matches!(
        options.vfs_cache_mode.as_str(),
        "" | "off" | "minimal" | "writes" | "full"
    ) {
        return Err("VFS 缓存模式只能是 off、minimal、writes 或 full".into());
    }
    options.vendor = options.vendor.trim().to_ascii_lowercase();
    if !matches!(
        options.vendor.as_str(),
        "" | "other"
            | "nextcloud"
            | "owncloud"
            | "sharepoint"
            | "sharepoint-ntlm"
            | "fastmail"
            | "rclone"
    ) {
        return Err("WebDAV 厂商无效".into());
    }
    options.root_path = options.root_path.trim().trim_matches('/').to_owned();
    if options.retries < 0 {
        return Err("重试次数不能为负数".into());
    }
    for value in [
        &options.umask,
        &options.dir_perms,
        &options.file_perms,
        &options.link_perms,
    ] {
        if !value.is_empty() && u32::from_str_radix(value, 8).is_err() {
            return Err("权限必须是八进制数字，例如 755".into());
        }
    }
    Ok(())
}

fn parse_http_url(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    let (scheme, _) = raw.split_once("://").ok_or("WebDAV 地址格式无效")?;
    if !matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https") {
        return Err("WebDAV 地址只支持 http 或 https".into());
    }
    Ok(raw.to_owned())
}

/// 解析 `smb://主机[:端口]/共享名[/子目录]`，返回百分号解码后的三段。
pub fn parse_smb(raw: &str) -> Result<(String, String, String), String> {
    let rest = raw
        .strip_prefix("smb://")
        .ok_or("SMB 地址格式无效，应以 smb:// 开头")?;
    let (authority, tail) = match rest.split_once('/') {
        Some((authority, tail)) => (authority, tail),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err("SMB 地址缺少主机".into());
    }
    let mut parts = tail.split('/').filter(|part| !part.is_empty());
    let share = parts.next().ok_or("SMB 地址缺少共享名")?;
    let sub = parts.collect::<Vec<_>>().join("/");
    Ok((
        authority.to_owned(),
        percent_decode(share),
        percent_decode(&sub),
    ))
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// fork 特有的挂载内路径校验：反斜杠归一化为斜杠，再按 POSIX 语义消除 `.`/`..`
/// 与重复分隔符，结果永远以 `/` 开头，无法越出挂载根。对应 Go 的 `cleanPath`。
pub fn safe_path(input: &str) -> String {
    let mut components: Vec<&str> = Vec::new();
    let normalized = input.replace('\\', "/");
    for part in normalized.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                components.pop();
            }
            value => components.push(value),
        }
    }
    if components.is_empty() {
        "/".into()
    } else {
        format!("/{}", components.join("/"))
    }
}

/// 用于挂载内相对路径：去掉 safe_path 的前导 `/`，供本地后端拼接。
pub fn relative_path(input: &str) -> String {
    safe_path(input).trim_start_matches('/').to_owned()
}

pub fn mask(secret: &str) -> String {
    if secret.is_empty() {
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

pub fn normalize_group(group: &mut String) -> Result<(), String> {
    *group = group.trim().to_owned();
    if group.chars().count() > MAX_GROUP_LEN {
        return Err(format!("分组名称不能超过 {MAX_GROUP_LEN} 个字符"));
    }
    Ok(())
}

pub fn is_absolute(path: &str) -> bool {
    path.starts_with('/') || is_win_abs(path)
}

pub fn is_win_abs(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() > 2 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/')
}

pub fn is_win_drive_root(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() == 3 && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/')
}

pub fn rclone_binary(config_dir: &Path, configured: &str) -> PathBuf {
    if !configured.trim().is_empty() {
        return PathBuf::from(configured.trim());
    }
    let name = if cfg!(windows) {
        "rclone.exe"
    } else {
        "rclone"
    };
    config_dir.join("bin").join(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_path_never_escapes_mount_root() {
        assert_eq!(safe_path(""), "/");
        assert_eq!(safe_path("a//b/./c"), "/a/b/c");
        assert_eq!(safe_path("..\\..\\etc/passwd"), "/etc/passwd");
        assert_eq!(safe_path("/a/../../b"), "/b");
        assert_eq!(relative_path("/x/y"), "x/y");
    }

    #[test]
    fn mount_validation_normalizes_types_and_secrets() {
        let mut mount = Mount {
            name: " 盘 ".into(),
            typ: "webdav".into(),
            url: "https://dav.example.com/".into(),
            mount_point: String::new(),
            password: "pw".into(),
            ..Mount::default()
        };
        mount.validate_mut().unwrap();
        assert_eq!(mount.typ, TYPE_RCLONE);
        assert!(mount.mount_point.starts_with("/mnt/gately/"));
        assert_eq!(mount.options.vfs_cache_mode, "minimal");
        assert_eq!(mount.masked().password, SECRET_MASK);
        let mut updated = Mount {
            password: SECRET_MASK.into(),
            ..mount.clone()
        };
        updated.merge_secret(&mount);
        assert_eq!(updated.password, "pw");
    }

    #[test]
    fn smb_parse_and_reject_invalid() {
        let (host, share, sub) = parse_smb("smb://srv.example:445/share%20one/dir%2Fsub").unwrap();
        assert_eq!(host, "srv.example:445");
        assert_eq!(share, "share one");
        assert_eq!(sub, "dir/sub");
        assert!(parse_smb("http://srv/share").is_err());
    }
}
