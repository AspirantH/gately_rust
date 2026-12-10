//! Go 版 `internal/servername` 的服务器显示名注册表。
//!
//! 自定义名称用于通知、邮件和 Webhook 中区分服务器；未设置时回退系统主机名。
//! 名称写入邮件标题等头部，因此规范化时拒绝控制字符。

use std::fmt;
use std::sync::{Arc, OnceLock, RwLock};

/// 自定义名称的最大字符数，按 Unicode 字符计数。
pub const MAX_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizeError {
    TooLong,
    ControlCharacter,
}

impl fmt::Display for NormalizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => write!(f, "服务器名称不能超过 {MAX_LEN} 个字符"),
            Self::ControlCharacter => f.write_str("服务器名称不能包含控制字符"),
        }
    }
}

impl std::error::Error for NormalizeError {}

pub type HostnameProvider = Arc<dyn Fn() -> Result<String, String> + Send + Sync>;

fn system_hostname() -> Result<String, String> {
    #[cfg(windows)]
    let value = std::env::var("COMPUTERNAME");
    #[cfg(not(windows))]
    let value = std::env::var("HOSTNAME");
    value.map_err(|_| "无法读取系统主机名".to_string())
}

fn default_provider() -> HostnameProvider {
    Arc::new(system_hostname)
}

/// 去掉首尾空白并校验自定义名称。
pub fn normalize(name: &str) -> Result<String, NormalizeError> {
    let name = name.trim();
    if name.chars().count() > MAX_LEN {
        return Err(NormalizeError::TooLong);
    }
    if name.chars().any(char::is_control) {
        return Err(NormalizeError::ControlCharacter);
    }
    Ok(name.to_string())
}

/// 可独立测试的名称注册表。
pub struct Registry {
    custom: RwLock<String>,
    hostname: RwLock<HostnameProvider>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub fn new() -> Self {
        Self {
            custom: RwLock::new(String::new()),
            hostname: RwLock::new(default_provider()),
        }
    }

    /// 设置自定义名称；空串表示恢复系统主机名。
    pub fn set(&self, name: &str) {
        *self.custom.write().unwrap() = name.trim().to_string();
    }

    pub fn custom(&self) -> String {
        self.custom.read().unwrap().clone()
    }

    /// 替换主机名来源；传入 `None` 恢复默认系统主机名。
    pub fn set_hostname_provider(&self, provider: Option<HostnameProvider>) {
        *self.hostname.write().unwrap() = provider.unwrap_or_else(default_provider);
    }

    pub fn hostname(&self) -> String {
        let provider = self.hostname.read().unwrap().clone();
        match provider() {
            Ok(name) => name.trim().to_string(),
            Err(_) => String::new(),
        }
    }

    /// 返回生效的名称：自定义名称优先，否则使用系统主机名。
    pub fn get(&self) -> String {
        let custom = self.custom.read().unwrap();
        if !custom.is_empty() {
            return custom.clone();
        }
        drop(custom);
        self.hostname()
    }
}

static DEFAULT: OnceLock<Registry> = OnceLock::new();

pub fn default_registry() -> &'static Registry {
    DEFAULT.get_or_init(Registry::new)
}

pub fn set(name: &str) {
    default_registry().set(name);
}

pub fn custom() -> String {
    default_registry().custom()
}

pub fn hostname() -> String {
    default_registry().hostname()
}

pub fn get() -> String {
    default_registry().get()
}

pub fn set_hostname_provider(provider: Option<HostnameProvider>) {
    default_registry().set_hostname_provider(provider);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_name() {
        assert_eq!(normalize("  香港 1 号  "), Ok("香港 1 号".to_string()));
        assert_eq!(
            normalize(&"a".repeat(MAX_LEN + 1)),
            Err(NormalizeError::TooLong)
        );
        assert_eq!(normalize(&"中".repeat(MAX_LEN)), Ok("中".repeat(MAX_LEN)));
        assert_eq!(
            normalize("a\r\nBcc: x@y.z"),
            Err(NormalizeError::ControlCharacter)
        );
    }

    #[test]
    fn get_falls_back_to_hostname() {
        let registry = Registry::new();
        let provider: HostnameProvider = Arc::new(|| Ok(" nas-1\n".to_string()));
        registry.set_hostname_provider(Some(provider));
        registry.set("");
        assert_eq!(registry.get(), "nas-1");

        registry.set("  家里 NAS ");
        assert_eq!(registry.get(), "家里 NAS");
        assert_eq!(registry.custom(), "家里 NAS");

        let failing: HostnameProvider = Arc::new(|| Err("boom".to_string()));
        registry.set_hostname_provider(Some(failing));
        registry.set("");
        assert_eq!(registry.get(), "");
    }
}
