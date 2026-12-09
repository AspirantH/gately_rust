//! 全局设置与 Go 版 `internal/app/settings.go` 的语义。

use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub listen: String,
    pub https_listen: String,
    pub safe_path: String,
    pub language: String,
    pub github_token: String,
    pub disabled_modules: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            listen: ":16680".into(),
            https_listen: String::new(),
            safe_path: String::new(),
            language: "zh-CN".into(),
            github_token: String::new(),
            disabled_modules: Vec::new(),
        }
    }
}

impl Settings {
    /// 与 Go 的 `normalize()` 对齐：默认值、去空白、去重排序。
    pub fn normalize(&mut self) {
        if self.listen.trim().is_empty() {
            self.listen = ":16680".into();
        } else {
            self.listen = self.listen.trim().to_string();
        }
        self.https_listen = self.https_listen.trim().to_string();
        self.safe_path = normalize_safe_path(&self.safe_path).unwrap_or_default();
        self.language = self.language.trim().to_string();
        if self.language.is_empty() {
            self.language = "zh-CN".into();
        }
        self.github_token = self.github_token.trim().to_string();
        normalize_list(&mut self.disabled_modules);
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if !valid_listen(&self.listen) {
            return Err(ConfigError(format!("无效监听地址: {}", self.listen)));
        }
        if !self.https_listen.is_empty() {
            if !valid_listen(&self.https_listen) {
                return Err(ConfigError(format!(
                    "无效 HTTPS 监听地址: {}",
                    self.https_listen
                )));
            }
            if self.https_listen == self.listen {
                return Err(ConfigError("HTTPS 与 HTTP 监听地址不能相同".into()));
            }
        }
        if !self.safe_path.is_empty() && normalize_safe_path(&self.safe_path).is_none() {
            return Err(ConfigError(format!("无效安全入口路径: {}", self.safe_path)));
        }
        Ok(())
    }

    /// 对应 Go 的 `restartRequired(old, cur)`。
    pub fn restart_required(&self, other: &Self) -> bool {
        self.listen != other.listen
            || self.https_listen != other.https_listen
            || self.disabled_modules != other.disabled_modules
    }

    /// 管理界面 HTTPS 是否依赖 ssl 模块，对应 Go 的 `requiredBy("ssl")`。
    pub fn https_requires_ssl(&self) -> bool {
        !self.https_listen.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct GitHubTokenProvider {
    value: Arc<Mutex<String>>,
}

impl GitHubTokenProvider {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: Arc::new(Mutex::new(value.into())),
        }
    }

    pub fn current(&self) -> String {
        self.value
            .lock()
            .map_or_else(|_| String::new(), |value| value.clone())
    }

    pub fn set(&self, value: impl Into<String>) {
        if let Ok(mut current) = self.value.lock() {
            *current = value.into();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

/// 与 Go 版一致的 safePath 覆盖规则：无效值忽略，前导/尾部斜杠统一去掉。
pub fn normalize_safe_path(value: &str) -> Option<String> {
    let mut v = value.trim().to_string();
    if v.len() < 4
        || v.starts_with("/api")
        || v.starts_with("/assets")
        || v.contains(char::is_whitespace)
        || v.contains('?')
        || v.contains('#')
    {
        return None;
    }
    while v.starts_with('/') {
        v.remove(0);
    }
    while v.ends_with('/') {
        v.pop();
    }
    if v.is_empty() {
        None
    } else {
        Some(format!("/{v}"))
    }
}

fn normalize_list(values: &mut Vec<String>) {
    let mut seen = HashSet::new();
    let normalized: Vec<String> = values
        .iter()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty() && seen.insert(value.clone()))
        .collect();
    *values = normalized;
    values.sort();
}

fn valid_listen(value: &str) -> bool {
    let Some((_, port)) = value.rsplit_once(':') else {
        return false;
    };
    port.parse::<u16>().is_ok_and(|port| port > 0)
}

#[cfg(test)]
mod tests {
    use super::{normalize_safe_path, valid_listen, GitHubTokenProvider, Settings};

    #[test]
    fn safe_path_rules_match_fork() {
        assert_eq!(
            normalize_safe_path("  /secret/path/ "),
            Some("/secret/path".into())
        );
        assert_eq!(normalize_safe_path("/api/admin"), None);
        assert_eq!(normalize_safe_path("abc"), None);
        assert_eq!(normalize_safe_path("/has space"), None);
    }

    #[test]
    fn settings_normalize_and_validate() {
        let mut settings = Settings {
            listen: String::new(),
            https_listen: ":16443".into(),
            safe_path: "/secret//".into(),
            disabled_modules: vec!["ftp".into(), "ftp".into(), " ".into()],
            ..Settings::default()
        };
        settings.normalize();
        assert_eq!(settings.listen, ":16680");
        assert_eq!(settings.safe_path, "/secret");
        assert_eq!(settings.disabled_modules, vec!["ftp"]);
        assert!(settings.validate().is_ok());
        assert!(settings.https_requires_ssl());

        settings.https_listen = ":16680".into();
        assert!(settings.validate().is_err());
    }

    #[test]
    fn restart_required_only_tracks_runtime_fields() {
        let old = Settings::default();
        let mut next = old.clone();
        next.github_token = "token".into();
        assert!(!old.restart_required(&next));
        next.listen = ":8080".into();
        assert!(old.restart_required(&next));
    }

    #[test]
    fn token_provider_reads_live_value() {
        let provider = GitHubTokenProvider::new("old");
        assert_eq!(provider.current(), "old");
        provider.set("new");
        assert_eq!(provider.current(), "new");
        assert!(valid_listen(":16680"));
    }
}
