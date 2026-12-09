use std::fmt;

#[derive(Debug, Clone)]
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
        Some(format!("/{}", v))
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_safe_path;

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
}
