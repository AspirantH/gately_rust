//! fork 特有的 OpenWrt UCI 回写抽象：只描述命令序列并记录，绝不修改真实系统配置。
//! Go 中安全入口 `safePath` 变化后由 `syncUCISafePath` 异步执行 `uci set/delete`，
//! Rust 侧保留同样的归一化与校验语义，执行端由 `UciWriter` 注入。

use std::sync::Mutex;

/// UCI 写入端口。默认实现只记录命令；上层可替换为真实执行器。
pub trait UciWriter: Send + Sync {
    fn apply(&self, args: &[String]) -> Result<(), String>;
}

#[derive(Default)]
pub struct RecordingUciWriter {
    commands: Mutex<Vec<Vec<String>>>,
}

impl RecordingUciWriter {
    pub fn commands(&self) -> Vec<Vec<String>> {
        self.commands
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub fn clear(&self) {
        self.commands
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
    }
}

impl UciWriter for RecordingUciWriter {
    fn apply(&self, args: &[String]) -> Result<(), String> {
        self.commands
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(args.to_vec());
        Ok(())
    }
}

/// 与 Go `settings.normalize` + OpenWrt init 脚本一致：补前导斜杠、去尾部斜杠，空值表示关闭。
pub fn normalize_safe_path(raw: &str) -> Option<String> {
    let mut path = raw.trim().to_owned();
    if path.is_empty() {
        return None;
    }
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    while path.len() > 1 && path.ends_with('/') {
        path.pop();
    }
    if path == "/" {
        None
    } else {
        Some(path)
    }
}

/// 与 Go `validateSafePath` 对齐：不能占用 /api、/assets，且不能包含空格、? 或 #。
pub fn validate_safe_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Ok(());
    }
    if path == "/api"
        || path.starts_with("/api/")
        || path.starts_with("/assets")
        || path.chars().any(|c| matches!(c, ' ' | '?' | '#'))
    {
        return Err("安全入口不能以 /api、/assets 开头，且不能包含空格、? 或 #".into());
    }
    if path.len() < 4 {
        return Err("安全入口至少 3 个字符".into());
    }
    Ok(())
}

/// 生成与 Go `uci_safe_path_args` 完全一致的命令行参数。
pub fn uci_safe_path_args(path: &str) -> Vec<String> {
    match normalize_safe_path(path) {
        Some(path) => vec![
            "-q".into(),
            "set".into(),
            format!("gately.main.safe_path={path}"),
        ],
        None => vec!["-q".into(), "delete".into(), "gately.main.safe_path".into()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uci_arguments_follow_go_contract() {
        assert_eq!(
            uci_safe_path_args("/secret"),
            vec!["-q", "set", "gately.main.safe_path=/secret"]
        );
        assert_eq!(
            uci_safe_path_args("entry/"),
            vec!["-q", "set", "gately.main.safe_path=/entry"]
        );
        assert_eq!(
            uci_safe_path_args(""),
            vec!["-q", "delete", "gately.main.safe_path"]
        );
    }

    #[test]
    fn safe_path_validation_preserves_go_rules() {
        assert!(validate_safe_path("/entry").is_ok());
        assert!(validate_safe_path("").is_ok());
        assert!(validate_safe_path("/api").is_err());
        assert!(validate_safe_path("/assets/x").is_err());
        assert!(validate_safe_path("/a b").is_err());
        assert!(validate_safe_path("/ab").is_err());
        let writer = RecordingUciWriter::default();
        writer.apply(&uci_safe_path_args("/entry")).unwrap();
        assert_eq!(writer.commands().len(), 1);
        writer.clear();
        assert!(writer.commands().is_empty());
    }
}
