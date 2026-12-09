#[cfg(windows)]
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spec {
    pub path: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

impl Spec {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            args: Vec::new(),
            env: Vec::new(),
        }
    }

    pub fn output(&self) -> io::Result<Output> {
        let mut cmd = Command::new(&self.path);
        cmd.args(&self.args);
        for (key, value) in &self.env {
            cmd.env(key, value);
        }
        cmd.output()
    }
}

/// 查找顺序：显式路径 → <配置目录>/bin/<name> → PATH。
pub fn resolve(configured: &str, config_dir: &Path, name: &str) -> Option<PathBuf> {
    if !configured.is_empty() {
        let path = PathBuf::from(configured);
        if path.is_file() {
            return Some(path);
        }
        return None;
    }
    let bundled = config_dir.join("bin").join(name);
    if bundled.is_file() {
        return Some(bundled);
    }
    find_in_path(name)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(OsString::from(format!("{name}.exe")));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

/// supervisor 的稳定签名：内容/参数不变则不重启。
pub fn signature(spec: &Spec) -> String {
    let mut parts = vec![spec.path.to_string_lossy().into_owned()];
    parts.extend(spec.args.iter().cloned());
    let mut env: Vec<String> = spec.env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    env.sort();
    parts.extend(env);
    parts.join("\u{1f}")
}

#[cfg(test)]
mod tests {
    use super::{resolve, signature, Spec};
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn resolve_prefers_configured_then_bundled() {
        let dir = std::env::temp_dir().join(format!("gately-proc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::write(dir.join("bin").join("demo"), b"binary").unwrap();
        assert_eq!(
            resolve("", &dir, "demo"),
            Some(dir.join("bin").join("demo"))
        );
        assert_eq!(resolve("missing", &dir, "demo"), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn signature_includes_env_in_stable_order() {
        let mut s = Spec::new(PathBuf::from("frpc"));
        s.args.push("-c".into());
        s.env.push(("B".into(), "2".into()));
        s.env.push(("A".into(), "1".into()));
        assert_eq!(signature(&s), "frpc\u{1f}-c\u{1f}A=1\u{1f}B=2");
    }
}
