//! FileBrowser Quantum 安装辅助：版本探测、平台资源名与已安装程序的回滚。

use crate::config::InstallConfig;
use gately_binstall::Installer;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const BIN_NAME: &str = "filebrowser";
pub const RELEASE_REPO: &str = "gtsteffaniak/filebrowser";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct InstallView {
    pub config: InstallConfig,
    pub path: String,
    pub present: bool,
    pub version: String,
    pub quantum: bool,
    pub error: String,
}

pub struct Manager {
    inner: Installer,
}

impl Manager {
    pub fn new(config_dir: &Path) -> Self {
        Self {
            inner: Installer::new(config_dir),
        }
    }

    pub fn path(&self) -> PathBuf {
        self.inner.path(if cfg!(windows) {
            "filebrowser.exe"
        } else {
            BIN_NAME
        })
    }

    pub fn rollback(&self) -> Result<bool, String> {
        self.inner.rollback(if cfg!(windows) {
            "filebrowser.exe"
        } else {
            BIN_NAME
        })
    }

    pub fn view(&self, config: &InstallConfig) -> InstallView {
        let path = self.path();
        let present = path.is_file();
        let (version, quantum, error) = if present {
            let probe = probe_version(&path);
            let error = if probe.1 {
                String::new()
            } else {
                "找到的程序不是 FileBrowser Quantum，可能是已停止维护的原版 filebrowser，请点击“下载安装”或更换可执行文件".into()
            };
            (probe.0, probe.1, error)
        } else {
            (String::new(), false, String::new())
        };
        InstallView {
            config: config.clone(),
            path: path.to_string_lossy().into_owned(),
            present,
            version,
            quantum,
            error,
        }
    }
}

/// 执行 `filebrowser version` 并返回版本与是否为 Quantum，对应 Go `probeVersion`。
pub fn probe_version(path: &Path) -> (String, bool) {
    let output = gately_proc::version(path, &["version".to_owned()]);
    if output.contains("Quantum") {
        let marker = "Version";
        if let Some(pos) = output.find(marker) {
            let rest = &output[pos + marker.len()..];
            let token: String = rest
                .trim_start_matches(|c: char| c == ':' || c.is_whitespace())
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_owned();
            return (token, true);
        }
        return (String::new(), true);
    }
    (String::new(), false)
}

/// 上游发布中与平台对应的可执行文件名，对应 Go `assetName`。
pub fn asset_name(os: &str, arch: &str, arm: &str) -> Result<String, String> {
    match (os, arch) {
        ("linux", "amd64" | "arm64" | "riscv64")
        | ("darwin", "amd64" | "arm64")
        | ("freebsd", "amd64") => Ok(format!("{os}-{arch}-filebrowser")),
        ("linux", "arm") if arm == "6" || arm == "7" => Ok(format!("linux-armv{arm}-filebrowser")),
        ("linux", "arm") => Err(format!("FileBrowser Quantum 没有提供 ARMv{arm} 的程序")),
        ("windows", "amd64") => Ok("filebrowser.exe".into()),
        _ => Err(format!("FileBrowser Quantum 没有提供 {os}/{arch} 的程序")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asset_names_match_go() {
        assert_eq!(
            asset_name("linux", "amd64", "").unwrap(),
            "linux-amd64-filebrowser"
        );
        assert_eq!(
            asset_name("linux", "arm", "7").unwrap(),
            "linux-armv7-filebrowser"
        );
        assert_eq!(
            asset_name("windows", "amd64", "").unwrap(),
            "filebrowser.exe"
        );
        assert!(asset_name("linux", "mips", "").is_err());
    }
}
