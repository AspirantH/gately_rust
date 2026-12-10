//! Go 版 `firewall.go` / `firewall_ipt.go` 中命令执行与后端探测的边界。
//!
//! 真实进程执行单独封装在 `RealCommandRunner`，其余逻辑只依赖可注入 trait，
//! 便于用假命令与假文件系统验证探测行为。

use crate::firewall::{
    classify, kernel_unsupported, REASON_ERROR, REASON_MISSING, REASON_OS, REASON_PERMISSION,
    REASON_UNSUPPORTED,
};
use crate::iptables::{IptFamily, IPT_CANDIDATES};
use std::env;
use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

pub const NFT_CANDIDATES: [&str; 3] = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"];
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(15);

/// 命令失败信息；`stdout` 保留命令已经输出的内容，供 `--help` 等探测读取。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunError {
    pub message: String,
    pub stdout: String,
}

impl RunError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            stdout: String::new(),
        }
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl Error for RunError {}

/// 统一的命令执行入口：`stdin` 为空时不向子进程写入内容。
pub trait CommandRunner: Send + Sync {
    fn run(&self, stdin: &str, bin: &str, args: &[&str]) -> Result<String, RunError>;
}

impl<F> CommandRunner for F
where
    F: Fn(&str, &str, &[&str]) -> Result<String, RunError> + Send + Sync,
{
    fn run(&self, stdin: &str, bin: &str, args: &[&str]) -> Result<String, RunError> {
        self(stdin, bin, args)
    }
}

/// 可执行文件查找；系统实现读取 `PATH` 与常见 sbin 目录。
pub trait CommandLookup: Send + Sync {
    fn look_path(&self, name: &str) -> Option<String>;
    fn executable_file(&self, path: &str) -> bool;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemLookup;

impl CommandLookup for SystemLookup {
    fn look_path(&self, name: &str) -> Option<String> {
        if name.contains('/') || name.contains('\\') {
            return self.executable_file(name).then(|| name.to_owned());
        }
        let path = env::var_os("PATH")?;
        for dir in env::split_paths(&path) {
            let candidate = dir.join(name);
            let text = candidate.to_string_lossy();
            if self.executable_file(&text) {
                return Some(text.into_owned());
            }
        }
        None
    }

    fn executable_file(&self, path: &str) -> bool {
        let Ok(metadata) = fs::metadata(Path::new(path)) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            metadata.is_file()
        }
    }
}

/// 用系统进程执行命令，失败时返回 stderr（为空时退回进程状态）。
#[derive(Debug, Clone, Copy, Default)]
pub struct RealCommandRunner;

impl CommandRunner for RealCommandRunner {
    fn run(&self, stdin: &str, bin: &str, args: &[&str]) -> Result<String, RunError> {
        let mut command = Command::new(bin);
        command
            .args(args)
            .stdin(if stdin.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|err| RunError::new(err.to_string()))?;
        if !stdin.is_empty() {
            if let Some(mut input) = child.stdin.take() {
                if let Err(err) = input.write_all(stdin.as_bytes()) {
                    let _ = child.kill();
                    return Err(RunError::new(err.to_string()));
                }
            }
        }
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| RunError::new("缺少标准输出管道"))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| RunError::new("缺少标准错误管道"))?;
        let out_thread = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stdout.read_to_end(&mut buf);
            buf
        });
        let err_thread = thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            buf
        });

        let deadline = Instant::now() + COMMAND_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    break Err(RunError::new("命令执行超时"));
                }
                Ok(None) => thread::sleep(Duration::from_millis(10)),
                Err(err) => {
                    let _ = child.kill();
                    break Err(RunError::new(err.to_string()));
                }
            }
        };
        let out = String::from_utf8_lossy(&out_thread.join().unwrap_or_default()).into_owned();
        let err = String::from_utf8_lossy(&err_thread.join().unwrap_or_default()).into_owned();
        let status = match status {
            Ok(status) => status,
            Err(mut error) => {
                error.stdout = out;
                return Err(error);
            }
        };
        if status.success() {
            Ok(out)
        } else {
            let message = if err.trim().is_empty() {
                status.to_string()
            } else {
                err.trim().to_owned()
            };
            Err(RunError {
                message,
                stdout: out,
            })
        }
    }
}

/// 在 `PATH` 与常见 sbin 目录中查找命令，与 Go 的 `lookCmd` 一致。
pub fn look_command(lookup: &dyn CommandLookup, name: &str) -> Option<String> {
    if let Some(path) = lookup.look_path(name) {
        return Some(path);
    }
    for dir in IPT_CANDIDATES {
        let path = format!("{dir}/{name}");
        if lookup.executable_file(&path) {
            return Some(path);
        }
    }
    None
}

/// 查找 nft；`is_linux` 参数使非 Linux 判断可在测试中覆盖。
pub fn find_nft_for(lookup: &dyn CommandLookup, is_linux: bool) -> (String, &'static str) {
    if !is_linux {
        return (String::new(), REASON_OS);
    }
    if let Some(path) = lookup.look_path("nft") {
        return (path, "");
    }
    for candidate in NFT_CANDIDATES {
        if lookup.executable_file(candidate) {
            return (candidate.to_owned(), "");
        }
    }
    (String::new(), REASON_MISSING)
}

pub fn find_nft(lookup: &dyn CommandLookup) -> (String, &'static str) {
    find_nft_for(lookup, cfg!(target_os = "linux"))
}

/// 用最基础的 `nft list tables` 区分内核不支持、权限不足与规则本身的问题。
pub fn probe_kernel(runner: &dyn CommandRunner, nft: &str) -> &'static str {
    match runner.run("", nft, &["list", "tables"]) {
        Ok(_) => REASON_ERROR,
        Err(err) => {
            if classify(&err.message) == REASON_PERMISSION {
                REASON_PERMISSION
            } else if kernel_unsupported(&err.message) {
                REASON_UNSUPPORTED
            } else {
                REASON_ERROR
            }
        }
    }
}

/// iptables（legacy）+ ipset 后端的命令与版本信息。
#[derive(Debug, Clone, Default)]
pub struct IptBackend {
    pub families: Vec<IptFamily>,
    pub ipset: String,
    pub version: String,
}

impl IptBackend {
    pub fn has_v6(&self) -> bool {
        self.families.iter().any(|family| family.v6)
    }

    /// 内核禁用 IPv6 或缺少 ip6table_mangle 时只保留 IPv4。
    pub fn drop_unusable_v6(&mut self, runner: &dyn CommandRunner) {
        self.families
            .retain(|family| !family.v6 || runner.run("", &family.save, &["-t", "mangle"]).is_ok());
    }
}

/// 返回命令输出；命令失败时仍保留已经写出的 stdout。
fn run_text(runner: &dyn CommandRunner, bin: &str, args: &[&str]) -> String {
    match runner.run("", bin, args) {
        Ok(out) => out,
        Err(err) => err.stdout,
    }
}

/// 查找 iptables / ip6tables 的 legacy 版本及其 save / restore 命令。
pub fn legacy_family_for(
    lookup: &dyn CommandLookup,
    runner: &dyn CommandRunner,
    name: &str,
    v6: bool,
) -> Option<IptFamily> {
    let mut family = IptFamily {
        v6,
        ..IptFamily::default()
    };
    if let Some(path) = look_command(lookup, &format!("{name}-legacy")) {
        family.bin = path;
        family.save = look_command(lookup, &format!("{name}-legacy-save")).unwrap_or_default();
        family.restore =
            look_command(lookup, &format!("{name}-legacy-restore")).unwrap_or_default();
    } else if let Some(path) = look_command(lookup, name) {
        let version = runner.run("", &path, &["-V"]).ok()?;
        if version.contains("nf_tables") {
            return None;
        }
        family.bin = path;
        family.save = look_command(lookup, &format!("{name}-save")).unwrap_or_default();
        family.restore = look_command(lookup, &format!("{name}-restore")).unwrap_or_default();
    }
    if !family.restore.is_empty() {
        let help = run_text(runner, &family.restore, &["--help"]);
        family.wait = help.contains("--wait");
    }
    if family.bin.is_empty() || family.save.is_empty() || family.restore.is_empty() {
        return None;
    }
    Some(family)
}

/// 查找完整 iptables 后端；缺少 ipset 或 IPv4 命令时返回 `None`，IPv6 不可用时只保留 IPv4。
pub fn find_ipt_for(
    lookup: &dyn CommandLookup,
    runner: &dyn CommandRunner,
    is_linux: bool,
) -> Option<IptBackend> {
    if !is_linux {
        return None;
    }
    let ipset = look_command(lookup, "ipset")?;
    let mut backend = IptBackend {
        ipset: ipset.clone(),
        ..IptBackend::default()
    };
    for v6 in [false, true] {
        let name = if v6 { "ip6tables" } else { "iptables" };
        match legacy_family_for(lookup, runner, name, v6) {
            Some(family) => backend.families.push(family),
            None if !v6 => return None,
            None => {}
        }
    }
    backend.drop_unusable_v6(runner);
    let version = run_text(runner, &backend.families[0].bin, &["-V"]);
    let ipset_version = run_text(runner, &ipset, &["version"]);
    let ipset_version = ipset_version
        .trim()
        .split(',')
        .next()
        .unwrap_or_default()
        .trim();
    backend.version = format!("{}, {}", version.trim(), ipset_version);
    Some(backend)
}

pub fn find_ipt(lookup: &dyn CommandLookup, runner: &dyn CommandRunner) -> Option<IptBackend> {
    find_ipt_for(lookup, runner, cfg!(target_os = "linux"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    #[derive(Default)]
    struct FakeLookup {
        paths: HashMap<String, String>,
        files: HashSet<String>,
    }

    impl CommandLookup for FakeLookup {
        fn look_path(&self, name: &str) -> Option<String> {
            self.paths.get(name).cloned()
        }

        fn executable_file(&self, path: &str) -> bool {
            self.files.contains(path) || self.paths.values().any(|value| value.as_str() == path)
        }
    }

    fn runner_with<F>(handler: F) -> impl CommandRunner
    where
        F: Fn(&str, &[&str]) -> Result<String, RunError> + Send + Sync,
    {
        move |_stdin: &str, bin: &str, args: &[&str]| handler(bin, args)
    }

    #[test]
    fn find_nft_and_probe_kernel_match_go() {
        let lookup = FakeLookup {
            paths: HashMap::from([("nft".to_owned(), "/usr/bin/nft".to_owned())]),
            ..FakeLookup::default()
        };
        assert_eq!(find_nft_for(&lookup, true), ("/usr/bin/nft".to_owned(), ""));
        assert_eq!(find_nft_for(&lookup, false).1, REASON_OS);
        assert_eq!(find_nft_for(&FakeLookup::default(), true).1, REASON_MISSING);
        let fallback = FakeLookup {
            files: HashSet::from(["/usr/sbin/nft".to_owned()]),
            ..FakeLookup::default()
        };
        assert_eq!(find_nft_for(&fallback, true).0, "/usr/sbin/nft");

        let ok = runner_with(|_bin: &str, _args: &[&str]| Ok("table inet gately".to_owned()));
        assert_eq!(probe_kernel(&ok, "nft"), REASON_ERROR);
        let permission = runner_with(|_bin: &str, _args: &[&str]| {
            Err(RunError::new("nft: Operation not permitted"))
        });
        assert_eq!(probe_kernel(&permission, "nft"), REASON_PERMISSION);
        let unsupported =
            runner_with(|_bin: &str, _args: &[&str]| Err(RunError::new("nft: Invalid argument")));
        assert_eq!(probe_kernel(&unsupported, "nft"), REASON_UNSUPPORTED);
        let broken =
            runner_with(|_bin: &str, _args: &[&str]| Err(RunError::new("unknown netlink error")));
        assert_eq!(probe_kernel(&broken, "nft"), REASON_ERROR);
    }

    #[test]
    fn find_ipt_matches_go() {
        let lookup = FakeLookup {
            paths: HashMap::from([
                ("ipset".to_owned(), "/usr/sbin/ipset".to_owned()),
                (
                    "iptables-legacy".to_owned(),
                    "/usr/sbin/iptables-legacy".to_owned(),
                ),
                (
                    "iptables-legacy-save".to_owned(),
                    "/usr/sbin/iptables-legacy-save".to_owned(),
                ),
                (
                    "iptables-legacy-restore".to_owned(),
                    "/usr/sbin/iptables-legacy-restore".to_owned(),
                ),
                (
                    "ip6tables-legacy".to_owned(),
                    "/usr/sbin/ip6tables-legacy".to_owned(),
                ),
                (
                    "ip6tables-legacy-save".to_owned(),
                    "/usr/sbin/ip6tables-legacy-save".to_owned(),
                ),
                (
                    "ip6tables-legacy-restore".to_owned(),
                    "/usr/sbin/ip6tables-legacy-restore".to_owned(),
                ),
            ]),
            ..FakeLookup::default()
        };
        let runner = runner_with(|bin: &str, args: &[&str]| match (bin, args) {
            ("/usr/sbin/iptables-legacy-restore", ["--help"]) => {
                Ok("iptables-restore v1.8.7 (legacy)\n--wait".to_owned())
            }
            ("/usr/sbin/ip6tables-legacy-save", ["-t", "mangle"]) => {
                Err(RunError::new("ipv6 disabled"))
            }
            ("/usr/sbin/iptables-legacy", ["-V"]) => Ok("iptables v1.8.7 (legacy)".to_owned()),
            ("/usr/sbin/ipset", ["version"]) => Ok("ipset v7.15, protocol version: 7".to_owned()),
            _ => Ok(String::new()),
        });

        let backend = find_ipt_for(&lookup, &runner, true).unwrap();
        assert_eq!(backend.families.len(), 1);
        assert!(!backend.has_v6());
        assert!(backend.families[0].wait);
        assert_eq!(backend.version, "iptables v1.8.7 (legacy), ipset v7.15");
        assert_eq!(backend.families[0].save, "/usr/sbin/iptables-legacy-save");

        let no_ipset = FakeLookup::default();
        assert!(find_ipt_for(&no_ipset, &runner, true).is_none());
        assert!(find_ipt_for(&lookup, &runner, false).is_none());
    }

    #[test]
    fn legacy_family_rejects_nft_build() {
        let lookup = FakeLookup {
            paths: HashMap::from([
                ("iptables".to_owned(), "/usr/sbin/iptables".to_owned()),
                (
                    "iptables-save".to_owned(),
                    "/usr/sbin/iptables-save".to_owned(),
                ),
                (
                    "iptables-restore".to_owned(),
                    "/usr/sbin/iptables-restore".to_owned(),
                ),
            ]),
            ..FakeLookup::default()
        };
        let nft =
            runner_with(|_bin: &str, _args: &[&str]| Ok("iptables v1.8.9 (nf_tables)".to_owned()));
        assert!(legacy_family_for(&lookup, &nft, "iptables", false).is_none());
        let legacy = runner_with(|_bin: &str, args: &[&str]| {
            if args == ["-V"].as_slice() {
                Ok("iptables v1.8.7 (legacy)".to_owned())
            } else {
                Ok(String::new())
            }
        });
        let family = legacy_family_for(&lookup, &legacy, "iptables", false).unwrap();
        assert_eq!(family.bin, "/usr/sbin/iptables");
        assert!(!family.wait);
    }
}
