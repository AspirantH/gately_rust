//! Go 版 `firewall.go` / `firewall_ipt.go` 中命令执行与后端探测的边界。
//!
//! 真实进程执行单独封装在 `RealCommandRunner`，其余逻辑只依赖可注入 trait，
//! 便于用假命令与假文件系统验证探测行为。

use crate::firewall::{
    add_counts, classify, kernel_unsupported, Counts, REASON_ERROR, REASON_MISSING, REASON_OS,
    REASON_PERMISSION, REASON_UNSUPPORTED,
};
use crate::iptables::{
    create_sets, ipt_counters, ipt_element, ipt_nat_rules, ipt_rules, ipt_set, missing_own_chains,
    parse_save, plan_jump_fixes, plan_nat_jump_fix, render_restore, IptFamily, IptPlan, JumpFix,
    JumpInsert, IPT_CANDIDATES, IPT_CHAINS, IPT_DENY, IPT_JUMPS, IPT_LEGACY_CHAINS,
    IPT_LEGACY_JUMP, IPT_LEGACY_SETS, IPT_MAX_ELEM, IPT_MISSING, IPT_NAT_CHAINS, IPT_NAT_JUMP,
};
use gately_banlist::{key_prefix, Entry};
use gately_iplist::Prefix;
use std::collections::{HashMap, HashSet};
use std::env;
use std::error::Error;
use std::fmt;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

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

/// 已写入 ipset 的来源及其解封/内核到期时间。
pub type IptMembers = HashMap<String, SystemTime>;

/// iptables（legacy）+ ipset 后端的命令与版本信息。
#[derive(Debug, Clone, Default)]
pub struct IptBackend {
    pub families: Vec<IptFamily>,
    pub ipset: String,
    pub version: String,
    /// 最近一次 nat 重定向写入失败的原因；为空表示正常或未启用。
    pub redir_err: Option<RunError>,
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

    /// 需要清理或重建的 ipset 集合名，包含旧版本留下的集合。
    pub fn set_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        for family in &self.families {
            for kind in ["ban", "sus"].into_iter().chain(IPT_LEGACY_SETS) {
                names.push(ipt_set(kind, family.v6));
            }
        }
        names
    }

    fn chain_list(chains: &[&str]) -> Vec<String> {
        chains.iter().map(|chain| (*chain).to_owned()).collect()
    }

    /// 用 restore 重写各地址族 mangle 表中声明的链。
    pub fn restore_chains(
        &self,
        runner: &dyn CommandRunner,
        plan: &IptPlan,
        chains: &[&str],
    ) -> Result<(), RunError> {
        let chains = Self::chain_list(chains);
        for family in &self.families {
            let rules = ipt_rules(family.v6, &plan.deny);
            let text = render_restore("mangle", &chains, &rules);
            runner.run(&text, &family.restore, &family.restore_args())?;
        }
        Ok(())
    }

    /// 用 restore 重写各地址族 nat 表中的自有链。
    pub fn restore_nat(
        &self,
        runner: &dyn CommandRunner,
        settings: &crate::Settings,
        plan: &IptPlan,
    ) -> Result<(), RunError> {
        let chains = Self::chain_list(&IPT_NAT_CHAINS);
        for family in &self.families {
            let rules = ipt_nat_rules(
                settings,
                family.v6,
                &plan.allow,
                &plan.open,
                &plan.trap,
                plan.redir,
            );
            let text = render_restore("nat", &chains, &rules);
            runner.run(&text, &family.restore, &family.restore_args())?;
        }
        Ok(())
    }

    /// 读取各地址族指定表的 iptables-save 输出（带计数）。
    pub fn save_table(
        &self,
        runner: &dyn CommandRunner,
        table: &str,
    ) -> Result<HashMap<bool, String>, RunError> {
        let mut saved = HashMap::new();
        for family in &self.families {
            saved.insert(
                family.v6,
                runner.run("", &family.save, &["-c", "-t", table])?,
            );
        }
        Ok(saved)
    }

    pub fn apply_ipset(
        &self,
        runner: &dyn CommandRunner,
        statements: &[String],
    ) -> Result<(), RunError> {
        if statements.is_empty() {
            return Ok(());
        }
        let text = format!("{}\n", statements.join("\n"));
        runner.run(&text, &self.ipset, &["restore", "-exist"])?;
        Ok(())
    }

    pub fn write_deny(&self, runner: &dyn CommandRunner, deny: &[Prefix]) -> Result<(), RunError> {
        let plan = IptPlan {
            deny: deny.to_vec(),
            ..IptPlan::default()
        };
        self.restore_chains(runner, &plan, &[IPT_DENY])
    }

    fn run_jump_fix(
        &self,
        runner: &dyn CommandRunner,
        family: &IptFamily,
        fix: &JumpFix,
    ) -> Result<(), RunError> {
        for _ in 0..fix.delete_count {
            runner.run(
                "",
                &family.bin,
                &["-w", "-t", fix.table, "-D", &fix.builtin, "-j", &fix.own],
            )?;
        }
        match fix.insert {
            JumpInsert::First => {
                runner.run(
                    "",
                    &family.bin,
                    &[
                        "-w",
                        "-t",
                        fix.table,
                        "-I",
                        &fix.builtin,
                        "1",
                        "-j",
                        &fix.own,
                    ],
                )?;
            }
            JumpInsert::Append => {
                runner.run(
                    "",
                    &family.bin,
                    &["-w", "-t", fix.table, "-A", &fix.builtin, "-j", &fix.own],
                )?;
            }
        }
        Ok(())
    }

    fn ensure_jumps_from(
        &self,
        runner: &dyn CommandRunner,
        saved: &HashMap<bool, String>,
    ) -> Result<Vec<String>, RunError> {
        let mut fixed = Vec::new();
        for family in &self.families {
            let text = saved.get(&family.v6).map(String::as_str).unwrap_or("");
            let (_, lines) = parse_save(text);
            for fix in plan_jump_fixes(&lines) {
                if fix.table != "mangle" {
                    continue;
                }
                let builtin = fix.builtin.clone();
                self.run_jump_fix(runner, family, &fix)?;
                if fix.report {
                    fixed.push(builtin);
                }
            }
        }
        Ok(fixed)
    }

    pub fn ensure_jumps(&self, runner: &dyn CommandRunner) -> Result<Vec<String>, RunError> {
        let saved = self.save_table(runner, "mangle")?;
        self.ensure_jumps_from(runner, &saved)
    }

    fn fix_nat_jump_from(
        &self,
        runner: &dyn CommandRunner,
        saved: &HashMap<bool, String>,
    ) -> Result<(), RunError> {
        for family in &self.families {
            let text = saved.get(&family.v6).map(String::as_str).unwrap_or("");
            let (_, lines) = parse_save(text);
            if let Some(fix) = plan_nat_jump_fix(&lines) {
                self.run_jump_fix(runner, family, &fix)?;
            }
        }
        Ok(())
    }

    pub fn fix_nat_jump(&self, runner: &dyn CommandRunner) -> Result<(), RunError> {
        let saved = self.save_table(runner, "nat")?;
        self.fix_nat_jump_from(runner, &saved)
    }

    /// 重写 nat 链并确保 PREROUTING 中有跳转。
    pub fn write_nat(
        &self,
        runner: &dyn CommandRunner,
        settings: &crate::Settings,
        plan: &IptPlan,
    ) -> Result<(), RunError> {
        self.restore_nat(runner, settings, plan)?;
        self.fix_nat_jump(runner)
    }

    /// 尽力删除 nat 表的跳转与自有链；表不存在或链不存在都忽略。
    pub fn remove_nat(&self, runner: &dyn CommandRunner) -> Vec<RunError> {
        let saved = match self.save_table(runner, "nat") {
            Ok(saved) => saved,
            Err(err) => return vec![err],
        };
        let mut errors = Vec::new();
        let jump = format!("-j {}", IPT_NAT_JUMP.1);
        for family in &self.families {
            let Some(out) = saved.get(&family.v6) else {
                continue;
            };
            let (chains, lines) = parse_save(out);
            for line in lines {
                if line.chain == IPT_NAT_JUMP.0 && line.rule == jump {
                    if let Err(err) = runner.run(
                        "",
                        &family.bin,
                        &[
                            "-w",
                            "-t",
                            "nat",
                            "-D",
                            IPT_NAT_JUMP.0,
                            "-j",
                            IPT_NAT_JUMP.1,
                        ],
                    ) {
                        errors.push(err);
                    }
                }
            }
            let mut present = Vec::new();
            for chain in IPT_NAT_CHAINS {
                if chains.contains(chain) {
                    present.push(chain);
                }
            }
            for chain in &present {
                if let Err(err) = runner.run("", &family.bin, &["-w", "-t", "nat", "-F", chain]) {
                    errors.push(err);
                }
            }
            for chain in &present {
                if let Err(err) = runner.run("", &family.bin, &["-w", "-t", "nat", "-X", chain]) {
                    errors.push(err);
                }
            }
        }
        errors
    }

    /// 尽力删除旧版本在 mangle 表 INPUT 中的跳转与链。
    pub fn remove_legacy(&self, runner: &dyn CommandRunner) -> Vec<RunError> {
        let saved = match self.save_table(runner, "mangle") {
            Ok(saved) => saved,
            Err(err) => return vec![err],
        };
        let mut errors = Vec::new();
        let jump = format!("-j {}", IPT_LEGACY_JUMP.1);
        for family in &self.families {
            let Some(out) = saved.get(&family.v6) else {
                continue;
            };
            let (chains, lines) = parse_save(out);
            for line in lines {
                if line.chain == IPT_LEGACY_JUMP.0 && line.rule == jump {
                    if let Err(err) = runner.run(
                        "",
                        &family.bin,
                        &[
                            "-w",
                            "-t",
                            "mangle",
                            "-D",
                            IPT_LEGACY_JUMP.0,
                            "-j",
                            IPT_LEGACY_JUMP.1,
                        ],
                    ) {
                        errors.push(err);
                    }
                }
            }
            let mut present = Vec::new();
            for chain in IPT_LEGACY_CHAINS {
                if chains.contains(chain) {
                    present.push(chain);
                }
            }
            for chain in &present {
                if let Err(err) = runner.run("", &family.bin, &["-w", "-t", "mangle", "-F", chain])
                {
                    errors.push(err);
                }
            }
            for chain in &present {
                if let Err(err) = runner.run("", &family.bin, &["-w", "-t", "mangle", "-X", chain])
                {
                    errors.push(err);
                }
            }
        }
        errors
    }

    /// 重建全部链与集合并写入当前封禁，返回写入集合的来源及按上限写入的内核到期时间。
    #[allow(clippy::too_many_arguments)]
    pub fn rebuild(
        &mut self,
        runner: &dyn CommandRunner,
        settings: &crate::Settings,
        plan: &IptPlan,
        entries: &[Entry],
        now: SystemTime,
    ) -> Result<(IptMembers, IptMembers), RunError> {
        self.redir_err = None;
        let nat = plan.redir.ok() && (settings.trap.enable || settings.scan.enable);
        for family in &self.families {
            let text = render_restore("mangle", &Self::chain_list(&IPT_CHAINS), &HashMap::new());
            runner.run(&text, &family.restore, &family.restore_args())?;
        }
        self.remove_nat(runner);
        self.remove_legacy(runner);

        let mut flush = String::new();
        for name in self.set_names() {
            match runner.run("", &self.ipset, &["destroy", &name]) {
                Ok(_) => {}
                Err(err) if err.message.contains("does not exist") => {}
                Err(err) if err.message.contains("in use") => {
                    if name.starts_with("gately_ban") || name.starts_with("gately_sus") {
                        let _ = writeln!(flush, "flush {name}");
                    }
                }
                Err(err) => return Err(err),
            }
        }

        let mut statements = create_sets(&self.families, nat && settings.scan.enable);
        statements.push_str(&flush);
        let mut members = HashMap::new();
        let mut capped = HashMap::new();
        let mut v4 = 0usize;
        let mut v6 = 0usize;
        for entry in entries {
            let Some(element) = ipt_element(entry, now) else {
                continue;
            };
            let Some(prefix) = key_prefix(&entry.key) else {
                continue;
            };
            let is_v6 = matches!(prefix.addr(), IpAddr::V6(_));
            if is_v6 && !self.has_v6() {
                continue;
            }
            if (!is_v6 && v4 >= IPT_MAX_ELEM) || (is_v6 && v6 >= IPT_MAX_ELEM) {
                continue;
            }
            if is_v6 {
                v6 += 1;
            } else {
                v4 += 1;
            }
            if let Some(until) = entry.until {
                members.insert(entry.key.clone(), until);
            }
            if element.capped {
                capped.insert(entry.key.clone(), element.expires);
            }
            let _ = writeln!(statements, "{}", element.statement);
        }
        runner.run(&statements, &self.ipset, &["restore", "-exist"])?;
        self.restore_chains(runner, plan, &IPT_CHAINS)?;
        self.ensure_jumps(runner)?;
        if nat {
            if let Err(err) = self.write_nat(runner, settings, plan) {
                self.redir_err = Some(err);
                self.remove_nat(runner);
            }
        }
        Ok((members, capped))
    }

    /// 删除跳转、自有链与集合（含旧版本留下的）。
    pub fn remove(&self, runner: &dyn CommandRunner) -> Vec<RunError> {
        let mut errors = self.remove_nat(runner);
        errors.extend(self.remove_legacy(runner));
        let saved = match self.save_table(runner, "mangle") {
            Ok(saved) => saved,
            Err(err) => {
                errors.push(err);
                return errors;
            }
        };
        for family in &self.families {
            let Some(out) = saved.get(&family.v6) else {
                continue;
            };
            let (_, lines) = parse_save(out);
            for line in lines {
                for (builtin, own) in IPT_JUMPS {
                    if line.chain == builtin && line.rule == format!("-j {own}") {
                        if let Err(err) = runner.run(
                            "",
                            &family.bin,
                            &["-w", "-t", "mangle", "-D", builtin, "-j", own],
                        ) {
                            errors.push(err);
                        }
                    }
                }
            }
            let text = render_restore("mangle", &Self::chain_list(&IPT_CHAINS), &HashMap::new());
            if let Err(err) = runner.run(&text, &family.restore, &family.restore_args()) {
                errors.push(err);
                continue;
            }
            for chain in IPT_CHAINS {
                if let Err(err) = runner.run("", &family.bin, &["-w", "-t", "mangle", "-X", chain])
                {
                    errors.push(err);
                }
            }
        }
        for name in self.set_names() {
            if let Err(err) = runner.run("", &self.ipset, &["destroy", &name]) {
                if !err.message.contains("does not exist") {
                    errors.push(err);
                }
            }
        }
        errors
    }

    fn counts_from(
        &self,
        runner: &dyn CommandRunner,
        table: &str,
        only: &[&str],
    ) -> Result<(Counts, Counts), RunError> {
        let saved = self.save_table(runner, table)?;
        let mut dropped = Counts::new();
        let mut hits = Counts::new();
        for out in saved.values() {
            let (_, mut lines) = parse_save(out);
            if !only.is_empty() {
                lines.retain(|line| only.contains(&line.chain.as_str()));
            }
            let (dropped_part, hits_part) = ipt_counters(&lines);
            dropped = add_counts(&dropped, &dropped_part);
            hits = add_counts(&hits, &hits_part);
        }
        Ok((dropped, hits))
    }

    pub fn counters(&self, runner: &dyn CommandRunner) -> Result<(Counts, Counts), RunError> {
        self.counts_from(runner, "mangle", &[])
    }

    pub fn chain_counters(
        &self,
        runner: &dyn CommandRunner,
        chains: &[&str],
    ) -> Result<(Counts, Counts), RunError> {
        self.counts_from(runner, "mangle", chains)
    }

    /// 读取计数并确认自有链仍存在；跳转不在首位时修复，nat 为 true 时同样检查 nat 表。
    pub fn check(
        &self,
        runner: &dyn CommandRunner,
        nat: bool,
    ) -> Result<(Counts, Counts, Vec<String>), RunError> {
        let saved = self.save_table(runner, "mangle")?;
        for out in saved.values() {
            let (chains, _) = parse_save(out);
            if !missing_own_chains(&chains, None).is_empty() {
                return Err(RunError::new(IPT_MISSING));
            }
        }
        let (mut dropped, mut hits) = (Counts::new(), Counts::new());
        for out in saved.values() {
            let (_, lines) = parse_save(out);
            let (dropped_part, hits_part) = ipt_counters(&lines);
            dropped = add_counts(&dropped, &dropped_part);
            hits = add_counts(&hits, &hits_part);
        }
        let fixed = self.ensure_jumps_from(runner, &saved)?;
        if nat {
            let nat_saved = self.save_table(runner, "nat")?;
            let declared: HashSet<String> = IPT_NAT_CHAINS
                .iter()
                .map(|chain| (*chain).to_owned())
                .collect();
            for out in nat_saved.values() {
                let (chains, _) = parse_save(out);
                if !missing_own_chains(&chains, Some(&declared)).is_empty() {
                    return Err(RunError::new(IPT_MISSING));
                }
            }
            self.fix_nat_jump_from(runner, &nat_saved)?;
        }
        Ok((dropped, hits, fixed))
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
    use std::sync::{Arc, Mutex};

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

    #[derive(Clone)]
    struct RecordingRunner {
        calls: Arc<Mutex<Vec<String>>>,
        save_text: String,
    }

    impl RecordingRunner {
        fn new(save_text: impl Into<String>) -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                save_text: save_text.into(),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, stdin: &str, bin: &str, args: &[&str]) -> Result<String, RunError> {
            self.calls.lock().unwrap().push(format!(
                "{bin} {} :: {}",
                args.join(" "),
                stdin.trim()
            ));
            if bin.ends_with("save") && args.contains(&"-t") {
                Ok(self.save_text.clone())
            } else {
                Ok(String::new())
            }
        }
    }

    fn backend_for_test() -> IptBackend {
        IptBackend {
            families: vec![IptFamily {
                bin: "iptables-legacy".to_owned(),
                save: "iptables-save".to_owned(),
                restore: "iptables-restore".to_owned(),
                v6: false,
                wait: false,
            }],
            ipset: "ipset".to_owned(),
            version: String::new(),
            redir_err: None,
        }
    }

    fn entry(key: &str, until: Option<SystemTime>) -> Entry {
        Entry {
            key: key.to_owned(),
            until,
            created: SystemTime::UNIX_EPOCH,
            reason: String::new(),
            source: String::new(),
            count: 1,
        }
    }

    #[test]
    fn rebuild_writes_expected_commands() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let entries = vec![
            entry("1.2.3.4", Some(now + Duration::from_secs(3600))),
            entry("9.9.9.9", None),
        ];
        let plan = IptPlan {
            deny: vec![Prefix::parse("9.9.9.9/32").unwrap()],
            ..IptPlan::default()
        };
        let runner = RecordingRunner::new("");
        let mut backend = backend_for_test();
        let (members, capped) = backend
            .rebuild(&runner, &crate::Settings::default(), &plan, &entries, now)
            .unwrap();
        assert_eq!(members["1.2.3.4"], now + Duration::from_secs(3600));
        assert!(capped.is_empty());

        let calls = runner.calls();
        assert!(calls
            .iter()
            .any(|call| call.contains("iptables-restore --noflush :: *mangle")));
        assert!(calls
            .iter()
            .any(|call| call.contains("ipset destroy gately_ban4")));
        assert!(calls
            .iter()
            .any(|call| call.contains("ipset restore -exist :: create gately_ban4")));
        assert!(calls
            .iter()
            .any(|call| call.contains("add gately_ban4 1.2.3.4 timeout 3601")));
        assert!(calls.iter().any(|call| {
            call.contains("iptables-restore --noflush")
                && call.contains("--match-set gately_ban4 src -j DROP")
        }));
        assert!(calls
            .iter()
            .any(|call| call.contains("iptables-save -c -t mangle")));
        assert!(calls
            .iter()
            .any(|call| call.contains("-I PREROUTING 1 -j GATELY_PRE")));
    }

    #[test]
    fn counters_check_and_remove_match_go() {
        let save = concat!(
            "*mangle\n",
            ":PREROUTING ACCEPT [0:0]\n",
            ":GATELY_PRE - [0:0]\n",
            ":GATELY_DENY - [0:0]\n",
            "[0:0] -A PREROUTING -j GATELY_PRE\n",
            "[7:420] -A GATELY_PRE -m set --match-set gately_ban4 src -j DROP\n",
            "[3:180] -A GATELY_DENY -s 198.51.100.0/24 -j DROP\n",
            "COMMIT\n",
        );
        let backend = backend_for_test();
        let runner = RecordingRunner::new(save);
        let (dropped, hits) = backend.counters(&runner).unwrap();
        assert_eq!(dropped["ban"], 7);
        assert_eq!(dropped["deny"], 3);
        assert!(hits.is_empty());
        assert!(backend.check(&runner, false).unwrap().2.is_empty());
        assert!(backend.remove(&runner).is_empty());
        assert!(runner
            .calls()
            .iter()
            .any(|call| call.contains("ipset destroy gately_ban4")));

        let reordered = RecordingRunner::new(concat!(
            "*mangle\n",
            ":PREROUTING ACCEPT [0:0]\n",
            ":GATELY_PRE - [0:0]\n",
            ":GATELY_DENY - [0:0]\n",
            "[0:0] -A PREROUTING -j OTHER\n",
            "[0:0] -A PREROUTING -j GATELY_PRE\n",
            "COMMIT\n",
        ));
        assert_eq!(backend.check(&reordered, false).unwrap().2, ["PREROUTING"]);

        let missing = RecordingRunner::new("*mangle\nCOMMIT\n");
        assert_eq!(
            backend.check(&missing, false).unwrap_err().message,
            "iptables 规则已被清除"
        );
    }
}
