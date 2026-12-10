//! Go 版 `firewall` 状态机的可手动驱动切片。
//!
//! 端口、白名单与确认握手端口由调用方显式传入；命令通过 `CommandRunner` 注入。
//! 后台轮询、握手监听与模块路由留待后续切片。

use crate::firewall::{
    add_counts, build_script_with, classify, clone_counts, parse_nft_counters, plan_nft_flush,
    Counts, FirewallStatus, RedirPorts, BACKEND_IPT, BACKEND_NFT, REASON_DISABLED, REASON_ERROR,
    REASON_MISSING, REASON_UNSUPPORTED, TABLE_NAME,
};
use crate::iptables::{ipt_deny_prefixes, ipt_deny_text, plan_ipt_flush, IptPlan};
use crate::runtime::{
    find_ipt, find_nft, probe_kernel, CommandLookup, CommandRunner, IptBackend, IptMembers,
    RunError, SystemLookup,
};
use crate::{PortRange, Settings};
use gately_banlist::Entry;
use gately_iplist::Prefix;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

pub const STRICT_GRACE: Duration = Duration::from_secs(15);

/// 一次应用所需的全部外部输入；端口集合由调用方从监听端口与模块登记中计算。
#[derive(Debug, Clone)]
pub struct FirewallInput {
    pub settings: Settings,
    pub entries: Vec<Entry>,
    pub allow: Vec<Prefix>,
    pub open: Vec<PortRange>,
    pub trap: Vec<PortRange>,
    pub redir: RedirPorts,
    pub skipped: Vec<u16>,
    pub now: SystemTime,
}

/// 把端口区间格式化为界面展示文本。
pub fn format_ports(list: &[PortRange]) -> String {
    list.iter()
        .map(PortRange::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// 返回区间覆盖的端口总数。
pub fn count_ports(list: &[PortRange]) -> usize {
    list.iter()
        .map(|range| (u32::from(range.hi) - u32::from(range.lo) + 1) as usize)
        .sum()
}

/// guard 防火墙状态容器；所有写规则都通过注入的命令执行器完成。
pub struct Firewall {
    runner: Arc<dyn CommandRunner>,
    lookup: Arc<dyn CommandLookup>,
    nft: Option<String>,
    ipt: Option<IptBackend>,
    settings: Settings,
    status: FirewallStatus,
    members: IptMembers,
    capped: IptMembers,
    deny_text: String,
    allow: Vec<Prefix>,
    open: Vec<PortRange>,
    trap: Vec<PortRange>,
    redir: RedirPorts,
    base_dropped: crate::firewall::Counts,
    base_hits: crate::firewall::Counts,
    redir_ok: bool,
    strict_ready: bool,
    strict_at: Option<SystemTime>,
    dirty: bool,
}

impl Firewall {
    pub fn new(runner: Arc<dyn CommandRunner>, lookup: Arc<dyn CommandLookup>) -> Self {
        Self {
            runner,
            lookup,
            nft: None,
            ipt: None,
            settings: Settings::default(),
            status: FirewallStatus::default(),
            members: IptMembers::new(),
            capped: IptMembers::new(),
            deny_text: String::new(),
            allow: Vec::new(),
            open: Vec::new(),
            trap: Vec::new(),
            redir: RedirPorts::default(),
            base_dropped: crate::firewall::Counts::new(),
            base_hits: crate::firewall::Counts::new(),
            redir_ok: false,
            strict_ready: false,
            strict_at: None,
            dirty: false,
        }
    }

    /// 使用系统 PATH 与系统命令执行器构造。
    pub fn with_system() -> Self {
        Self::new(
            Arc::new(crate::runtime::RealCommandRunner),
            Arc::new(SystemLookup),
        )
    }

    /// 预先指定 nft 命令，跳过可执行文件探测。
    pub fn with_nft(runner: Arc<dyn CommandRunner>, nft: impl Into<String>) -> Self {
        let mut firewall = Self::new(runner, Arc::new(SystemLookup));
        firewall.nft = Some(nft.into());
        firewall
    }

    /// 预先指定 iptables 后端，跳过可执行文件探测。
    pub fn with_ipt(runner: Arc<dyn CommandRunner>, backend: IptBackend) -> Self {
        let mut firewall = Self::new(runner, Arc::new(SystemLookup));
        firewall.ipt = Some(backend);
        firewall
    }

    pub fn snapshot(&self) -> FirewallStatus {
        let mut status = self.status.clone();
        status.dropped = clone_counts(&status.dropped);
        status.hits = clone_counts(&status.hits);
        status.trap_skipped = self.status.trap_skipped.clone();
        status
    }

    pub fn active(&self) -> bool {
        self.status.active
    }

    pub fn kernel_trap(&self) -> bool {
        self.status.active && self.redir_ok
    }

    /// 标记封禁表发生变化，下一次 `flush` 会对账写入。
    pub fn change(&mut self) {
        if self.status.active {
            self.dirty = true;
        }
    }

    fn effective_settings(&self) -> Settings {
        let mut settings = self.settings.clone();
        settings.scan.ipv6_strict =
            self.settings.scan.enable && self.settings.scan.ipv6_strict && self.strict_ready;
        settings
    }

    fn keep_counts(&mut self) {
        let (dropped, hits) = if let Some(nft) = &self.nft {
            match self
                .runner
                .run("", nft, &["-j", "list", "table", "inet", TABLE_NAME])
            {
                Ok(out) => parse_nft_counters(&out).unwrap_or_default(),
                Err(_) => return,
            }
        } else if let Some(backend) = &self.ipt {
            match backend.counters(&*self.runner) {
                Ok(counts) => counts,
                Err(_) => return,
            }
        } else {
            return;
        };
        self.base_dropped = add_counts(&self.base_dropped, &dropped);
        self.base_hits = add_counts(&self.base_hits, &hits);
        self.status.dropped = add_counts(&self.base_dropped, &Counts::new());
        self.status.hits = add_counts(&self.base_hits, &Counts::new());
    }

    fn remove_rules(&self) -> Result<(), RunError> {
        if let Some(nft) = &self.nft {
            self.runner
                .run("", nft, &["delete", "table", "inet", TABLE_NAME])?;
            return Ok(());
        }
        if let Some(backend) = &self.ipt {
            if let Some(err) = backend.remove(&*self.runner).into_iter().next() {
                return Err(err);
            }
        }
        Ok(())
    }

    fn rewrite_chains(
        &mut self,
        chains: &[&str],
        write: impl FnOnce() -> Result<(), RunError>,
    ) -> Result<(), RunError> {
        let counters = self
            .ipt
            .as_ref()
            .and_then(|backend| backend.chain_counters(&*self.runner, chains).ok());
        write()?;
        if let Some((dropped, hits)) = counters {
            self.base_dropped = add_counts(&self.base_dropped, &dropped);
            self.base_hits = add_counts(&self.base_hits, &hits);
            self.status.dropped = add_counts(&self.base_dropped, &Counts::new());
            self.status.hits = add_counts(&self.base_hits, &Counts::new());
        }
        Ok(())
    }

    /// 按输入重建整张表，设置状态与当前规则一致。
    pub fn apply(&mut self, input: &FirewallInput) {
        self.apply_inner(input, true);
    }

    fn apply_inner(&mut self, input: &FirewallInput, allow_fallback: bool) {
        self.settings = input.settings.clone();
        self.redir_ok = false;
        let strict = input.settings.scan.enable && input.settings.scan.ipv6_strict;
        if !strict {
            self.strict_ready = false;
            self.strict_at = None;
        } else if !self.strict_ready && self.strict_at.is_none() {
            self.strict_at = Some(input.now + STRICT_GRACE);
        }
        let was_active = self.status.active;
        let version = self.status.version.clone();
        self.keep_counts();
        self.status = FirewallStatus {
            enabled: input.settings.firewall,
            version,
            dropped: clone_counts(&self.base_dropped),
            hits: clone_counts(&self.base_hits),
            trap_skipped: input.skipped.clone(),
            ..FirewallStatus::default()
        };
        self.members.clear();
        self.capped.clear();
        self.deny_text.clear();
        self.allow = input.allow.clone();
        self.open = input.open.clone();
        self.trap = input.trap.clone();
        self.redir = input.redir;
        self.dirty = false;

        if !input.settings.firewall {
            if was_active {
                let _ = self.remove_rules();
            }
            self.status.reason = REASON_DISABLED.to_owned();
            return;
        }

        if self.nft.is_none() && self.ipt.is_none() {
            let (path, reason) = find_nft(&*self.lookup);
            if !path.is_empty() {
                self.nft = Some(path);
                self.status.version.clear();
            } else if reason == REASON_MISSING {
                if let Some(backend) = find_ipt(&*self.lookup, &*self.runner) {
                    self.ipt = Some(backend);
                }
            }
            if self.nft.is_none() && self.ipt.is_none() {
                self.status.reason = reason.to_owned();
                return;
            }
        }

        let effective = self.effective_settings();
        let mut redir = input.redir.ok();
        let result: Result<(), RunError> = if let Some(mut backend) = self.ipt.clone() {
            self.status.backend = BACKEND_IPT.to_owned();
            let runner = Arc::clone(&self.runner);
            let plan = IptPlan {
                allow: input.allow.clone(),
                deny: ipt_deny_prefixes(&input.entries),
                open: input.open.clone(),
                trap: input.trap.clone(),
                redir: input.redir,
            };
            let rebuilt = backend.rebuild(&*runner, &effective, &plan, &input.entries, input.now);
            match rebuilt {
                Ok((members, capped)) => {
                    self.members = members;
                    self.capped = capped;
                    self.deny_text = ipt_deny_text(&input.entries);
                    self.status.version = backend.version.clone();
                    if redir && backend.redir_err.is_some() {
                        redir = false;
                    }
                    self.ipt = Some(backend);
                    Ok(())
                }
                Err(err) => {
                    self.ipt = Some(backend);
                    Err(err)
                }
            }
        } else {
            self.status.backend = BACKEND_NFT.to_owned();
            let nft = self.nft.clone().unwrap_or_default();
            let (script, members, deny) = build_script_with(
                input.redir,
                &effective,
                &input.allow,
                &input.entries,
                &input.open,
                &input.trap,
                input.now,
            );
            let mut write = self.runner.run(&script, &nft, &["-f", "-"]);
            let (mut members, mut deny) = (members, deny);
            if write.is_err() && redir {
                let (script2, members2, deny2) = build_script_with(
                    RedirPorts::default(),
                    &effective,
                    &input.allow,
                    &input.entries,
                    &input.open,
                    &input.trap,
                    input.now,
                );
                if self.runner.run(&script2, &nft, &["-f", "-"]).is_ok() {
                    members = members2;
                    deny = deny2;
                    write = Ok(String::new());
                    redir = false;
                }
            }
            if write.is_ok() {
                self.members = members;
                self.deny_text = deny;
                if self.status.version.is_empty() {
                    if let Ok(out) = self.runner.run("", &nft, &["--version"]) {
                        self.status.version = out.trim().to_owned();
                    }
                }
            }
            write.map(|_| ())
        };

        if let Err(err) = result {
            let _ = self.remove_rules();
            let mut reason = classify(&err.message);
            if reason == REASON_ERROR && self.ipt.is_none() {
                reason = probe_kernel(&*self.runner, self.nft.as_deref().unwrap_or("nft"));
                if reason == REASON_UNSUPPORTED && allow_fallback {
                    if let Some(backend) = find_ipt(&*self.lookup, &*self.runner) {
                        self.nft = None;
                        self.ipt = Some(backend);
                        self.apply_inner(input, false);
                        return;
                    }
                }
            }
            self.status.reason = reason.to_owned();
            self.status.error = err.message;
            return;
        }

        self.status.active = true;
        self.redir_ok = redir;
        self.status.redirect = redir;
        self.status.open_ports = count_ports(&input.open);
        self.status.trap_ports = format_ports(&input.trap);
        self.status.trap_skipped = input.skipped.clone();
    }

    /// 按封禁表当前内容对账已写入的规则。
    pub fn flush(&mut self, entries: &[Entry], now: SystemTime) -> Result<(), RunError> {
        if !self.status.active || !self.dirty {
            return Ok(());
        }
        self.dirty = false;
        if let Some(backend) = &self.ipt {
            let plan = plan_ipt_flush(
                entries,
                &self.members,
                &self.capped,
                &self.deny_text,
                backend.has_v6(),
                now,
            );
            backend.apply_ipset(&*self.runner, &plan.statements)?;
            self.members = plan.members;
            self.capped = plan.capped;
            if plan.deny_changed {
                let deny = ipt_deny_prefixes(entries);
                let backend = self.ipt.clone().unwrap();
                let runner = Arc::clone(&self.runner);
                self.rewrite_chains(&[crate::iptables::IPT_DENY], || {
                    backend.write_deny(&*runner, &deny)
                })?;
                self.deny_text = plan.deny_text;
            }
            return Ok(());
        }

        let Some(nft) = self.nft.clone() else {
            return Ok(());
        };
        let plan = plan_nft_flush(entries, &self.members, &self.deny_text, now);
        if plan.statements.is_empty() {
            return Ok(());
        }
        let text = format!("{}\n", plan.statements.join("\n"));
        if self.runner.run(&text, &nft, &["-f", "-"]).is_err() {
            for statement in &plan.statements {
                let err = self
                    .runner
                    .run(&format!("{statement}\n"), &nft, &["-f", "-"]);
                if let Err(err) = err {
                    if statement.starts_with("delete ") && err.message.contains("No such file") {
                        continue;
                    }
                    return Err(err);
                }
            }
        }
        self.members = plan.members;
        self.deny_text = plan.deny_text;
        Ok(())
    }

    /// 停止同步并删除已写入的规则，保留累计计数供下次启动使用。
    pub fn stop(&mut self) {
        if self.status.active {
            self.keep_counts();
            let _ = self.remove_rules();
        }
        self.status.active = false;
        self.members.clear();
        self.capped.clear();
        self.dirty = false;
        self.strict_ready = false;
        self.strict_at = None;
        self.redir_ok = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iptables::IptFamily;
    use crate::runtime::IptBackend;
    use crate::{ScanSettings, TrapSettings};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[derive(Clone)]
    struct FakeRunner {
        calls: Arc<Mutex<Vec<String>>>,
        fail_nat: bool,
    }

    impl FakeRunner {
        fn new(fail_nat: bool) -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                fail_nat,
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl CommandRunner for FakeRunner {
        fn run(&self, stdin: &str, bin: &str, args: &[&str]) -> Result<String, RunError> {
            self.calls.lock().unwrap().push(format!(
                "{bin} {} :: {}",
                args.join(" "),
                stdin.trim()
            ));
            if bin == "nft" && args.contains(&"-j") {
                return Ok(r#"{"nftables":[]}"#.to_owned());
            }
            if self.fail_nat && stdin.contains("*nat") {
                return Err(RunError::new("nat unavailable"));
            }
            Ok(String::new())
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

    fn settings() -> Settings {
        Settings {
            firewall: true,
            trap: TrapSettings {
                enable: true,
                ports: "23".to_owned(),
                ban_seconds: 600,
            },
            scan: ScanSettings {
                enable: true,
                threshold: 20,
                ..ScanSettings::default()
            },
            ..Settings::default()
        }
    }

    fn input(now: SystemTime, entries: Vec<Entry>) -> FirewallInput {
        FirewallInput {
            settings: settings(),
            entries,
            allow: Vec::new(),
            open: vec![PortRange { lo: 22, hi: 22 }],
            trap: vec![PortRange { lo: 23, hi: 23 }],
            redir: RedirPorts {
                trap: 40001,
                scan: 40002,
            },
            skipped: Vec::new(),
            now,
        }
    }

    #[test]
    fn apply_flush_and_stop_with_nft() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let runner = FakeRunner::new(false);
        let mut firewall = Firewall::with_nft(Arc::new(runner.clone()), "nft");
        let entries = vec![
            entry("1.2.3.4", Some(now + Duration::from_secs(3600))),
            entry("9.9.9.9", None),
        ];
        firewall.apply(&input(now, entries.clone()));

        let status = firewall.snapshot();
        assert!(status.active);
        assert!(firewall.active());
        assert!(firewall.kernel_trap());
        assert_eq!(status.backend, BACKEND_NFT);
        assert_eq!(status.open_ports, 1);
        assert_eq!(status.trap_ports, "23");
        assert!(status.redirect);
        let calls = runner.calls();
        assert!(calls
            .iter()
            .any(|call| call.contains("nft -f - :: table inet gately")));
        assert!(calls
            .iter()
            .any(|call| call.contains("add element inet gately ban4 { 1.2.3.4")));

        let updated = vec![
            entry("1.2.3.4", Some(now + Duration::from_secs(7200))),
            entry("5.6.7.8", Some(now + Duration::from_secs(1800))),
            entry("9.9.9.9", None),
        ];
        firewall.change();
        firewall.flush(&updated, now).unwrap();
        let calls = runner.calls();
        assert!(calls
            .iter()
            .any(|call| call.contains("delete element inet gately ban4 { 1.2.3.4 }")));
        assert!(calls
            .iter()
            .any(|call| call.contains("add element inet gately ban4 { 5.6.7.8")));

        firewall.stop();
        assert!(!firewall.active());
        assert!(runner
            .calls()
            .iter()
            .any(|call| call.contains("nft delete table inet gately")));
    }

    #[test]
    fn apply_ipt_marks_redirect_unavailable_when_nat_fails() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let runner = FakeRunner::new(true);
        let backend = IptBackend {
            families: vec![IptFamily {
                bin: "iptables-legacy".to_owned(),
                save: "iptables-save".to_owned(),
                restore: "iptables-restore".to_owned(),
                v6: false,
                wait: false,
            }],
            ipset: "ipset".to_owned(),
            version: "iptables v1.8.7 (legacy), ipset v7.15".to_owned(),
            redir_err: None,
        };
        let mut firewall = Firewall::with_ipt(Arc::new(runner.clone()), backend);
        firewall.apply(&input(
            now,
            vec![entry("1.2.3.4", Some(now + Duration::from_secs(3600)))],
        ));

        let status = firewall.snapshot();
        assert!(status.active);
        assert_eq!(status.backend, BACKEND_IPT);
        assert!(!status.redirect);
        assert!(!firewall.kernel_trap());
        assert!(runner
            .calls()
            .iter()
            .any(|call| call.contains("iptables-restore") && call.contains("*nat")));
    }
}
