//! Go 版 `internal/modules/guard/firewall_ipt.go` 中 iptables（legacy）+ ipset 规则生成的纯函数。
//!
//! 这里只生成 ipset / iptables-restore 文本；命令执行、探测与状态机留给运行时切片。

use crate::firewall::{
    merge_prefixes, prefix_strings, Counts, RedirPorts, NFT_SET_SIZE, SUSPECT_SECONDS, V6_MASK,
};
use crate::{PortRange, Settings};
use gately_banlist::{is_single, key_prefix, Entry};
use gately_iplist::Prefix;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

pub const IPT_PRE: &str = "GATELY_PRE";
pub const IPT_DENY: &str = "GATELY_DENY";
pub const IPT_NAT: &str = "GATELY_NAT";
pub const IPT_SCAN: &str = "GATELY_SCAN";
pub const IPT_SUS: &str = "GATELY_SUS";
pub const IPT_MAX_HITCOUNT: i32 = 255;
pub const IPT_MULTIPORT: usize = 15;
pub const IPT_MAX_TIMEOUT: u64 = 2_147_483;
pub const IPT_REFRESH: Duration = Duration::from_secs(24 * 3600);
pub const IPT_MAX_ELEM: usize = NFT_SET_SIZE;
pub const IPT_MISSING: &str = "iptables 规则已被清除";

pub const IPT_CHAINS: [&str; 2] = [IPT_PRE, IPT_DENY];
pub const IPT_NAT_CHAINS: [&str; 3] = [IPT_NAT, IPT_SCAN, IPT_SUS];
pub const IPT_LEGACY_CHAINS: [&str; 4] =
    ["GATELY_IN", "GATELY_TRAP", "GATELY_SCAN", "GATELY_SCANHIT"];
pub const IPT_LEGACY_JUMP: (&str, &str) = ("INPUT", "GATELY_IN");
pub const IPT_LEGACY_SETS: [&str; 3] = ["trap", "scan", "port"];
pub const IPT_JUMPS: [(&str, &str); 1] = [("PREROUTING", IPT_PRE)];
pub const IPT_NAT_JUMP: (&str, &str) = ("PREROUTING", IPT_NAT);
pub const IPT_CANDIDATES: [&str; 4] = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"];

/// 一个地址族使用的 iptables 命令；`wait` 表示 restore 支持 `-w`。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IptFamily {
    pub v6: bool,
    pub bin: String,
    pub save: String,
    pub restore: String,
    pub wait: bool,
}

impl IptFamily {
    pub fn restore_args(&self) -> Vec<&'static str> {
        if self.wait {
            vec!["-w", "--noflush"]
        } else {
            vec!["--noflush"]
        }
    }
}

/// 一次完整写入所需的内容；`redir` 为确认握手监听端口，零值表示不写 nat 重定向。
#[derive(Debug, Clone, Default)]
pub struct IptPlan {
    pub allow: Vec<Prefix>,
    pub deny: Vec<Prefix>,
    pub open: Vec<PortRange>,
    pub trap: Vec<PortRange>,
    pub redir: RedirPorts,
}

pub fn ipt_set(kind: &str, v6: bool) -> String {
    if v6 {
        format!("gately_{kind}6")
    } else {
        format!("gately_{kind}4")
    }
}

pub fn ipt_recent(v6: bool) -> &'static str {
    if v6 {
        "gately_meter6"
    } else {
        "gately_meter4"
    }
}

/// 创建 ban（以及可选 sus）ipset 的 restore 文本。
pub fn create_sets(families: &[IptFamily], sus: bool) -> String {
    let mut out = String::new();
    for family in families {
        let mut kinds = vec!["ban"];
        if sus {
            kinds.push("sus");
        }
        for kind in kinds {
            let timeout = if kind == "sus" { SUSPECT_SECONDS } else { 0 };
            let set = ipt_set(kind, family.v6);
            if family.v6 {
                let _ = writeln!(
                    out,
                    "create {set} hash:ip family inet6 netmask 64 timeout {timeout} maxelem {NFT_SET_SIZE}"
                );
            } else {
                let _ = writeln!(
                    out,
                    "create {set} hash:ip family inet timeout {timeout} maxelem {NFT_SET_SIZE}"
                );
            }
        }
    }
    out
}

/// 单个来源、有期限的封禁对应的 ipset add 语句；剩余时间超过上限时按上限写入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IptBanElement {
    pub statement: String,
    pub expires: SystemTime,
    pub capped: bool,
}

pub fn ipt_element(entry: &Entry, now: SystemTime) -> Option<IptBanElement> {
    if entry.permanent() || !is_single(&entry.key) {
        return None;
    }
    let until = entry.until?;
    let mut seconds = until.duration_since(now).ok()?.as_secs().saturating_add(1);
    let mut capped = false;
    if seconds > IPT_MAX_TIMEOUT {
        seconds = IPT_MAX_TIMEOUT;
        capped = true;
    }
    let prefix = key_prefix(&entry.key)?;
    let v6 = matches!(prefix.addr(), std::net::IpAddr::V6(_));
    let statement = format!(
        "add {} {} timeout {seconds}",
        ipt_set("ban", v6),
        prefix.addr()
    );
    Some(IptBanElement {
        statement,
        expires: now + Duration::from_secs(seconds),
        capped,
    })
}

/// 从封禁集合删除单个来源的 ipset 语句。
pub fn ipt_del_stmt(key: &str) -> Option<String> {
    let prefix = key_prefix(key)?;
    let v6 = matches!(prefix.addr(), std::net::IpAddr::V6(_));
    Some(format!("del {} {}", ipt_set("ban", v6), prefix.addr()))
}

/// 返回写入 GATELY_DENY 的网段（永久封禁与网段封禁），去掉被包含的项。
pub fn ipt_deny_prefixes(entries: &[Entry]) -> Vec<Prefix> {
    let mut prefixes = Vec::new();
    for entry in entries {
        if !entry.permanent() && is_single(&entry.key) {
            continue;
        }
        if let Some(prefix) = key_prefix(&entry.key) {
            prefixes.push(prefix);
        }
    }
    merge_prefixes(&prefixes)
}

/// GATELY_DENY 的内容标识，内容不变时不重写。
pub fn ipt_deny_text(entries: &[Entry]) -> String {
    prefix_strings(&ipt_deny_prefixes(entries)).join(",")
}

/// 把端口区间分成 multiport 能容纳的若干组（单端口占 1，范围占 2）。
pub fn multiport_chunks(list: &[PortRange]) -> Vec<String> {
    let mut out = Vec::new();
    let mut current: Vec<String> = Vec::new();
    let mut used = 0usize;
    for range in list {
        let (cost, text) = if range.hi > range.lo {
            (2, format!("{}:{}", range.lo, range.hi))
        } else {
            (1, range.lo.to_string())
        };
        if used + cost > IPT_MULTIPORT {
            out.push(current.join(","));
            current.clear();
            used = 0;
        }
        current.push(text);
        used += cost;
    }
    if !current.is_empty() {
        out.push(current.join(","));
    }
    out
}

fn add_rule(rules: &mut HashMap<String, Vec<String>>, chain: &str, rule: String) {
    rules
        .entry(chain.to_owned())
        .or_default()
        .push(format!("-A {chain} {rule}"));
}

/// 生成一个地址族在 mangle 表中的规则（不含表头与链声明）。
pub fn ipt_rules(v6: bool, deny: &[Prefix]) -> HashMap<String, Vec<String>> {
    let mut rules = HashMap::new();
    add_rule(&mut rules, IPT_PRE, "-i lo -j RETURN".to_owned());
    add_rule(
        &mut rules,
        IPT_PRE,
        "-m conntrack --ctdir REPLY -j RETURN".to_owned(),
    );
    add_rule(
        &mut rules,
        IPT_PRE,
        format!("-m set --match-set {} src -j DROP", ipt_set("ban", v6)),
    );
    add_rule(&mut rules, IPT_PRE, format!("-j {IPT_DENY}"));
    for prefix in deny {
        if matches!(prefix.addr(), std::net::IpAddr::V6(_)) == v6 {
            add_rule(&mut rules, IPT_DENY, format!("-s {} -j DROP", prefix));
        }
    }
    rules
}

/// 生成一个地址族在 nat 表中重定向诱饵端口与可疑来源连接的规则。
pub fn ipt_nat_rules(
    settings: &Settings,
    v6: bool,
    allow: &[Prefix],
    open: &[PortRange],
    trap: &[PortRange],
    rp: RedirPorts,
) -> HashMap<String, Vec<String>> {
    let mut rules = HashMap::new();
    if !rp.ok() || (!settings.trap.enable && !settings.scan.enable) {
        return rules;
    }
    add_rule(&mut rules, IPT_NAT, "-i lo -j RETURN".to_owned());
    add_rule(&mut rules, IPT_NAT, "! -p tcp -j RETURN".to_owned());
    add_rule(&mut rules, IPT_NAT, "-p tcp ! --syn -j RETURN".to_owned());
    add_rule(
        &mut rules,
        IPT_NAT,
        "-m addrtype ! --dst-type LOCAL -j RETURN".to_owned(),
    );
    for prefix in allow {
        if matches!(prefix.addr(), std::net::IpAddr::V6(_)) == v6 {
            add_rule(&mut rules, IPT_NAT, format!("-s {} -j RETURN", prefix));
        }
    }
    if settings.trap.enable {
        for chunk in multiport_chunks(trap) {
            add_rule(
                &mut rules,
                IPT_NAT,
                format!(
                    "-p tcp -m multiport --dports {chunk} -j REDIRECT --to-ports {}",
                    rp.trap
                ),
            );
        }
    }
    if !settings.scan.enable {
        return rules;
    }
    add_rule(&mut rules, IPT_NAT, format!("-p tcp -j {IPT_SCAN}"));
    for chunk in multiport_chunks(open) {
        add_rule(
            &mut rules,
            IPT_SCAN,
            format!("-p tcp -m multiport --dports {chunk} -j RETURN"),
        );
    }
    add_rule(
        &mut rules,
        IPT_SCAN,
        format!(
            "-p tcp -m set --match-set {} src -j REDIRECT --to-ports {}",
            ipt_set("sus", v6),
            rp.scan
        ),
    );
    if v6 && settings.scan.ipv6_strict {
        add_rule(&mut rules, IPT_SCAN, format!("-j {IPT_SUS}"));
    } else {
        let mask = if v6 {
            format!(" --mask {V6_MASK}")
        } else {
            String::new()
        };
        let recent = ipt_recent(v6);
        let hits = settings.scan.threshold.min(IPT_MAX_HITCOUNT);
        add_rule(
            &mut rules,
            IPT_SCAN,
            format!("-m recent --name {recent}{mask} --set"),
        );
        add_rule(
            &mut rules,
            IPT_SCAN,
            format!("-m recent --name {recent}{mask} --rcheck --seconds 60 --hitcount {hits} -j {IPT_SUS}"),
        );
    }
    add_rule(
        &mut rules,
        IPT_SUS,
        format!(
            "-j SET --add-set {} src --exist --timeout {SUSPECT_SECONDS}",
            ipt_set("sus", v6)
        ),
    );
    add_rule(
        &mut rules,
        IPT_SUS,
        format!("-p tcp -j REDIRECT --to-ports {}", rp.scan),
    );
    rules
}

/// 生成 `iptables-restore --noflush` 的输入：声明的链清空后写入新规则。
pub fn render_restore(
    table: &str,
    chains: &[String],
    rules: &HashMap<String, Vec<String>>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "*{table}");
    for chain in chains {
        let _ = writeln!(out, ":{chain} - [0:0]");
    }
    for chain in chains {
        if let Some(list) = rules.get(chain) {
            for rule in list {
                let _ = writeln!(out, "{rule}");
            }
        }
    }
    out.push_str("COMMIT\n");
    out
}

/// iptables-save 输出中的一条规则：计数前缀已剥离。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IptLine {
    pub chain: String,
    pub rule: String,
    pub packets: u64,
}

/// 解析 `iptables-save -c` 的输出，返回声明过的链与按顺序排列的规则。
pub fn parse_save(out: &str) -> (HashSet<String>, Vec<IptLine>) {
    let mut chains = HashSet::new();
    let mut lines = Vec::new();
    for raw in out.lines() {
        let mut line = raw.trim();
        if let Some(name) = line.strip_prefix(':') {
            if let Some(chain) = name.split_whitespace().next() {
                chains.insert(chain.to_owned());
            }
            continue;
        }
        let mut packets = 0u64;
        if line.starts_with('[') {
            let Some((count, rest)) = line[1..].split_once(']') else {
                continue;
            };
            let raw_packets = match count.split_once(':') {
                Some((pkts, _)) => pkts.trim(),
                None => count.trim(),
            };
            packets = raw_packets.parse().unwrap_or(0);
            line = rest.trim();
        }
        let Some(rest) = line.strip_prefix("-A ") else {
            continue;
        };
        let (chain, rule) = rest.split_once(' ').unwrap_or((rest, ""));
        lines.push(IptLine {
            chain: chain.to_owned(),
            rule: rule.to_owned(),
            packets,
        });
    }
    (chains, lines)
}

/// 汇总 mangle 表中各类规则丢弃的数据包数；诱饵与扫描触发次数由握手时累计，不来自内核。
pub fn ipt_counters(lines: &[IptLine]) -> (Counts, Counts) {
    let mut dropped = Counts::new();
    let hits = Counts::new();
    for line in lines {
        if line.chain == IPT_PRE && line.rule.starts_with("-m set --match-set ") {
            if let Some(name) = line.rule.split_whitespace().nth(3) {
                let trimmed = name.strip_prefix("gately_").unwrap_or(name);
                let trimmed = trimmed.strip_suffix("4").unwrap_or(trimmed);
                let kind = trimmed.strip_suffix("6").unwrap_or(trimmed);
                let entry = dropped.entry(kind.to_owned()).or_insert(0);
                *entry = (*entry).wrapping_add(line.packets);
            }
        } else if line.chain == IPT_DENY {
            let entry = dropped.entry("deny".to_owned()).or_insert(0);
            *entry = (*entry).wrapping_add(line.packets);
        }
    }
    (dropped, hits)
}

/// ipset 与 GATELY_DENY 对账的结果；`statements` 为删除在前、添加在后的 ipset restore 语句。
#[derive(Debug, Clone, Default)]
pub struct IptFlushPlan {
    pub statements: Vec<String>,
    pub members: HashMap<String, SystemTime>,
    pub capped: HashMap<String, SystemTime>,
    pub deny_text: String,
    pub deny_changed: bool,
}

/// 把封禁表与已写入的 ipset 集合对账；`members`/`capped`/`deny_text` 是上一次写入后的状态。
pub fn plan_ipt_flush(
    entries: &[Entry],
    members: &HashMap<String, SystemTime>,
    capped: &HashMap<String, SystemTime>,
    deny_text: &str,
    has_v6: bool,
    now: SystemTime,
) -> IptFlushPlan {
    let mut want = HashMap::new();
    for entry in entries {
        if ipt_element(entry, now).is_none() {
            continue;
        }
        if !has_v6 && key_prefix(&entry.key).is_some_and(|p| matches!(p.addr(), IpAddr::V6(_))) {
            continue;
        }
        want.insert(entry.key.clone(), entry.clone());
    }

    let mut next_members = members.clone();
    let mut next_capped = capped.clone();
    let mut deletions = Vec::new();
    for (key, until) in members {
        let keep = want
            .get(key)
            .is_some_and(|entry| entry.until == Some(*until));
        let expires = capped.get(key).copied();
        let fresh = match expires {
            Some(exp) => exp.duration_since(now).is_ok_and(|d| d > IPT_REFRESH),
            None => true,
        };
        if keep && fresh {
            continue;
        }
        let still_in_kernel = *until > now && expires.is_none_or(|exp| exp > now);
        if still_in_kernel {
            if let Some(stmt) = ipt_del_stmt(key) {
                deletions.push(stmt);
            }
        }
        next_members.remove(key);
        next_capped.remove(key);
    }

    let mut additions = Vec::new();
    for (key, entry) in &want {
        if next_members.contains_key(key) {
            continue;
        }
        let Some(element) = ipt_element(entry, now) else {
            continue;
        };
        additions.push(element.statement);
        if let Some(until) = entry.until {
            next_members.insert(key.clone(), until);
        }
        if element.capped {
            next_capped.insert(key.clone(), element.expires);
        }
    }

    let mut statements = deletions;
    statements.extend(additions);
    let deny = ipt_deny_text(entries);
    let deny_changed = deny != deny_text;
    let next_deny_text = if deny_changed {
        deny
    } else {
        deny_text.to_owned()
    };
    IptFlushPlan {
        statements,
        members: next_members,
        capped: next_capped,
        deny_text: next_deny_text,
        deny_changed,
    }
}

/// 检查 iptables-save 声明的链，按 mangle、nat 顺序返回缺失的自有链。
pub fn missing_own_chains(
    chains: &HashSet<String>,
    nat_chains: Option<&HashSet<String>>,
) -> Vec<&'static str> {
    let mut missing = Vec::new();
    for chain in IPT_CHAINS {
        if !chains.contains(chain) {
            missing.push(chain);
        }
    }
    if let Some(nat_chains) = nat_chains {
        for chain in IPT_NAT_CHAINS {
            if !nat_chains.contains(chain) {
                missing.push(chain);
            }
        }
    }
    missing
}

/// 跳转规则的插入位置。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JumpInsert {
    First,
    Append,
}

/// 一条需要修复的跳转规则；`delete_count` 为要先删除的同名跳转数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpFix {
    pub table: &'static str,
    pub builtin: String,
    pub own: String,
    pub delete_count: usize,
    pub insert: JumpInsert,
    pub report: bool,
}

/// 让 mangle 表内建链的第一条规则是跳到自有链；已在第一位且只有一条时无需修复。
pub fn plan_jump_fixes(lines: &[IptLine]) -> Vec<JumpFix> {
    let mut fixes = Vec::new();
    for (builtin, own) in IPT_JUMPS {
        let jump = format!("-j {own}");
        let mut count = 0usize;
        let mut first = true;
        let mut seen = false;
        for line in lines {
            if line.chain != builtin {
                continue;
            }
            if line.rule == jump {
                count += 1;
                seen = true;
            } else if !seen {
                first = false;
            }
        }
        if count == 1 && first {
            continue;
        }
        fixes.push(JumpFix {
            table: "mangle",
            builtin: builtin.to_owned(),
            own: own.to_owned(),
            delete_count: count,
            insert: JumpInsert::First,
            report: count > 0,
        });
    }
    fixes
}

/// 确保 nat 表 PREROUTING 中恰好有一条跳到 GATELY_NAT 的规则，缺失或重复时追加到末尾。
pub fn plan_nat_jump_fix(lines: &[IptLine]) -> Option<JumpFix> {
    let (builtin, own) = IPT_NAT_JUMP;
    let jump = format!("-j {own}");
    let count = lines
        .iter()
        .filter(|line| line.chain == builtin && line.rule == jump)
        .count();
    if count == 1 {
        return None;
    }
    Some(JumpFix {
        table: "nat",
        builtin: builtin.to_owned(),
        own: own.to_owned(),
        delete_count: count,
        insert: JumpInsert::Append,
        report: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ScanSettings, TrapSettings};
    use std::time::UNIX_EPOCH;

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_735_689_600)
    }

    fn entry(key: &str, until: Option<SystemTime>) -> Entry {
        Entry {
            key: key.to_owned(),
            until,
            created: now(),
            reason: String::new(),
            source: String::new(),
            count: 1,
        }
    }

    fn contains_all(text: &str, wants: &[&str]) {
        for want in wants {
            assert!(text.contains(want), "文本缺少 {want:?}:\n{text}");
        }
    }

    #[test]
    fn multiport_chunks_matches_go() {
        let list: Vec<PortRange> = (1..=16)
            .map(|port| PortRange {
                lo: port * 10,
                hi: port * 10,
            })
            .chain([PortRange { lo: 1000, hi: 2000 }])
            .collect();
        assert_eq!(
            multiport_chunks(&list),
            [
                "10,20,30,40,50,60,70,80,90,100,110,120,130,140,150",
                "160,1000:2000",
            ]
        );
        let mut list: Vec<PortRange> = (1..=14)
            .map(|port| PortRange { lo: port, hi: port })
            .collect();
        list.push(PortRange { lo: 100, hi: 200 });
        let chunks = multiport_chunks(&list);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[1], "100:200");
        assert!(multiport_chunks(&[]).is_empty());
    }

    #[test]
    fn ipt_rules_and_nat_rules_match_go() {
        let settings = Settings {
            trap: TrapSettings {
                enable: true,
                ports: "23".to_owned(),
                ban_seconds: 600,
            },
            scan: ScanSettings {
                enable: true,
                threshold: 2000,
                ..ScanSettings::default()
            },
            ..Settings::default()
        };
        let allow = [
            Prefix::parse("10.0.0.0/8").unwrap(),
            Prefix::parse("fd00::/8").unwrap(),
        ];
        let deny = [
            Prefix::parse("198.51.100.0/24").unwrap(),
            Prefix::parse("2001:db8::/32").unwrap(),
        ];
        let open = [
            PortRange { lo: 22, hi: 22 },
            PortRange { lo: 8000, hi: 8100 },
        ];
        let trap = [PortRange { lo: 23, hi: 23 }];
        let rp = RedirPorts {
            trap: 40001,
            scan: 40002,
        };

        let r4 = ipt_rules(false, &deny);
        let pre = r4[IPT_PRE].join("\n");
        contains_all(
            &pre,
            &[
                "-A GATELY_PRE -i lo -j RETURN",
                "--ctdir REPLY -j RETURN",
                "--match-set gately_ban4 src -j DROP",
                "-A GATELY_PRE -j GATELY_DENY",
            ],
        );
        assert!(!pre.contains("trap"));
        assert!(!pre.contains("scan"));
        assert_eq!(
            r4[IPT_DENY],
            vec!["-A GATELY_DENY -s 198.51.100.0/24 -j DROP"]
        );
        assert_eq!(
            ipt_rules(true, &deny)[IPT_DENY],
            vec!["-A GATELY_DENY -s 2001:db8::/32 -j DROP"]
        );

        let n4 = ipt_nat_rules(&settings, false, &allow, &open, &trap, rp);
        let nat = n4[IPT_NAT].join("\n");
        contains_all(
            &nat,
            &[
                "-A GATELY_NAT -i lo -j RETURN",
                "! -p tcp -j RETURN",
                "-p tcp ! --syn -j RETURN",
                "-m addrtype ! --dst-type LOCAL -j RETURN",
                "-s 10.0.0.0/8 -j RETURN",
                "-p tcp -m multiport --dports 23 -j REDIRECT --to-ports 40001",
                "-p tcp -j GATELY_SCAN",
            ],
        );
        assert!(!nat.contains("fd00::"));
        assert!(
            nat.find("-s 10.0.0.0/8 -j RETURN") < nat.find("REDIRECT"),
            "白名单放行应在重定向之前"
        );
        let scan = n4[IPT_SCAN].join("\n");
        contains_all(
            &scan,
            &[
                "--dports 22,8000:8100 -j RETURN",
                "-m set --match-set gately_sus4 src -j REDIRECT --to-ports 40002",
                "--hitcount 255 -j GATELY_SUS",
            ],
        );
        let sus = n4[IPT_SUS].join("\n");
        contains_all(
            &sus,
            &[
                "-j SET --add-set gately_sus4 src --exist --timeout 600",
                "-p tcp -j REDIRECT --to-ports 40002",
            ],
        );
        assert!(!format!("{nat}{scan}{sus}").contains("DROP"));

        let n6 = ipt_nat_rules(&settings, true, &allow, &open, &trap, rp);
        assert!(n6[IPT_SCAN]
            .join("\n")
            .contains(&format!("--mask {V6_MASK}")));
        assert!(n6[IPT_NAT].join("\n").contains("-s fd00::/8 -j RETURN"));

        let mut strict = settings.clone();
        strict.scan.ipv6_strict = true;
        let n6 = ipt_nat_rules(&strict, true, &allow, &open, &trap, rp);
        assert_eq!(n6[IPT_SCAN].last().unwrap(), "-A GATELY_SCAN -j GATELY_SUS");
        assert!(!n6[IPT_SCAN].join("\n").contains("recent"));

        let mut disabled = settings;
        disabled.trap.enable = false;
        disabled.scan.enable = false;
        assert!(ipt_nat_rules(&disabled, false, &allow, &open, &trap, rp).is_empty());
        disabled.trap.enable = true;
        assert!(ipt_nat_rules(
            &disabled,
            false,
            &allow,
            &open,
            &trap,
            RedirPorts::default()
        )
        .is_empty());

        let chains = vec![IPT_DENY.to_owned()];
        let text = render_restore("mangle", &chains, &r4);
        assert!(!text.contains(":GATELY_PRE"));
        assert!(text.starts_with("*mangle\n:GATELY_DENY - [0:0]\n"));
        assert!(text.ends_with("COMMIT\n"));
        let nat_chains = [IPT_NAT, IPT_SCAN, IPT_SUS].map(str::to_owned).to_vec();
        let text = render_restore("nat", &nat_chains, &n4);
        assert!(text
            .starts_with("*nat\n:GATELY_NAT - [0:0]\n:GATELY_SCAN - [0:0]\n:GATELY_SUS - [0:0]\n"));
    }

    #[test]
    fn ipt_long_ban_capped() {
        let long = entry(
            "203.0.113.9",
            Some(now() + Duration::from_secs(30 * 24 * 3600)),
        );
        let element = ipt_element(&long, now()).unwrap();
        assert!(element.capped);
        assert_eq!(
            element.statement,
            format!("add gately_ban4 203.0.113.9 timeout {IPT_MAX_TIMEOUT}")
        );
        assert_eq!(
            element.expires,
            now() + Duration::from_secs(IPT_MAX_TIMEOUT)
        );

        let short = entry("203.0.113.10", Some(now() + Duration::from_secs(3600)));
        let element = ipt_element(&short, now()).unwrap();
        assert!(!element.capped);
        assert!(element.statement.contains("timeout 3601"));

        let families = [IptFamily::default()];
        let created = create_sets(&families, false);
        contains_all(
            &created,
            &["create gately_ban4 hash:ip family inet timeout 0 maxelem 65536\n"],
        );
        assert!(ipt_deny_text(&[entry("5.6.7.8", None)]).contains("5.6.7.8"));
        assert_eq!(ipt_del_stmt("1.2.3.4").unwrap(), "del gately_ban4 1.2.3.4");
    }

    #[test]
    fn restore_args_match_go() {
        assert_eq!(IptFamily::default().restore_args(), ["--noflush"]);
        let family = IptFamily {
            wait: true,
            ..IptFamily::default()
        };
        assert_eq!(family.restore_args(), ["-w", "--noflush"]);
    }

    #[test]
    fn parse_save_and_counters_match_go() {
        let save = concat!(
            "*mangle\n",
            ":PREROUTING ACCEPT [0:0]\n",
            ":INPUT ACCEPT [0:0]\n",
            ":GATELY_PRE - [0:0]\n",
            ":GATELY_DENY - [0:0]\n",
            "[1:60] -A PREROUTING -j GATELY_PRE\n",
            "[7:420] -A GATELY_PRE -m set --match-set gately_ban4 src -j DROP\n",
            "[5:300] -A GATELY_PRE -m set --match-set gately_ban6 src -j DROP\n",
            "[3:180] -A GATELY_DENY -s 198.51.100.0/24 -j DROP\n",
            "COMMIT\n",
        );
        let (chains, lines) = parse_save(save);
        assert!(chains.contains(IPT_DENY));
        assert!(chains.contains("PREROUTING"));
        assert!(chains.contains("INPUT"));
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[1].packets, 7);
        assert_eq!(lines[1].rule, "-m set --match-set gately_ban4 src -j DROP");

        let (_, padded) =
            parse_save("[      5:       292] -A GATELY_DENY -s 192.168.18.8/32 -j DROP\n");
        assert_eq!(padded.len(), 1);
        assert_eq!(padded[0].packets, 5);
        assert_eq!(padded[0].chain, IPT_DENY);
        let (_, plain) = parse_save("-A GATELY_DENY -s 203.0.113.9 -j DROP\n");
        assert_eq!(plain[0].packets, 0);

        let (dropped, hits) = ipt_counters(&lines);
        assert_eq!(dropped["ban"], 12);
        assert_eq!(dropped["deny"], 3);
        assert!(hits.is_empty());
    }

    #[test]
    fn plan_ipt_flush_matches_go() {
        let long_until = now() + Duration::from_secs(30 * 24 * 3600);
        let entries = vec![
            entry("1.2.3.4", Some(now() + Duration::from_secs(3600))),
            entry("5.6.7.8", Some(long_until)),
            entry("9.9.9.9", None),
        ];
        let mut members = HashMap::new();
        members.insert("1.2.3.4".to_owned(), now() + Duration::from_secs(3600));
        members.insert(
            "5.6.7.8".to_owned(),
            now() + Duration::from_secs(10 * 24 * 3600),
        );
        members.insert("203.0.113.5".to_owned(), now() + Duration::from_secs(3600));
        let mut capped = HashMap::new();
        capped.insert(
            "5.6.7.8".to_owned(),
            now() + Duration::from_secs(2 * 24 * 3600),
        );

        let plan = plan_ipt_flush(&entries, &members, &capped, "", true, now());
        let text = plan.statements.join("\n");
        let capped_add = format!("add gately_ban4 5.6.7.8 timeout {IPT_MAX_TIMEOUT}");
        contains_all(
            &text,
            &[
                "del gately_ban4 5.6.7.8",
                "del gately_ban4 203.0.113.5",
                &capped_add,
            ],
        );
        assert!(!text.contains("del gately_ban4 1.2.3.4"));
        assert!(text.find("del ").unwrap() < text.find("add ").unwrap());
        assert!(plan.deny_changed);
        assert!(plan.deny_text.contains("9.9.9.9"));
        assert_eq!(plan.members["5.6.7.8"], long_until);
        assert_eq!(
            plan.capped["5.6.7.8"],
            now() + Duration::from_secs(IPT_MAX_TIMEOUT)
        );

        let again = plan_ipt_flush(
            &entries,
            &plan.members,
            &plan.capped,
            &plan.deny_text,
            true,
            now(),
        );
        assert!(again.statements.is_empty());
        assert!(!again.deny_changed);
    }

    #[test]
    fn missing_chains_and_jump_fixes_match_go() {
        let save = concat!(
            "*mangle\n",
            ":PREROUTING ACCEPT [0:0]\n",
            ":GATELY_PRE - [0:0]\n",
            ":GATELY_DENY - [0:0]\n",
            "[0:0] -A PREROUTING -j OTHER\n",
            "[0:0] -A PREROUTING -j GATELY_PRE\n",
            "COMMIT\n",
        );
        let (chains, lines) = parse_save(save);
        assert!(missing_own_chains(&chains, None).is_empty());
        assert_eq!(
            plan_jump_fixes(&lines),
            [JumpFix {
                table: "mangle",
                builtin: "PREROUTING".to_owned(),
                own: IPT_PRE.to_owned(),
                delete_count: 1,
                insert: JumpInsert::First,
                report: true,
            }]
        );

        let nat_chains = HashSet::from([IPT_NAT.to_owned()]);
        assert_eq!(
            missing_own_chains(&chains, Some(&nat_chains)),
            [IPT_SCAN, IPT_SUS]
        );

        let (_, nat_lines) =
            parse_save("*nat\n:PREROUTING ACCEPT [0:0]\n:GATELY_NAT - [0:0]\nCOMMIT\n");
        assert_eq!(
            plan_nat_jump_fix(&nat_lines),
            Some(JumpFix {
                table: "nat",
                builtin: "PREROUTING".to_owned(),
                own: IPT_NAT.to_owned(),
                delete_count: 0,
                insert: JumpInsert::Append,
                report: false,
            })
        );
        let (_, good_nat) = parse_save(
            "*nat\n:PREROUTING ACCEPT [0:0]\n[0:0] -A PREROUTING -j DOCKER\n[0:0] -A PREROUTING -j GATELY_NAT\nCOMMIT\n",
        );
        assert_eq!(plan_nat_jump_fix(&good_nat), None);
    }
}
