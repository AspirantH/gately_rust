//! Go 版 `internal/modules/guard/firewall.go` 中 nftables 规则生成的纯函数。
//!
//! 这里只渲染脚本文本，不执行命令、不读取系统状态；命令执行与状态机留给运行时切片。

use crate::{PortRange, Settings};
use gately_banlist::{is_single, key_for, key_prefix, Entry};
use gately_iplist::Prefix;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::time::SystemTime;

pub const TABLE_NAME: &str = "gately";
pub const V6_MASK: &str = "ffff:ffff:ffff:ffff::";
pub const NFT_SET_SIZE: usize = 65_536;
pub const SUSPECT_SECONDS: u32 = 600;

/// 防火墙不可用的原因代码，与 Go 的前端契约一致。
pub const REASON_DISABLED: &str = "disabled";
pub const REASON_OS: &str = "os";
pub const REASON_MISSING: &str = "missing";
pub const REASON_PERMISSION: &str = "permission";
pub const REASON_ERROR: &str = "error";
pub const REASON_UNSUPPORTED: &str = "unsupported";

pub const BACKEND_NFT: &str = "nftables";
pub const BACKEND_IPT: &str = "iptables";

const ELEMENT_BATCH: usize = 500;

/// 确认握手的两个监听端口；二者都非零时才写重定向规则。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RedirPorts {
    pub trap: u16,
    pub scan: u16,
}

impl RedirPorts {
    pub fn ok(&self) -> bool {
        self.trap > 0 && self.scan > 0
    }
}

impl std::fmt::Display for PortRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.lo == self.hi {
            write!(f, "{}", self.lo)
        } else {
            write!(f, "{}-{}", self.lo, self.hi)
        }
    }
}

/// 去掉被其他网段包含的项，并按地址排序。
pub fn merge_prefixes(input: &[Prefix]) -> Vec<Prefix> {
    let mut list = input.to_vec();
    list.sort_by(|a, b| {
        a.bits()
            .cmp(&b.bits())
            .then_with(|| a.addr().cmp(&b.addr()))
    });
    let mut out: Vec<Prefix> = Vec::new();
    for prefix in list {
        let prefix = prefix.masked();
        let covered = out.iter().any(|other| {
            matches!(
                (other.addr(), prefix.addr()),
                (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
            ) && other.bits() <= prefix.bits()
                && other.contains(prefix.addr())
        });
        if !covered {
            out.push(prefix);
        }
    }
    out.sort_by_key(Prefix::addr);
    out
}

pub fn split_families(list: &[Prefix]) -> (Vec<Prefix>, Vec<Prefix>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for prefix in list {
        if matches!(prefix.addr(), IpAddr::V4(_)) {
            v4.push(*prefix);
        } else {
            v6.push(*prefix);
        }
    }
    (v4, v6)
}

/// 单个地址输出裸地址，网段输出 CIDR，与 Go `netip.Prefix.IsSingleIP` 一致。
pub fn prefix_strings(list: &[Prefix]) -> Vec<String> {
    list.iter()
        .map(|prefix| {
            let max_bits = match prefix.addr() {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix.bits() == max_bits {
                prefix.addr().to_string()
            } else {
                prefix.to_string()
            }
        })
        .collect()
}

/// IPv6 白名单放宽到 /64，避免同网段其他设备触发检测时误封白名单所在网段。
pub fn allow_prefixes(input: &[Prefix]) -> Vec<Prefix> {
    input
        .iter()
        .map(|prefix| {
            if matches!(prefix.addr(), IpAddr::V6(_)) && prefix.bits() > 64 {
                Prefix::from_parts(prefix.addr(), 64).masked()
            } else {
                *prefix
            }
        })
        .collect()
}

/// 白名单（含忽略的内网与本机网段）加上可信来源。
pub fn allow_for(settings: &Settings, local: &[Prefix], trusted: &[Prefix]) -> Vec<Prefix> {
    let mut list = settings.ignore_set(local).prefixes;
    list.extend_from_slice(trusted);
    merge_prefixes(&allow_prefixes(&list))
}

/// 功能自身的封禁时长，`0` 表示沿用默认时长。
pub fn ban_seconds(settings: &Settings, seconds: i32) -> i32 {
    if seconds > 0 {
        seconds
    } else {
        settings.ban_seconds
    }
}

/// 单来源、有期限的封禁写入 ban 集合；永久封禁与网段写入 deny 集合。
/// 返回值依次为元素文本、集合名、解封时间。
pub fn timed_element(entry: &Entry, now: SystemTime) -> Option<(String, &'static str, SystemTime)> {
    if entry.permanent() || !is_single(&entry.key) {
        return None;
    }
    let until = entry.until?;
    let seconds = until.duration_since(now).ok()?.as_secs() + 1;
    let prefix = key_prefix(&entry.key)?;
    let element = format!("{} timeout {}s", prefix.addr(), seconds);
    let set = if matches!(prefix.addr(), IpAddr::V4(_)) {
        "ban4"
    } else {
        "ban6"
    };
    Some((element, set, until))
}

pub fn write_elements(out: &mut String, set: &str, elements: &[String]) {
    for chunk in elements.chunks(ELEMENT_BATCH) {
        let _ = writeln!(
            out,
            "add element inet {} {} {{ {} }}",
            TABLE_NAME,
            set,
            chunk.join(", ")
        );
    }
}

fn write_interval_set(out: &mut String, name: &str, kind: &str, list: &[Prefix]) {
    let _ = writeln!(out, "\tset {name} {{\n\t\ttype {kind}\n\t\tflags interval");
    if !list.is_empty() {
        let _ = writeln!(
            out,
            "\t\telements = {{ {} }}",
            prefix_strings(list).join(", ")
        );
    }
    out.push_str("\t}\n");
}

fn write_port_set(out: &mut String, name: &str, list: &[PortRange]) {
    let _ = writeln!(
        out,
        "\tset {name} {{\n\t\ttype inet_service\n\t\tflags interval"
    );
    if !list.is_empty() {
        let parts: Vec<String> = list.iter().map(ToString::to_string).collect();
        let _ = writeln!(out, "\t\telements = {{ {} }}", parts.join(", "));
    }
    out.push_str("\t}\n");
}

/// 生成重写 deny4 / deny6 的语句。
pub fn deny_script(entries: &[Entry]) -> String {
    let mut prefixes = Vec::new();
    for entry in entries {
        if !entry.permanent() && is_single(&entry.key) {
            continue;
        }
        if let Some(prefix) = key_prefix(&entry.key) {
            prefixes.push(prefix);
        }
    }
    let (v4, v6) = split_families(&merge_prefixes(&prefixes));
    let mut out = String::new();
    let _ = writeln!(
        out,
        "flush set inet {TABLE_NAME} deny4\nflush set inet {TABLE_NAME} deny6"
    );
    write_elements(&mut out, "deny4", &prefix_strings(&v4));
    write_elements(&mut out, "deny6", &prefix_strings(&v6));
    out
}

/// 生成重建整张表的 nft 脚本；`allow` 为诱饵端口与扫描检测的放行网段。
#[allow(clippy::too_many_arguments)]
pub fn build_script_with(
    rp: RedirPorts,
    settings: &Settings,
    allow: &[Prefix],
    entries: &[Entry],
    open: &[PortRange],
    trap: &[PortRange],
    now: SystemTime,
) -> (String, HashMap<String, SystemTime>, String) {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "table inet {0} {{}}\ndelete table inet {0}\ntable inet {0} {{",
        TABLE_NAME
    );
    let _ = writeln!(
        out,
        "\tset ban4 {{\n\t\ttype ipv4_addr\n\t\tsize {NFT_SET_SIZE}\n\t\tflags timeout\n\t}}"
    );
    let _ = writeln!(
        out,
        "\tset ban6 {{\n\t\ttype ipv6_addr\n\t\tsize {NFT_SET_SIZE}\n\t\tflags timeout\n\t}}"
    );
    out.push_str("\tset deny4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}\n");
    out.push_str("\tset deny6 {\n\t\ttype ipv6_addr\n\t\tflags interval\n\t}\n");
    let (allow4, allow6) = split_families(allow);
    write_interval_set(&mut out, "allow4", "ipv4_addr", &allow4);
    write_interval_set(&mut out, "allow6", "ipv6_addr", &allow6);
    write_port_set(&mut out, "open", open);
    write_port_set(&mut out, "trap", trap);
    let _ = writeln!(
        out,
        "\tset meter4 {{\n\t\ttype ipv4_addr\n\t\tsize {}\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}}",
        NFT_SET_SIZE - 1
    );
    let _ = writeln!(
        out,
        "\tset meter6 {{\n\t\ttype ipv6_addr\n\t\tsize {}\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}}",
        NFT_SET_SIZE - 1
    );
    let redir = rp.ok() && (settings.trap.enable || settings.scan.enable);
    if redir && settings.scan.enable {
        let _ = writeln!(
            out,
            "\tset sus4 {{\n\t\ttype ipv4_addr\n\t\tsize {NFT_SET_SIZE}\n\t\tflags dynamic,timeout\n\t\ttimeout {SUSPECT_SECONDS}s\n\t}}"
        );
        let _ = writeln!(
            out,
            "\tset sus6 {{\n\t\ttype ipv6_addr\n\t\tsize {NFT_SET_SIZE}\n\t\tflags dynamic,timeout\n\t\ttimeout {SUSPECT_SECONDS}s\n\t}}"
        );
    }

    out.push_str("\tchain pre {\n\t\ttype filter hook prerouting priority -190; policy accept;\n");
    out.push_str("\t\tiif \"lo\" accept\n");
    out.push_str("\t\tct direction reply accept\n");
    out.push_str("\t\tip saddr @ban4 counter drop comment \"ban\"\n");
    let _ = writeln!(
        out,
        "\t\tip6 saddr & {V6_MASK} @ban6 counter drop comment \"ban\""
    );
    out.push_str("\t\tip saddr @deny4 counter drop comment \"deny\"\n");
    out.push_str("\t\tip6 saddr @deny6 counter drop comment \"deny\"\n");
    out.push_str("\t}\n");

    if redir {
        out.push_str(
            "\tchain redir {\n\t\ttype nat hook prerouting priority -90; policy accept;\n",
        );
        out.push_str("\t\tiif \"lo\" accept\n");
        out.push_str("\t\tmeta l4proto != tcp accept\n");
        out.push_str("\t\ttcp flags & (fin|syn|rst|ack) != syn accept\n");
        out.push_str("\t\tfib daddr type != local accept\n");
        out.push_str("\t\tip saddr @allow4 accept\n\t\tip6 saddr @allow6 accept\n");
        if settings.trap.enable {
            let _ = writeln!(out, "\t\ttcp dport @trap redirect to :{}", rp.trap);
        }
        if settings.scan.enable {
            let threshold = settings.scan.threshold;
            out.push_str("\t\ttcp dport @open accept\n");
            let _ = writeln!(
                out,
                "\t\tip saddr @sus4 tcp dport != @open redirect to :{}",
                rp.scan
            );
            let _ = writeln!(
                out,
                "\t\tip6 saddr & {V6_MASK} @sus6 tcp dport != @open redirect to :{}",
                rp.scan
            );
            let _ = writeln!(
                out,
                "\t\tmeta nfproto ipv4 tcp dport != @open add @meter4 {{ ip saddr limit rate over {threshold}/minute burst {threshold} packets }} add @sus4 {{ ip saddr }} redirect to :{}",
                rp.scan
            );
            if settings.scan.ipv6_strict {
                let _ = writeln!(
                    out,
                    "\t\tmeta nfproto ipv6 tcp dport != @open add @sus6 {{ ip6 saddr & {V6_MASK} }} redirect to :{}",
                    rp.scan
                );
            } else {
                let _ = writeln!(
                    out,
                    "\t\tmeta nfproto ipv6 tcp dport != @open add @meter6 {{ ip6 saddr & {V6_MASK} limit rate over {threshold}/minute burst {threshold} packets }} add @sus6 {{ ip6 saddr & {V6_MASK} }} redirect to :{}",
                    rp.scan
                );
            }
        }
        out.push_str("\t}\n");
    }
    out.push_str("}\n");

    let mut members = HashMap::new();
    let mut ban4 = Vec::new();
    let mut ban6 = Vec::new();
    for entry in entries {
        let Some((element, set, until)) = timed_element(entry, now) else {
            continue;
        };
        if (set == "ban4" && ban4.len() >= NFT_SET_SIZE)
            || (set == "ban6" && ban6.len() >= NFT_SET_SIZE)
        {
            continue;
        }
        members.insert(entry.key.clone(), until);
        if set == "ban4" {
            ban4.push(element);
        } else {
            ban6.push(element);
        }
    }
    write_elements(&mut out, "ban4", &ban4);
    write_elements(&mut out, "ban6", &ban6);
    let deny = deny_script(entries);
    out.push_str(&deny);
    (out, members, deny)
}

/// 用模块设置与本机网段生成完整脚本，可信来源为空。
pub fn build_script(
    settings: &Settings,
    local: &[Prefix],
    entries: &[Entry],
    open: &[PortRange],
    trap: &[PortRange],
    rp: RedirPorts,
    now: SystemTime,
) -> (String, HashMap<String, SystemTime>, String) {
    build_script_with(
        rp,
        settings,
        &allow_for(settings, local, &[]),
        entries,
        open,
        trap,
        now,
    )
}

/// 从 ban 集合删除单个来源的语句。
pub fn delete_stmt(key: &str) -> Option<String> {
    let prefix = key_prefix(key)?;
    let set = if matches!(prefix.addr(), IpAddr::V4(_)) {
        "ban4"
    } else {
        "ban6"
    };
    Some(format!(
        "delete element inet {} {} {{ {} }}",
        TABLE_NAME,
        set,
        prefix.addr()
    ))
}

/// 按规则注释或封禁类别汇总的数据包数；键与 Go 的 `map[string]uint64` 一致。
pub type Counts = HashMap<String, u64>;

/// 防火墙同步状态；JSON 序列化在运行时切片接入，时间统一使用 `SystemTime`。
#[derive(Debug, Clone, Default)]
pub struct FirewallStatus {
    pub enabled: bool,
    pub active: bool,
    pub reason: String,
    pub error: String,
    pub version: String,
    pub backend: String,
    pub dropped: Counts,
    pub hits: Counts,
    pub redirect: bool,
    pub open_ports: usize,
    pub trap_ports: String,
    pub trap_skipped: Vec<u16>,
    pub checked_at: Option<SystemTime>,
}

pub fn clone_counts(counts: &Counts) -> Counts {
    counts.clone()
}

/// 两组计数逐项相加，保留两组中都出现的键。
pub fn add_counts(a: &Counts, b: &Counts) -> Counts {
    let mut out = clone_counts(a);
    for (key, value) in b {
        let entry = out.entry(key.clone()).or_insert(0);
        *entry = (*entry).wrapping_add(*value);
    }
    out
}

/// `nft -j list table` 输出中用到的字段；其他对象按未知字段忽略。
#[derive(Debug, Clone, Default, Deserialize)]
pub struct NftDoc {
    #[serde(default)]
    pub nftables: Vec<NftItem>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NftSet {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub elem: Vec<Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NftItem {
    #[serde(default)]
    pub set: Option<NftSet>,
    #[serde(default)]
    pub rule: Option<NftRule>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NftRule {
    #[serde(default)]
    pub comment: String,
    #[serde(default)]
    pub expr: Vec<Value>,
}

impl NftDoc {
    pub fn parse(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    /// 汇总带注释规则的计数：注释以 `-hit` 结尾的是触发次数，其余是丢弃的数据包数。
    pub fn counters(&self) -> (Counts, Counts) {
        let mut dropped = Counts::new();
        let mut hits = Counts::new();
        for item in &self.nftables {
            let Some(rule) = &item.rule else {
                continue;
            };
            if rule.comment.is_empty() {
                continue;
            }
            let Some(packets) = rule_counter(&rule.expr) else {
                continue;
            };
            if let Some(name) = rule.comment.strip_suffix("-hit") {
                let entry = hits.entry(name.to_owned()).or_insert(0);
                *entry = (*entry).wrapping_add(packets);
            } else {
                let entry = dropped.entry(rule.comment.clone()).or_insert(0);
                *entry = (*entry).wrapping_add(packets);
            }
        }
        (dropped, hits)
    }
}

pub fn parse_nft_counters(text: &str) -> Result<(Counts, Counts), serde_json::Error> {
    Ok(NftDoc::parse(text)?.counters())
}

/// 返回规则表达式中第一个计数器的包数；计数器存在但没有 `packets` 时按零计。
pub fn rule_counter(expr: &[Value]) -> Option<u64> {
    for item in expr {
        let Some(counter) = item.get("counter") else {
            continue;
        };
        if !counter.is_object() {
            continue;
        }
        let packets = match counter.get("packets") {
            None | Some(Value::Null) => 0,
            Some(Value::Number(number)) => match number.as_u64() {
                Some(value) => value,
                None => continue,
            },
            Some(_) => continue,
        };
        return Some(packets);
    }
    None
}

/// 把命令错误归为不可用原因；只读取错误消息，便于后续注入命令执行器。
pub fn classify(message: &str) -> &'static str {
    if message.contains("Operation not permitted") || message.contains("Permission denied") {
        REASON_PERMISSION
    } else {
        REASON_ERROR
    }
}

/// 判断基础查询的错误是否表示内核没有 nf_tables。
pub fn kernel_unsupported(message: &str) -> bool {
    let low = message.to_ascii_lowercase();
    [
        "invalid argument",
        "protocol not supported",
        "address family not supported",
        "operation not supported",
    ]
    .iter()
    .any(|needle| low.contains(needle))
}

/// nftables 封禁表对账的结果；`statements` 已按删除优先排序，可直接交给命令执行层。
#[derive(Debug, Clone, Default)]
pub struct NftFlushPlan {
    pub statements: Vec<String>,
    pub members: HashMap<String, SystemTime>,
    pub deny_text: String,
}

/// 把封禁表与已写入的 ban4 / ban6 对账；`members` 与 `deny_text` 是上一次写入后的状态。
pub fn plan_nft_flush(
    entries: &[Entry],
    members: &HashMap<String, SystemTime>,
    deny_text: &str,
    now: SystemTime,
) -> NftFlushPlan {
    let mut want = HashMap::new();
    for entry in entries {
        if timed_element(entry, now).is_some() {
            want.insert(entry.key.clone(), entry.clone());
        }
    }

    let mut next_members = members.clone();
    let mut statements = Vec::new();
    for (key, until) in members {
        let keep = want
            .get(key)
            .is_some_and(|entry| entry.until == Some(*until));
        if keep {
            continue;
        }
        if *until > now {
            if let Some(stmt) = delete_stmt(key) {
                statements.push(stmt);
            }
        }
        next_members.remove(key);
    }

    let mut v4 = 0usize;
    let mut v6 = 0usize;
    for key in next_members.keys() {
        match key_prefix(key).map(|prefix| prefix.addr()) {
            Some(IpAddr::V4(_)) => v4 += 1,
            _ => v6 += 1,
        }
    }
    for (key, entry) in &want {
        if next_members.contains_key(key) {
            continue;
        }
        let Some((element, set, _)) = timed_element(entry, now) else {
            continue;
        };
        if (set == "ban4" && v4 >= NFT_SET_SIZE) || (set == "ban6" && v6 >= NFT_SET_SIZE) {
            continue;
        }
        if set == "ban4" {
            v4 += 1;
        } else {
            v6 += 1;
        }
        statements.push(format!(
            "add element inet {TABLE_NAME} {set} {{ {element} }}"
        ));
        if let Some(until) = entry.until {
            next_members.insert(key.clone(), until);
        }
    }

    let deny = deny_script(entries);
    let deny_text = if deny == deny_text {
        deny_text.to_owned()
    } else {
        statements.push(deny.trim().to_owned());
        deny
    };
    statements.sort_by(|a, b| {
        let a_delete = a.starts_with("delete ");
        let b_delete = b.starts_with("delete ");
        b_delete.cmp(&a_delete)
    });
    NftFlushPlan {
        statements,
        members: next_members,
        deny_text,
    }
}

/// 各来源最近命中的目的端口，去重且升序；键与封禁表一致（IPv4 地址或 IPv6 /64）。
#[derive(Debug, Clone, Default)]
pub struct PortHits {
    hits: HashMap<String, Vec<u16>>,
}

impl PortHits {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, addr: IpAddr, port: u16) {
        let ports = self.hits.entry(key_for(addr)).or_default();
        match ports.binary_search(&port) {
            Ok(_) => {}
            Err(index) => ports.insert(index, port),
        }
    }

    pub fn get(&self, key: &str) -> Option<&[u16]> {
        self.hits.get(key).map(Vec::as_slice)
    }

    pub fn is_empty(&self) -> bool {
        self.hits.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &[u16])> {
        self.hits
            .iter()
            .map(|(key, ports)| (key.as_str(), ports.as_slice()))
    }

    pub fn into_inner(self) -> HashMap<String, Vec<u16>> {
        self.hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ScanSettings, TrapSettings};
    use std::net::Ipv4Addr;
    use std::time::{Duration, UNIX_EPOCH};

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
            assert!(text.contains(want), "脚本缺少 {want:?}:\n{text}");
        }
    }

    #[test]
    fn build_script_matches_go_golden() {
        let settings = Settings {
            ignore_list: vec!["203.0.113.0/24".to_owned()],
            trap: TrapSettings {
                enable: true,
                ports: "23,5900-5901".to_owned(),
                ban_seconds: 7200,
            },
            scan: ScanSettings {
                enable: true,
                threshold: 20,
                ..ScanSettings::default()
            },
            ..Settings::default()
        };
        let entries = vec![
            entry("1.2.3.4", Some(now() + Duration::from_secs(3600))),
            entry("2001:db8:1:2::/64", Some(now() + Duration::from_secs(1800))),
            entry("5.6.7.8", None),
            entry("10.20.0.0/16", Some(now() + Duration::from_secs(3600))),
            entry("10.20.30.0/24", Some(now() + Duration::from_secs(3600))),
        ];
        let rp = RedirPorts {
            trap: 40001,
            scan: 40002,
        };
        let (script, members, deny) = build_script(
            &settings,
            &[],
            &entries,
            &[PortRange { lo: 22, hi: 22 }, PortRange { lo: 443, hi: 443 }],
            &[
                PortRange { lo: 23, hi: 23 },
                PortRange { lo: 5900, hi: 5901 },
            ],
            rp,
            now(),
        );
        contains_all(
            &script,
            &[
                "table inet gately {}\ndelete table inet gately\n",
                "add element inet gately ban4 { 1.2.3.4 timeout 3601s }",
                "add element inet gately ban6 { 2001:db8:1:2:: timeout 1801s }",
                "add element inet gately deny4 { 5.6.7.8, 10.20.0.0/16 }",
                "elements = { 22, 443 }",
                "elements = { 23, 5900-5901 }",
                "203.0.113.0/24",
                "ip6 saddr & ffff:ffff:ffff:ffff:: @ban6 counter drop",
                "prerouting priority -190; policy accept;\n\t\tiif \"lo\" accept\n\t\tct direction reply accept",
                "set ban4 {\n\t\ttype ipv4_addr\n\t\tsize 65536\n",
                "set sus4 {\n\t\ttype ipv4_addr\n\t\tsize 65536\n\t\tflags dynamic,timeout\n\t\ttimeout 600s\n",
                "type nat hook prerouting priority -90; policy accept;",
                "tcp flags & (fin|syn|rst|ack) != syn accept\n\t\tfib daddr type != local accept\n\t\tip saddr @allow4 accept\n\t\tip6 saddr @allow6 accept\n",
                "tcp dport @trap redirect to :40001\n",
                "tcp dport @open accept\n",
                "ip saddr @sus4 tcp dport != @open redirect to :40002\n",
                "add @meter4 { ip saddr limit rate over 20/minute burst 20 packets } add @sus4 { ip saddr } redirect to :40002\n",
                "add @meter6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 20/minute burst 20 packets } add @sus6 { ip6 saddr & ffff:ffff:ffff:ffff:: } redirect to :40002\n",
            ],
        );
        for bad in [
            "@trap4",
            "@scan4",
            "@scan6",
            "hook input",
            "trap-hit",
            "scan-hit",
        ] {
            assert!(!script.contains(bad), "脚本不应包含 {bad:?}:\n{script}");
        }
        assert_eq!(members.len(), 2);
        assert!(deny.contains("flush set inet gately deny4"));

        let mut disabled = settings.clone();
        disabled.trap.enable = false;
        disabled.scan.enable = false;
        let (script, _, _) = build_script(&disabled, &[], &[], &[], &[], rp, now());
        assert!(!script.contains("hook prerouting priority -90"));
        assert!(!script.contains("set sus4"));

        let (script, _, _) =
            build_script(&settings, &[], &[], &[], &[], RedirPorts::default(), now());
        assert!(!script.contains("redirect"));

        let mut trap_only = settings;
        trap_only.scan.enable = false;
        let (script, _, _) = build_script(
            &trap_only,
            &[],
            &[],
            &[],
            &[PortRange { lo: 23, hi: 23 }],
            rp,
            now(),
        );
        assert!(script.contains("tcp dport @trap redirect to :40001"));
        assert!(!script.contains("@sus4"));
        assert!(!script.contains("@open accept"));
    }

    #[test]
    fn build_script_ban_set_capacity() {
        let entries: Vec<Entry> = (0..NFT_SET_SIZE + 10)
            .map(|index| {
                let addr = Ipv4Addr::new(10, (index >> 16) as u8, (index >> 8) as u8, index as u8);
                entry(&addr.to_string(), Some(now() + Duration::from_secs(3600)))
            })
            .collect();
        let (_, members, _) = build_script(
            &Settings::default(),
            &[],
            &entries,
            &[],
            &[],
            RedirPorts::default(),
            now(),
        );
        assert_eq!(members.len(), NFT_SET_SIZE);
        assert!(members.contains_key(&entries[0].key));
    }

    #[test]
    fn build_script_ipv6_strict() {
        let settings = Settings {
            scan: ScanSettings {
                enable: true,
                threshold: 20,
                ipv6_strict: true,
                ban_seconds: 7200,
                ..ScanSettings::default()
            },
            ..Settings::default()
        };
        let rp = RedirPorts {
            trap: 40001,
            scan: 40002,
        };
        let open = [PortRange { lo: 443, hi: 443 }];
        let (script, _, _) = build_script(&settings, &[], &[], &open, &[], rp, now());
        let strict = "meta nfproto ipv6 tcp dport != @open add @sus6 { ip6 saddr & ffff:ffff:ffff:ffff:: } redirect to :40002";
        contains_all(
            &script,
            &[
                strict,
                "add @meter4 { ip saddr limit rate over 20/minute burst 20 packets } add @sus4 { ip saddr } redirect to :40002",
            ],
        );
        assert!(!script.contains("add @meter6 {"));
        assert!(
            script.find("ip6 saddr @allow6 accept") < script.find(strict),
            "白名单放行必须在严格规则之前"
        );

        let mut relaxed = settings.clone();
        relaxed.scan.ipv6_strict = false;
        let (script, _, _) = build_script(&relaxed, &[], &[], &open, &[], rp, now());
        assert!(script
            .contains("add @meter6 { ip6 saddr & ffff:ffff:ffff:ffff:: limit rate over 20/minute"));
        assert!(!script.contains(strict));

        let mut off = settings;
        off.scan = ScanSettings {
            ipv6_strict: true,
            ..ScanSettings::default()
        };
        off.trap.enable = false;
        let (script, _, _) = build_script(&off, &[], &[], &[], &[], rp, now());
        assert!(!script.contains("@sus6"));
        assert!(!script.contains("redirect"));
    }

    #[test]
    fn build_script_trusted() {
        let settings = Settings {
            ignore_private: false,
            scan: ScanSettings {
                enable: true,
                threshold: 20,
                ..ScanSettings::default()
            },
            ..Settings::default()
        };
        let trusted = [
            Prefix::parse("14.19.55.154/32").unwrap(),
            Prefix::parse("2001:db8:1:2::9/128").unwrap(),
        ];
        let allow = allow_for(&settings, &[], &trusted);
        let (script, _, _) = build_script_with(
            RedirPorts {
                trap: 40001,
                scan: 40002,
            },
            &settings,
            &allow,
            &[],
            &[PortRange { lo: 443, hi: 443 }],
            &[],
            now(),
        );
        contains_all(
            &script,
            &[
                "elements = { 14.19.55.154 }",
                "elements = { 2001:db8:1:2::/64 }",
                "ip saddr @allow4 accept",
            ],
        );
    }

    #[test]
    fn prefix_helpers_match_go_ordering() {
        let prefixes = [
            Prefix::parse("10.20.30.0/24").unwrap(),
            Prefix::parse("10.20.0.0/16").unwrap(),
            Prefix::parse("10.20.0.0/16").unwrap(),
            Prefix::parse("2001:db8::/32").unwrap(),
        ];
        let merged = merge_prefixes(&prefixes);
        assert_eq!(prefix_strings(&merged), ["10.20.0.0/16", "2001:db8::/32"]);
        let widened = allow_prefixes(&[Prefix::parse("2001:db8:1:2::9/128").unwrap()]);
        assert_eq!(prefix_strings(&widened), ["2001:db8:1:2::/64"]);
        assert_eq!(
            delete_stmt("1.2.3.4").unwrap(),
            "delete element inet gately ban4 { 1.2.3.4 }"
        );
        assert_eq!(ban_seconds(&Settings::default(), 0), 3600);
    }

    #[test]
    fn nft_counters_match_go() {
        let doc = NftDoc::parse(
            r#"{"nftables":[
                {"set":{"name":"ban4","elem":[]}},
                {"rule":{"comment":"ban","expr":[{"counter":{"packets":15}},{"drop":null}]}},
                {"rule":{"comment":"deny","expr":[{"counter":{"packets":4}}]}},
                {"rule":{"comment":"trap-hit","expr":[{"counter":{"packets":3}}]}},
                {"rule":{"comment":"no-counter","expr":[{"drop":null}]}}
            ]}"#,
        )
        .unwrap();
        assert_eq!(doc.nftables[0].set.as_ref().unwrap().name, "ban4");
        let (dropped, hits) = doc.counters();
        assert_eq!(dropped["ban"], 15);
        assert_eq!(dropped["deny"], 4);
        assert_eq!(hits["trap"], 3);
        assert!(!dropped.contains_key("no-counter"));
        assert!(!hits.contains_key("trap-hit"));

        let (dropped, hits) = parse_nft_counters(
            r#"{"nftables":[
                {"rule":{"comment":"ban","expr":[{"counter":{"packets":5}}]}},
                {"rule":{"comment":"ban","expr":[{"counter":{"packets":6}}]}}
            ]}"#,
        )
        .unwrap();
        assert_eq!(dropped["ban"], 11);
        assert!(hits.is_empty());

        assert_eq!(rule_counter(&[serde_json::json!({"counter": {}})]), Some(0));
        assert_eq!(
            rule_counter(&[
                serde_json::json!({"counter": null}),
                serde_json::json!({"counter": {"packets": 9}}),
            ]),
            Some(9)
        );
        assert_eq!(
            rule_counter(&[serde_json::json!({"counter": {"packets": "bad"}})]),
            None
        );
        assert_eq!(rule_counter(&[]), None);
    }

    #[test]
    fn count_helpers_merge_like_go() {
        let a = Counts::from([("ban".to_owned(), 10), ("deny".to_owned(), 2)]);
        let b = Counts::from([("ban".to_owned(), 5), ("scan".to_owned(), 1)]);
        let merged = add_counts(&a, &b);
        assert_eq!(merged["ban"], 15);
        assert_eq!(merged["deny"], 2);
        assert_eq!(merged["scan"], 1);
        assert_eq!(clone_counts(&merged), merged);
    }

    #[test]
    fn port_hits_dedupe_and_sort_by_banlist_key() {
        let mut hits = PortHits::new();
        let addr: IpAddr = "203.0.113.9".parse().unwrap();
        hits.add(addr, 443);
        hits.add(addr, 22);
        hits.add(addr, 443);
        hits.add(addr, 80);
        assert_eq!(hits.get("203.0.113.9"), Some(&[22, 80, 443][..]));

        let v6: IpAddr = "2001:db8:1:2::9".parse().unwrap();
        hits.add(v6, 443);
        hits.add("2001:db8:1:2::a".parse().unwrap(), 443);
        let key = key_for(v6);
        assert_eq!(hits.get(&key), Some(&[443][..]));
        assert_eq!(hits.iter().count(), 2);
        assert!(!hits.is_empty());
        assert_eq!(hits.into_inner().len(), 2);
    }

    #[test]
    fn classify_and_kernel_unsupported_match_go() {
        assert_eq!(classify("nft: Operation not permitted"), REASON_PERMISSION);
        assert_eq!(classify("Permission denied"), REASON_PERMISSION);
        assert_eq!(classify("bad script"), REASON_ERROR);
        assert!(kernel_unsupported("nft: Invalid argument"));
        assert!(kernel_unsupported(
            "EPROTONOSUPPORT: protocol not supported"
        ));
        assert!(kernel_unsupported(
            "Address family not supported by protocol"
        ));
        assert!(kernel_unsupported("Operation not supported"));
        assert!(!kernel_unsupported("Permission denied"));
    }

    #[test]
    fn plan_nft_flush_matches_go() {
        let entries = vec![
            entry("1.2.3.4", Some(now() + Duration::from_secs(3600))),
            entry("5.6.7.8", Some(now() + Duration::from_secs(7200))),
            entry("9.9.9.9", None),
            entry("10.0.0.0/24", Some(now() + Duration::from_secs(3600))),
        ];
        let mut members = HashMap::new();
        members.insert("1.2.3.4".to_owned(), now() + Duration::from_secs(3600));
        members.insert("5.6.7.8".to_owned(), now() + Duration::from_secs(3600));
        members.insert("203.0.113.5".to_owned(), now() + Duration::from_secs(3600));
        members.insert("203.0.113.6".to_owned(), now() - Duration::from_secs(1));

        let plan = plan_nft_flush(&entries, &members, "", now());
        let text = plan.statements.join("\n");
        contains_all(
            &text,
            &[
                "delete element inet gately ban4 { 5.6.7.8 }",
                "delete element inet gately ban4 { 203.0.113.5 }",
                "add element inet gately ban4 { 5.6.7.8 timeout 7201s }",
                "flush set inet gately deny4",
                "add element inet gately deny4 { 9.9.9.9, 10.0.0.0/24 }",
            ],
        );
        assert!(!text.contains("203.0.113.6"));
        assert!(text.find("delete ").unwrap() < text.find("add element").unwrap());
        assert_eq!(plan.members["1.2.3.4"], now() + Duration::from_secs(3600));
        assert_eq!(plan.members["5.6.7.8"], now() + Duration::from_secs(7200));
        assert!(!plan.members.contains_key("203.0.113.5"));
        assert!(!plan.deny_text.is_empty());

        let again = plan_nft_flush(&entries, &plan.members, &plan.deny_text, now());
        assert!(again.statements.is_empty());
    }
}
