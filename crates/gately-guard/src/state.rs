//! Go 版 `firewall` 状态机的可手动驱动切片。
//!
//! 端口、白名单与确认握手端口由调用方显式传入；命令通过 `CommandRunner` 注入。
//! 轮询由调用方逐次驱动，握手监听、用户态诱饵与模块路由留待后续切片。

use crate::firewall::{
    add_counts, allow_prefixes, build_script_with, classify, clone_counts, merge_prefixes,
    parse_nft_counters, plan_nft_flush, prefix_strings, split_families, write_elements, Counts,
    FirewallStatus, PortHits, RedirPorts, BACKEND_IPT, BACKEND_NFT, REASON_DISABLED, REASON_ERROR,
    REASON_MISSING, REASON_UNSUPPORTED, TABLE_NAME,
};
use crate::iptables::{
    ipt_deny_prefixes, ipt_deny_text, plan_ipt_flush, IptPlan, IPT_MISSING, IPT_REFRESH,
};
use crate::runtime::{
    find_ipt, find_nft, probe_kernel, CommandLookup, CommandRunner, IptBackend, IptMembers,
    RunError, SystemLookup,
};
use crate::{merge_port_ranges, parse_port_ranges, PortRange, Settings};
use gately_banlist::{key_for, Entry, Store, SOURCE_SCAN, SOURCE_TRAP};
use gately_iplist::{unmap, Prefix};
use gately_trustsrc::Source;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const STRICT_GRACE: Duration = Duration::from_secs(15);
/// 端口停止监听后仍视为开放的时间，与 Go 的 `portGrace` 一致。
pub const PORT_GRACE: Duration = Duration::from_secs(600);
/// 写入失败后的哨兵值；与任何实际来源文本都不同，保证下次轮询重试。
pub const TRUST_RETRY: &str = "\x00retry";
const PROC_NET_FILES: [&str; 2] = ["/proc/net/tcp", "/proc/net/tcp6"];
const TCP_LISTEN: &str = "0A";
const TCP_ESTABLISHED: &str = "01";
/// 防火墙状态轮询周期。
pub const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// 启动后尽快刷新端口的延迟。
pub const EARLY_POLL_DELAY: Duration = Duration::from_secs(3);
/// 每六个周期尝试重写一次未生效的规则。
pub const RETRY_EVERY: u64 = 6;
/// 模块端口登记的合并延迟。
pub const OPEN_REFRESH_DELAY: Duration = Duration::from_millis(300);
/// 两次封禁写入之间的最短间隔。
pub const MIN_FLUSH_GAP: Duration = Duration::from_millis(250);
/// 扫描计数的滑动窗口。
pub const SCAN_WINDOW: Duration = Duration::from_secs(60);
/// 同时计数的可疑来源上限。
pub const SCAN_TRACK_MAX: usize = 16_384;
/// 握手命中写入封禁表前的合并时间。
pub const HS_BATCH_DELAY: Duration = Duration::from_secs(1);
/// 每个扫描来源记录的目的端口上限。
pub const MAX_SCAN_PORTS: usize = 64;

/// 一次应用所需的全部外部输入；`registered` 与 `ports_ready` 对应 Go 的 `openports`。
#[derive(Debug, Clone)]
pub struct FirewallInput {
    pub settings: Settings,
    pub entries: Vec<Entry>,
    pub allow: Vec<Prefix>,
    pub open: Vec<PortRange>,
    pub trap: Vec<PortRange>,
    pub redir: RedirPorts,
    pub skipped: Vec<u16>,
    pub registered: Vec<PortRange>,
    pub ports_ready: bool,
    pub now: SystemTime,
}

/// 单次轮询的输入；`listening` 为 `None` 时从 `/proc/net/tcp{,6}` 读取。
#[derive(Debug, Clone)]
pub struct PollInput {
    pub now: SystemTime,
    pub listening: Option<HashSet<u16>>,
    /// 本轮可信来源快照；调用方通常传入 `gately_trustsrc::all()`。
    pub trusted: Vec<Source>,
    /// 已建立连接对端；`None` 时从 `/proc/net/tcp{,6}` 读取。
    pub established: Option<HashMap<u16, HashSet<IpAddr>>>,
}

impl Default for PollInput {
    fn default() -> Self {
        Self {
            now: UNIX_EPOCH,
            listening: None,
            trusted: Vec::new(),
            established: None,
        }
    }
}

/// 单次轮询产生且需要上层继续处理的状态变化。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PollResult {
    pub checked: bool,
    pub reapplied: bool,
    pub ports_ok: bool,
    pub trust_ok: bool,
    pub kernel_trap_changed: bool,
}

/// 一次手动循环驱动的输入事件；时间由调用方注入。
#[derive(Debug, Clone, Copy)]
pub struct LoopInput {
    pub now: SystemTime,
    /// 对应 `openports.Notify()`。
    pub ports_changed: bool,
    /// 对应 `trustsrc.Notify()`。
    pub trust_changed: bool,
    /// 封禁表变化带来的写入请求。
    pub kick: bool,
}

impl Default for LoopInput {
    fn default() -> Self {
        Self {
            now: UNIX_EPOCH,
            ports_changed: false,
            trust_changed: false,
            kick: false,
        }
    }
}

/// 本轮应执行的动作；与 Go `firewall.loop` 的 select 分支一一对应。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoopActions {
    pub poll: bool,
    pub retry: bool,
    pub flush: bool,
    pub refresh_ports: bool,
    pub refresh_trust: bool,
    /// 对应 Go 的 `onPorts` 回调，交给上层处理用户态诱饵等附属状态。
    pub ports_changed: bool,
}

/// Go `firewall.loop` 的手动驱动版本；不启动线程，定时器按注入时间推进。
#[derive(Debug, Clone)]
pub struct LoopScheduler {
    early_at: Option<SystemTime>,
    next_tick: SystemTime,
    tick: u64,
    open_at: Option<SystemTime>,
    flush_at: Option<SystemTime>,
    last_flush: Option<SystemTime>,
}

impl LoopScheduler {
    pub fn new(start: SystemTime) -> Self {
        Self {
            early_at: Some(start + EARLY_POLL_DELAY),
            next_tick: start + POLL_INTERVAL,
            tick: 0,
            open_at: None,
            flush_at: None,
            last_flush: None,
        }
    }

    /// 推进到 `input.now`，合并本轮事件并返回需要执行的动作。
    pub fn advance(&mut self, input: LoopInput) -> LoopActions {
        let mut actions = LoopActions::default();
        let now = input.now;

        if input.trust_changed {
            actions.refresh_trust = true;
        }
        if input.ports_changed && self.open_at.is_none() {
            self.open_at = Some(now + OPEN_REFRESH_DELAY);
        }
        if input.kick {
            let wait = match self.last_flush {
                Some(last) => MIN_FLUSH_GAP
                    .checked_sub(now.duration_since(last).unwrap_or_default())
                    .unwrap_or_default(),
                None => Duration::ZERO,
            };
            if wait.is_zero() {
                actions.flush = true;
                self.last_flush = Some(now);
            } else if self.flush_at.is_none() {
                self.flush_at = Some(now + wait);
            }
        }

        if self.early_at.is_some_and(|at| now >= at) {
            self.early_at = None;
            actions.poll = true;
        }
        if self.open_at.is_some_and(|at| now >= at) {
            self.open_at = None;
            actions.refresh_ports = true;
            actions.ports_changed = true;
        }
        if self.flush_at.is_some_and(|at| now >= at) {
            self.flush_at = None;
            actions.flush = true;
            self.last_flush = Some(now);
        }
        if now >= self.next_tick {
            self.tick += 1;
            if self.tick.is_multiple_of(RETRY_EVERY) {
                actions.retry = true;
            }
            actions.flush = true;
            actions.poll = true;
            actions.ports_changed = true;
            self.last_flush = Some(now);
            self.next_tick = now + POLL_INTERVAL;
        }
        actions
    }
}

/// 已完成握手的连接类别，与 Go 的 `hsTrap` / `hsScan` 一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeKind {
    Trap,
    Scan,
}

impl HandshakeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trap => "trap",
            Self::Scan => "scan",
        }
    }
}

/// 一次握手的处置结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeOutcome {
    Ignored,
    Counted,
    Banned,
}

/// 一个可疑来源在当前窗口内的扫描计数。
#[derive(Debug, Clone)]
struct ScanCount {
    start: SystemTime,
    count: i32,
    ports: Vec<u16>,
}

/// 一批待导入封禁表的握手命中。
#[derive(Debug, Clone)]
pub struct BanBatch {
    pub source: &'static str,
    pub addrs: Vec<IpAddr>,
    pub ports: PortHits,
}

/// 封禁原因中最多列出的端口数，与 Go 的 `portBanReasonMaxPorts` 一致。
pub const PORT_REASON_MAX_PORTS: usize = 8;

/// 生成诱饵端口与扫描检测的封禁原因，与 Go 的 `portBanReason` 逐字一致。
pub fn port_ban_reason(source: &str, ports: &[u16]) -> String {
    let shown = &ports[..ports.len().min(PORT_REASON_MAX_PORTS)];
    let list = shown
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    if source == SOURCE_SCAN {
        return match ports.len() {
            0 => "端口扫描".to_owned(),
            len if len > shown.len() => format!("端口扫描（端口 {list} 等 {len} 个）"),
            _ => format!("端口扫描（端口 {list}）"),
        };
    }
    if ports.is_empty() {
        "连接诱饵端口".to_owned()
    } else {
        format!("连接诱饵端口 {list}")
    }
}

/// 把一个握手批次写入封禁表，返回真正新增的条目；重复或白名单地址由 `Store::ban` 过滤。
pub fn import_ban_batch(store: &Store, settings: &Settings, batch: &BanBatch) -> Vec<Entry> {
    let seconds = if batch.source == SOURCE_SCAN {
        settings.scan.ban_seconds
    } else {
        settings.trap.ban_seconds
    };
    let mut added = Vec::new();
    for addr in &batch.addrs {
        let key = key_for(*addr);
        let ports = batch.ports.get(&key).unwrap_or_default();
        let reason = port_ban_reason(batch.source, ports);
        let options = settings.ban_options(seconds, reason, batch.source);
        if let Ok((entry, true)) = store.ban(&key, options) {
            added.push(entry);
        }
    }
    added
}

/// `portSets` 的计算结果。
#[derive(Debug, Clone, Default)]
pub struct PortSets {
    pub open: Vec<PortRange>,
    pub trap: Vec<PortRange>,
    pub skipped: Vec<u16>,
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

/// 从范围中去掉集合里的端口，返回剩余范围与实际去掉的端口。
pub fn subtract_ports(list: &[PortRange], remove: &HashSet<u16>) -> (Vec<PortRange>, Vec<u16>) {
    subtract_ports_func(list, |port| remove.contains(&port))
}

/// 从范围中去掉判定为真的端口，返回剩余范围与实际去掉的端口。
pub fn subtract_ports_func<F>(list: &[PortRange], mut remove: F) -> (Vec<PortRange>, Vec<u16>)
where
    F: FnMut(u16) -> bool,
{
    let mut rest = Vec::new();
    let mut removed = Vec::new();
    for range in list {
        let mut start = u32::from(range.lo);
        let hi = u32::from(range.hi);
        let mut port = start;
        while port <= hi {
            if remove(port as u16) {
                removed.push(port as u16);
                if port > start {
                    rest.push(PortRange {
                        lo: start as u16,
                        hi: (port - 1) as u16,
                    });
                }
                start = port + 1;
            }
            port += 1;
        }
        if start <= hi {
            rest.push(PortRange {
                lo: start as u16,
                hi: hi as u16,
            });
        }
    }
    (rest, removed)
}

/// 解析一段 `/proc/net/tcp` 或 `/proc/net/tcp6` 文本，收集非回环地址上的监听端口。
pub fn parse_proc_net(text: &str, ports: &mut HashSet<u16>) {
    for (index, line) in text.lines().enumerate() {
        if index == 0 {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[3] != TCP_LISTEN {
            continue;
        }
        let Some((addr, port_hex)) = fields[1].split_once(':') else {
            continue;
        };
        if is_loopback_hex(addr) {
            continue;
        }
        if let Ok(port) = u16::from_str_radix(port_hex, 16) {
            if port > 0 {
                ports.insert(port);
            }
        }
    }
}

/// 判断 `/proc/net/tcp{,6}` 中的十六进制地址是否为回环地址。
pub fn is_loopback_hex(addr: &str) -> bool {
    match addr.len() {
        8 => addr.to_ascii_uppercase().ends_with("7F"),
        32 => {
            let upper = addr.to_ascii_uppercase();
            if upper.starts_with("0000000000000000FFFF0000") {
                upper.ends_with("7F")
            } else {
                upper == "00000000000000000000000001000000"
            }
        }
        _ => false,
    }
}

/// 读取当前网络命名空间中的监听端口；任一文件可读即成功。
pub fn listening_ports() -> Result<HashSet<u16>, String> {
    let mut ports = HashSet::new();
    let mut found = false;
    for name in PROC_NET_FILES {
        let Ok(text) = fs::read_to_string(name) else {
            continue;
        };
        found = true;
        parse_proc_net(&text, &mut ports);
    }
    if found {
        Ok(ports)
    } else {
        Err("无法读取 /proc/net/tcp".to_owned())
    }
}

/// 计算开放端口与生效诱饵端口；`extra` 对应 Go 的 `openports.All()`。
pub fn port_sets(
    settings: &Settings,
    listening: &HashSet<u16>,
    extra: &[PortRange],
    ready: bool,
) -> PortSets {
    let mut open: Vec<PortRange> = listening
        .iter()
        .copied()
        .map(|port| PortRange { lo: port, hi: port })
        .collect();
    if let Ok(excluded) = parse_port_ranges(&settings.scan.exclude_ports) {
        open.extend(excluded);
    }
    open.extend_from_slice(extra);
    let open = merge_port_ranges(open);

    let traps = parse_port_ranges(&settings.trap.ports).unwrap_or_default();
    let (_, skipped) = subtract_ports(&traps, listening);
    let trap = subtract_ports_func(&traps, |port| {
        listening.contains(&port)
            || extra
                .iter()
                .any(|range| range.lo <= port && port <= range.hi)
    })
    .0;
    PortSets {
        open,
        trap: if ready { trap } else { Vec::new() },
        skipped,
    }
}

/// 一次可信来源登记的标识；期限变化视为新的登记，与 Go 的 `trustKey` 一致。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrustKey {
    pub addr: IpAddr,
    pub port: i32,
    pub until: SystemTime,
}

fn trust_key(source: &Source) -> TrustKey {
    TrustKey {
        addr: source
            .addr
            .map(unmap)
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        port: source.port,
        until: source.until,
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(pair, 16).ok()
        })
        .collect()
}

fn normalize_proc_addr(raw: &mut [u8]) {
    for word in raw.as_chunks_mut::<4>().0 {
        let value = u32::from_be_bytes(*word);
        let value = if cfg!(target_endian = "little") {
            value.swap_bytes()
        } else {
            value
        };
        *word = value.to_be_bytes();
    }
}

/// 解析 `/proc/net/tcp{,6}` 中的十六进制远端地址并还原为网络字节序。
pub fn parse_proc_addr(text: &str) -> Option<IpAddr> {
    let mut raw = decode_hex(text)?;
    if raw.len() != 4 && raw.len() != 16 {
        return None;
    }
    normalize_proc_addr(&mut raw);
    let addr = match raw.len() {
        4 => IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3])),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    Some(unmap(addr))
}

/// 解析已建立连接：本机端口在 `ports` 中时，记录远端地址。
pub fn parse_established(
    text: &str,
    ports: &HashSet<u16>,
    out: &mut HashMap<u16, HashSet<IpAddr>>,
) {
    for (index, line) in text.lines().enumerate() {
        if index == 0 {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[3] != TCP_ESTABLISHED {
            continue;
        }
        let Some((_, local_port)) = fields[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(local_port, 16) else {
            continue;
        };
        if !ports.contains(&port) {
            continue;
        }
        let Some((remote, _)) = fields[2].split_once(':') else {
            continue;
        };
        let Some(addr) = parse_proc_addr(remote) else {
            continue;
        };
        out.entry(port).or_default().insert(addr);
    }
}

fn established_peers(ports: &HashSet<u16>) -> Result<HashMap<u16, HashSet<IpAddr>>, String> {
    let mut out = HashMap::new();
    let mut found = false;
    for name in PROC_NET_FILES {
        let Ok(text) = fs::read_to_string(name) else {
            continue;
        };
        found = true;
        parse_established(&text, ports, &mut out);
    }
    if found {
        Ok(out)
    } else {
        Err("无法读取 /proc/net/tcp".to_owned())
    }
}

/// 计算当前有效的可信来源与永久失效的登记。
pub fn effective_trusted(
    list: &[Source],
    now: SystemTime,
    lapsed: &HashMap<TrustKey, bool>,
    peers: &HashMap<u16, HashSet<IpAddr>>,
    peers_ok: bool,
) -> (Vec<Prefix>, HashMap<TrustKey, bool>) {
    if list.is_empty() {
        return (Vec::new(), HashMap::new());
    }
    let mut ports = HashSet::new();
    for source in list {
        let key = trust_key(source);
        let expired = now.duration_since(source.until).is_ok();
        if source.port > 0
            && source.port <= i32::from(u16::MAX)
            && expired
            && !lapsed.get(&key).copied().unwrap_or(false)
        {
            ports.insert(source.port as u16);
        }
    }

    let mut out = Vec::new();
    let mut next = HashMap::new();
    for source in list {
        let Some(addr) = source.addr else {
            continue;
        };
        let addr = unmap(addr);
        if now.duration_since(source.until).is_err() {
            out.push(Prefix::from_addr(addr));
            continue;
        }
        if source.port <= 0 {
            continue;
        }
        let key = trust_key(source);
        if lapsed.get(&key).copied().unwrap_or(false) {
            next.insert(key, true);
            continue;
        }
        let connected = source.port <= i32::from(u16::MAX)
            && peers
                .get(&(source.port as u16))
                .is_some_and(|addrs| addrs.contains(&addr));
        if connected {
            out.push(Prefix::from_addr(addr));
        } else if peers_ok {
            next.insert(key, true);
        }
    }
    if next.is_empty() {
        next = HashMap::new();
    }
    (merge_prefixes(&out), next)
}

/// 判断地址是否落在任一网段中；与 Go 的 `prefixesContain` 一致。
pub fn prefixes_contain(list: &[Prefix], addr: IpAddr) -> bool {
    let addr = unmap(addr);
    list.iter().any(|prefix| prefix.contains(addr))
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
    resync: bool,
    config: Option<FirewallInput>,
    own: HashSet<u16>,
    seen: HashMap<u16, SystemTime>,
    trusted: Vec<Prefix>,
    trust_text: String,
    trust_lapsed: HashMap<TrustKey, bool>,
    scans: HashMap<String, ScanCount>,
    pending: HashMap<&'static str, Vec<IpAddr>>,
    pending_ports: PortHits,
    pending_due: Option<SystemTime>,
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
            resync: false,
            config: None,
            own: HashSet::new(),
            seen: HashMap::new(),
            trusted: Vec::new(),
            trust_text: String::new(),
            trust_lapsed: HashMap::new(),
            scans: HashMap::new(),
            pending: HashMap::new(),
            pending_ports: PortHits::new(),
            pending_due: None,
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

    /// 设置 Gately 自己监听的端口，计算监听集合时排除这些端口。
    pub fn set_own_ports(&mut self, ports: &[u16]) {
        self.own = ports.iter().copied().collect();
    }

    /// 更新模块端口登记是否已完成；未完成时不启用诱饵端口。
    pub fn set_ports_ready(&mut self, ready: bool) {
        if let Some(config) = self.config.as_mut() {
            config.ports_ready = ready;
        }
    }

    /// 更新模块登记的端口范围。
    pub fn set_registered_ports(&mut self, ranges: &[PortRange]) {
        if let Some(config) = self.config.as_mut() {
            config.registered = ranges.to_vec();
        }
    }

    fn listening_locked(
        &mut self,
        now: SystemTime,
        supplied: Option<HashSet<u16>>,
    ) -> Result<HashSet<u16>, String> {
        let mut listening = match supplied {
            Some(ports) => ports,
            None => listening_ports()?,
        };
        listening.retain(|port| !self.own.contains(port));
        if self.redir.trap > 0 {
            listening.remove(&self.redir.trap);
        }
        if self.redir.scan > 0 {
            listening.remove(&self.redir.scan);
        }
        for port in &listening {
            self.seen.insert(*port, now);
        }
        let expired: Vec<u16> = self
            .seen
            .iter()
            .filter_map(|(port, at)| {
                (now.duration_since(*at).unwrap_or_default() > PORT_GRACE).then_some(*port)
            })
            .collect();
        for port in expired {
            self.seen.remove(&port);
        }
        Ok(self.seen.keys().copied().collect())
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
        self.config = Some(input.clone());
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
        self.resync = false;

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

    fn update_config_ports(&mut self, now: SystemTime, sets: &PortSets) {
        if let Some(config) = self.config.as_mut() {
            config.now = now;
            config.open = sets.open.clone();
            config.trap = sets.trap.clone();
            config.skipped = sets.skipped.clone();
        }
    }

    /// 按当前监听端口刷新开放端口与诱饵端口；集合未变化时返回 true 且不写规则。
    fn refresh_ports(&mut self, now: SystemTime, supplied: Option<HashSet<u16>>) -> bool {
        let Ok(listening) = self.listening_locked(now, supplied) else {
            return false;
        };
        let Some(config) = self.config.clone() else {
            return false;
        };
        let sets = port_sets(
            &config.settings,
            &listening,
            &config.registered,
            config.ports_ready,
        );
        let open_text = format_ports(&sets.open);
        let trap_text = format_ports(&sets.trap);
        self.status.open_ports = count_ports(&sets.open);
        self.status.trap_ports = trap_text.clone();
        self.status.trap_skipped = sets.skipped.clone();
        if open_text == format_ports(&self.open) && trap_text == format_ports(&self.trap) {
            self.update_config_ports(now, &sets);
            return true;
        }

        let write = if let Some(backend) = self.ipt.clone() {
            if self.redir_ok {
                let plan = IptPlan {
                    allow: config.allow.clone(),
                    open: sets.open.clone(),
                    trap: sets.trap.clone(),
                    redir: config.redir,
                    ..IptPlan::default()
                };
                backend.restore_nat(&*self.runner, &self.effective_settings(), &plan)
            } else {
                Ok(())
            }
        } else if let Some(nft) = self.nft.clone() {
            let mut text =
                format!("flush set inet {TABLE_NAME} open\nflush set inet {TABLE_NAME} trap\n");
            if !sets.open.is_empty() {
                let _ = writeln!(
                    text,
                    "add element inet {TABLE_NAME} open {{ {} }}",
                    open_text.replace(',', ", ")
                );
            }
            if !sets.trap.is_empty() {
                let _ = writeln!(
                    text,
                    "add element inet {TABLE_NAME} trap {{ {} }}",
                    trap_text.replace(',', ", ")
                );
            }
            self.runner.run(&text, &nft, &["-f", "-"]).map(|_| ())
        } else {
            Ok(())
        };
        if write.is_err() {
            return false;
        }

        self.open = sets.open.clone();
        self.trap = sets.trap.clone();
        self.update_config_ports(now, &sets);
        true
    }

    fn combined_allow(&self) -> Vec<Prefix> {
        let mut allow = self
            .config
            .as_ref()
            .map(|config| config.allow.clone())
            .unwrap_or_default();
        allow.extend_from_slice(&self.trusted);
        merge_prefixes(&allow_prefixes(&allow))
    }

    fn rewrite_allow(&mut self, allow: &[Prefix]) -> bool {
        if !self.status.active {
            return true;
        }
        if let Some(backend) = self.ipt.clone() {
            if !self.redir_ok {
                return true;
            }
            let plan = IptPlan {
                allow: allow.to_vec(),
                open: self.open.clone(),
                trap: self.trap.clone(),
                redir: self.redir,
                ..IptPlan::default()
            };
            if backend
                .restore_nat(&*self.runner, &self.effective_settings(), &plan)
                .is_ok()
            {
                return true;
            }
            self.resync = true;
            return false;
        }
        let Some(nft) = self.nft.clone() else {
            return true;
        };
        let (allow4, allow6) = split_families(allow);
        let mut script =
            format!("flush set inet {TABLE_NAME} allow4\nflush set inet {TABLE_NAME} allow6\n");
        write_elements(&mut script, "allow4", &prefix_strings(&allow4));
        write_elements(&mut script, "allow6", &prefix_strings(&allow6));
        self.runner.run(&script, &nft, &["-f", "-"]).is_ok()
    }

    fn refresh_trust(&mut self, poll: &PollInput) -> bool {
        let mut ports = HashSet::new();
        for source in &poll.trusted {
            let expired = poll.now.duration_since(source.until).is_ok();
            if source.port > 0
                && source.port <= i32::from(u16::MAX)
                && expired
                && !self
                    .trust_lapsed
                    .get(&trust_key(source))
                    .copied()
                    .unwrap_or(false)
            {
                ports.insert(source.port as u16);
            }
        }
        let (peers, peers_ok) = if ports.is_empty() {
            (HashMap::new(), false)
        } else if let Some(established) = &poll.established {
            (established.clone(), true)
        } else {
            match established_peers(&ports) {
                Ok(peers) => (peers, true),
                Err(_) => (HashMap::new(), false),
            }
        };
        let (trusted, lapsed) = effective_trusted(
            &poll.trusted,
            poll.now,
            &self.trust_lapsed,
            &peers,
            peers_ok,
        );
        self.trust_lapsed = lapsed;
        let text = prefix_strings(&trusted).join(",");
        if text == self.trust_text {
            return true;
        }
        self.trusted = trusted;
        self.trust_text = text;
        let allow = self.combined_allow();
        if !self.rewrite_allow(&allow) {
            self.trust_text = TRUST_RETRY.to_owned();
            return false;
        }
        true
    }

    fn reapply(&mut self, now: SystemTime, supplied: Option<HashSet<u16>>) {
        let Some(mut config) = self.config.clone() else {
            return;
        };
        let listening = self
            .listening_locked(now, supplied)
            .unwrap_or_else(|_| HashSet::new());
        let sets = port_sets(
            &config.settings,
            &listening,
            &config.registered,
            config.ports_ready,
        );
        config.open = sets.open;
        config.trap = sets.trap;
        config.skipped = sets.skipped;
        config.now = now;
        config.allow = self.combined_allow();
        self.apply_inner(&config, false);
    }

    /// 仅在写入失败或 nft 缺失时重试；内核不支持、权限不足与非 Linux 不重试。
    pub fn retry_once(&mut self, now: SystemTime, listening: Option<HashSet<u16>>) -> bool {
        if self.status.active
            || !self.status.enabled
            || (self.status.reason != REASON_ERROR && self.status.reason != REASON_MISSING)
        {
            return false;
        }
        self.reapply(now, listening);
        self.status.active
    }

    fn strict_due(&self, now: SystemTime, ports_ok: bool) -> bool {
        ports_ok
            && !self.strict_ready
            && self.config.as_ref().is_some_and(|config| {
                config.settings.scan.enable && config.settings.scan.ipv6_strict
            })
            && self
                .strict_at
                .is_some_and(|at| now.duration_since(at).is_ok())
    }

    fn with_trap_change(&self, mut result: PollResult, before: bool) -> PollResult {
        result.kernel_trap_changed = before != self.kernel_trap();
        result
    }

    fn poll_ipt_once(&mut self, poll: &PollInput, result: &mut PollResult) {
        let Some(backend) = self.ipt.clone() else {
            return;
        };
        match backend.check(&*self.runner, self.redir_ok) {
            Ok((dropped, hits, _fixed)) => {
                if self.resync {
                    self.resync = false;
                    self.status.active = false;
                    self.reapply(poll.now, poll.listening.clone());
                    result.reapplied = true;
                    return;
                }
                self.status.error.clear();
                self.status.dropped = add_counts(&self.base_dropped, &dropped);
                self.status.hits = add_counts(&self.base_hits, &hits);
                self.status.checked_at = Some(poll.now);
                result.checked = true;
                if self.capped.values().any(|expires| {
                    expires.duration_since(poll.now).unwrap_or_default() <= IPT_REFRESH
                }) {
                    self.dirty = true;
                }
            }
            Err(err) if err.message == IPT_MISSING => {
                self.resync = false;
                self.status.active = false;
                self.reapply(poll.now, poll.listening.clone());
                result.reapplied = true;
            }
            Err(err) => {
                self.status.error = err.message;
            }
        }
    }

    /// 手动驱动一次轮询：读取计数、确认规则、刷新端口并处理严格模式到期。
    pub fn poll_once(&mut self, poll: &PollInput) -> PollResult {
        let mut result = PollResult::default();
        if !self.status.active {
            return result;
        }
        let before = self.kernel_trap();
        if self.ipt.is_some() {
            self.poll_ipt_once(poll, &mut result);
        } else {
            let nft = self.nft.clone().unwrap_or_else(|| "nft".to_owned());
            match self
                .runner
                .run("", &nft, &["-j", "list", "table", "inet", TABLE_NAME])
            {
                Ok(out) => match parse_nft_counters(&out) {
                    Ok((dropped, hits)) => {
                        self.status.error.clear();
                        self.status.dropped = add_counts(&self.base_dropped, &dropped);
                        self.status.hits = add_counts(&self.base_hits, &hits);
                        self.status.checked_at = Some(poll.now);
                        result.checked = true;
                    }
                    Err(err) => {
                        self.status.error = format!("无法解析 nft 的 JSON 输出: {err}");
                        return self.with_trap_change(result, before);
                    }
                },
                Err(err) if err.message.contains("No such file") => {
                    self.status.active = false;
                    self.reapply(poll.now, poll.listening.clone());
                    result.reapplied = true;
                    return self.with_trap_change(result, before);
                }
                Err(err) => {
                    self.status.error = err.message;
                    return self.with_trap_change(result, before);
                }
            }
        }

        let ports_ok = self.refresh_ports(poll.now, poll.listening.clone());
        result.ports_ok = ports_ok;
        result.trust_ok = self.refresh_trust(poll);
        if self.strict_due(poll.now, ports_ok) {
            self.strict_ready = true;
            self.reapply(poll.now, poll.listening.clone());
            result.reapplied = true;
        }
        self.with_trap_change(result, before)
    }

    fn count_hit(&mut self, kind: &str) {
        *self.base_hits.entry(kind.to_owned()).or_insert(0) += 1;
        *self.status.hits.entry(kind.to_owned()).or_insert(0) += 1;
    }

    fn queue_ban(&mut self, source: &'static str, addr: IpAddr, ports: &[u16], now: SystemTime) {
        let addrs = self.pending.entry(source).or_default();
        if !addrs.contains(&addr) {
            addrs.push(addr);
        }
        for port in ports {
            if *port > 0 {
                self.pending_ports.add(addr, *port);
            }
        }
        if self.pending_due.is_none() {
            self.pending_due = Some(now + HS_BATCH_DELAY);
        }
    }

    /// 处理一个完成握手的重定向连接；调用方负责在真实监听中完成握手并读取原目的端口。
    pub fn on_handshake(
        &mut self,
        kind: HandshakeKind,
        addr: IpAddr,
        port: u16,
        now: SystemTime,
    ) -> HandshakeOutcome {
        let addr = unmap(addr);
        if !self.status.active
            || !self.redir_ok
            || addr.is_loopback()
            || addr.is_unspecified()
            || prefixes_contain(&allow_prefixes(&self.combined_allow()), addr)
        {
            return HandshakeOutcome::Ignored;
        }
        let settings = self.effective_settings();
        match kind {
            HandshakeKind::Trap => {
                if !settings.trap.enable {
                    return HandshakeOutcome::Ignored;
                }
                self.count_hit(kind.as_str());
                self.queue_ban(SOURCE_TRAP, addr, &[port], now);
            }
            HandshakeKind::Scan => {
                if !settings.scan.enable {
                    return HandshakeOutcome::Ignored;
                }
                self.count_hit(kind.as_str());
                let need = if addr.is_ipv6() && settings.scan.ipv6_strict {
                    1
                } else {
                    settings.scan.threshold + 1
                };
                let key = key_for(addr);
                let expired = self.scans.get(&key).is_some_and(|count| {
                    now.duration_since(count.start).unwrap_or_default() >= SCAN_WINDOW
                });
                if expired || !self.scans.contains_key(&key) {
                    if !expired && self.scans.len() >= SCAN_TRACK_MAX {
                        self.scans.retain(|_, count| {
                            now.duration_since(count.start).unwrap_or_default() < SCAN_WINDOW
                        });
                        if self.scans.len() >= SCAN_TRACK_MAX {
                            return HandshakeOutcome::Counted;
                        }
                    }
                    self.scans.insert(
                        key.clone(),
                        ScanCount {
                            start: now,
                            count: 0,
                            ports: Vec::new(),
                        },
                    );
                }
                let count = self
                    .scans
                    .get_mut(&key)
                    .expect("the scan counter was just inserted");
                count.count += 1;
                if port > 0 && !count.ports.contains(&port) && count.ports.len() < MAX_SCAN_PORTS {
                    count.ports.push(port);
                }
                if count.count >= need {
                    let count = self.scans.remove(&key).expect("scan counter exists");
                    self.queue_ban(SOURCE_SCAN, addr, &count.ports, now);
                    return HandshakeOutcome::Banned;
                }
                return HandshakeOutcome::Counted;
            }
        }
        HandshakeOutcome::Banned
    }

    /// 取走已经到期的握手封禁批次；未到 1 秒合并时间时返回空列表。
    pub fn flush_pending(&mut self, now: SystemTime) -> Vec<BanBatch> {
        if self.pending_due.is_some_and(|due| now < due) {
            return Vec::new();
        }
        self.pending_due = None;
        let mut batches = Vec::new();
        for source in [SOURCE_TRAP, SOURCE_SCAN] {
            if let Some(addrs) = self.pending.remove(source) {
                if !addrs.is_empty() {
                    batches.push(BanBatch {
                        source,
                        addrs,
                        ports: self.pending_ports.clone(),
                    });
                }
            }
        }
        self.pending_ports = PortHits::new();
        batches
    }

    /// 推进循环调度器并执行本轮动作；`ports_changed` 由调用方决定是否通知用户态诱饵。
    pub fn drive_loop(
        &mut self,
        scheduler: &mut LoopScheduler,
        input: LoopInput,
        poll: &PollInput,
        entries: &[Entry],
    ) -> LoopActions {
        let actions = scheduler.advance(input);
        if actions.retry {
            self.retry_once(poll.now, poll.listening.clone());
        }
        if actions.flush {
            let _ = self.flush(entries, poll.now);
        }
        if actions.refresh_ports {
            self.refresh_ports(poll.now, poll.listening.clone());
        }
        if actions.refresh_trust {
            self.refresh_trust(poll);
        }
        if actions.poll {
            self.poll_once(poll);
        }
        actions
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
            if let Err(err) = backend.apply_ipset(&*self.runner, &plan.statements) {
                self.resync = true;
                return Err(err);
            }
            self.members = plan.members;
            self.capped = plan.capped;
            if plan.deny_changed {
                let deny = ipt_deny_prefixes(entries);
                let backend = self.ipt.clone().unwrap();
                let runner = Arc::clone(&self.runner);
                if let Err(err) = self.rewrite_chains(&[crate::iptables::IPT_DENY], || {
                    backend.write_deny(&*runner, &deny)
                }) {
                    self.resync = true;
                    return Err(err);
                }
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
        nft_json: Arc<Mutex<String>>,
        list_error: Arc<Mutex<Option<String>>>,
        allow_error: Arc<Mutex<Option<String>>>,
        save_text: Arc<Mutex<String>>,
    }

    impl FakeRunner {
        fn new(fail_nat: bool) -> Self {
            Self {
                calls: Arc::new(Mutex::new(Vec::new())),
                fail_nat,
                nft_json: Arc::new(Mutex::new(r#"{"nftables":[]}"#.to_owned())),
                list_error: Arc::new(Mutex::new(None)),
                allow_error: Arc::new(Mutex::new(None)),
                save_text: Arc::new(Mutex::new(String::new())),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        fn set_nft_json(&self, text: impl Into<String>) {
            *self.nft_json.lock().unwrap() = text.into();
        }

        fn set_list_error(&self, message: impl Into<String>) {
            *self.list_error.lock().unwrap() = Some(message.into());
        }

        fn set_allow_error(&self, message: impl Into<String>) {
            *self.allow_error.lock().unwrap() = Some(message.into());
        }

        fn clear_allow_error(&self) {
            *self.allow_error.lock().unwrap() = None;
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
                if let Some(message) = self.list_error.lock().unwrap().clone() {
                    return Err(RunError::new(message));
                }
                return Ok(self.nft_json.lock().unwrap().clone());
            }
            if stdin.contains("flush set inet gately allow4") {
                if let Some(message) = self.allow_error.lock().unwrap().clone() {
                    return Err(RunError::new(message));
                }
            }
            if bin.ends_with("save") && args.contains(&"-t") {
                return Ok(self.save_text.lock().unwrap().clone());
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
            registered: Vec::new(),
            ports_ready: true,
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

    #[test]
    fn parse_proc_net_matches_go_filtering() {
        let text = concat!(
            "sl  local_address                         remote_address                        st\n",
            "  0: 00000000:0016 00000000:0000 0A 00000000:00000000\n",
            "  1: 0512A8C0:1F90 00000000:0000 0A 00000000:00000000\n",
            "  2: 0100007F:0CEA 00000000:0000 0A 00000000:00000000\n",
            "  3: 00000000000000000000000001000000:1538 00000000000000000000000000000000:0000 0A 0\n",
            "  4: 0000000000000000FFFF00000100007F:1F91 00000000000000000000000000000000:0000 0A 0\n",
            "  5: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 0\n",
            "  6: 00000000:1F92 00000000:0000 01 00000000:00000000\n",
        );
        let mut ports = HashSet::new();
        parse_proc_net(text, &mut ports);
        assert_eq!(ports, HashSet::from([22, 443, 8080]));
    }

    #[test]
    fn port_sets_exclude_listening_and_registered_ports() {
        let mut config = settings();
        config.trap.ports = "11000-11020".to_owned();
        config.scan.exclude_ports = "80".to_owned();
        let listening = HashSet::from([11005]);
        let extra = vec![
            PortRange {
                lo: 11010,
                hi: 11010,
            },
            PortRange {
                lo: 11015,
                hi: 11017,
            },
        ];

        let sets = port_sets(&config, &listening, &extra, true);
        assert_eq!(format_ports(&sets.open), "80,11005,11010,11015-11017");
        assert_eq!(
            format_ports(&sets.trap),
            "11000-11004,11006-11009,11011-11014,11018-11020"
        );
        assert_eq!(sets.skipped, vec![11005]);

        let not_ready = port_sets(&config, &listening, &extra, false);
        assert!(not_ready.trap.is_empty());
        assert_eq!(not_ready.skipped, vec![11005]);
    }

    #[test]
    fn poll_once_reads_counts_and_rewrites_changed_ports() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let counters = concat!(
            r#"{"nftables":[{"rule":{"comment":"ban","expr":[{"counter":{"packets":7}}]}},"#,
            r#"{"rule":{"comment":"trap-hit","expr":[{"counter":{"packets":3}}]}}]}"#,
        );
        let runner = FakeRunner::new(false);
        let mut firewall = Firewall::with_nft(Arc::new(runner.clone()), "nft");
        firewall.apply(&input(now, Vec::new()));
        runner.set_nft_json(counters);

        let at = now + Duration::from_secs(1);
        let result = firewall.poll_once(&PollInput {
            now: at,
            listening: Some(HashSet::from([443])),
            ..PollInput::default()
        });
        assert_eq!(
            result,
            PollResult {
                checked: true,
                reapplied: false,
                ports_ok: true,
                trust_ok: true,
                kernel_trap_changed: false,
            }
        );

        let status = firewall.snapshot();
        assert_eq!(status.dropped["ban"], 7);
        assert_eq!(status.hits["trap"], 3);
        assert_eq!(status.checked_at, Some(at));
        assert_eq!(status.open_ports, 1);
        assert_eq!(status.trap_ports, "23");
        assert!(runner
            .calls()
            .iter()
            .any(|call| call.contains("add element inet gately open { 443 }")));
    }

    #[test]
    fn poll_once_reapplies_when_nft_table_was_removed() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let runner = FakeRunner::new(false);
        let mut firewall = Firewall::with_nft(Arc::new(runner.clone()), "nft");
        firewall.apply(&input(now, Vec::new()));
        runner.set_list_error("No such file or directory");

        let result = firewall.poll_once(&PollInput {
            now: now + Duration::from_secs(1),
            listening: Some(HashSet::from([443])),
            ..PollInput::default()
        });
        assert!(result.reapplied);
        assert!(firewall.active());
        let calls = runner.calls();
        let writes: Vec<&String> = calls
            .iter()
            .filter(|call| call.contains("nft -f - :: table inet gately"))
            .collect();
        assert!(writes.len() >= 2);
        assert!(writes[writes.len() - 1].contains("443"));
    }

    #[test]
    fn poll_once_enables_ipv6_strict_after_grace() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let runner = FakeRunner::new(false);
        let mut firewall = Firewall::with_nft(Arc::new(runner.clone()), "nft");
        let mut config = input(now, Vec::new());
        config.settings.scan.ipv6_strict = true;
        firewall.apply(&config);
        runner.set_nft_json(r#"{"nftables":[]}"#);

        let early = firewall.poll_once(&PollInput {
            now: now + Duration::from_secs(10),
            listening: Some(HashSet::from([443])),
            ..PollInput::default()
        });
        assert!(!early.reapplied);
        let late = firewall.poll_once(&PollInput {
            now: now + Duration::from_secs(16),
            listening: Some(HashSet::from([443])),
            ..PollInput::default()
        });
        assert!(late.reapplied);
        let calls = runner.calls();
        let last_write = calls
            .iter()
            .rfind(|call| call.contains("nft -f - :: table inet gately"))
            .unwrap();
        assert!(last_write.contains("add @sus6"));
    }

    #[test]
    fn retry_once_only_retries_recoverable_reasons() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let runner = FakeRunner::new(false);
        let mut firewall = Firewall::with_nft(Arc::new(runner.clone()), "nft");
        firewall.apply(&input(now, Vec::new()));

        firewall.status.active = false;
        firewall.status.reason = REASON_UNSUPPORTED.to_owned();
        assert!(!firewall.retry_once(now, Some(HashSet::from([443]))));
        assert!(!firewall.active());

        firewall.status.reason = REASON_ERROR.to_owned();
        assert!(firewall.retry_once(now, Some(HashSet::from([443]))));
        assert!(firewall.active());
        assert!(runner
            .calls()
            .iter()
            .any(|call| call.contains("elements = { 443 }")));
    }

    #[test]
    fn poll_once_reapplies_when_iptables_chains_were_removed() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let runner = FakeRunner::new(false);
        let backend = IptBackend {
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
        };
        let mut firewall = Firewall::with_ipt(Arc::new(runner.clone()), backend);
        firewall.apply(&input(now, Vec::new()));

        let result = firewall.poll_once(&PollInput {
            now: now + Duration::from_secs(1),
            listening: Some(HashSet::from([443])),
            ..PollInput::default()
        });
        assert!(result.reapplied);
        assert!(firewall.active());
        assert_eq!(firewall.snapshot().backend, BACKEND_IPT);
        assert!(runner
            .calls()
            .iter()
            .any(|call| call.contains("iptables-restore") && call.contains("443")));
    }

    fn source(addr: &str, port: i32, until: SystemTime) -> Source {
        Source::new(addr.parse().unwrap(), port, until)
    }

    #[test]
    fn parse_established_handles_proc_endianness() {
        let text = concat!(
            "sl  local_address                         remote_address                        st\n",
            "  0: 00000000:1F40 0100007F:0016 01 00000000:00000000\n",
            "  1: 00000000:1F40 0512A8C0:1F91 01 00000000:00000000\n",
            "  2: 00000000000000000000000000000000:1F40 0000000000000000FFFF00000100007F:01BB 01 0\n",
            "  3: 00000000:1F40 0512A8C0:1F92 0A 00000000:00000000\n",
        );
        let mut out = HashMap::new();
        parse_established(text, &HashSet::from([8000]), &mut out);
        assert_eq!(
            out[&8000],
            HashSet::from([
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "192.168.18.5".parse::<IpAddr>().unwrap(),
            ])
        );
    }

    #[test]
    fn effective_trusted_lapses_only_when_peers_were_readable() {
        let now = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let expired = now - Duration::from_secs(1);
        let future = now + Duration::from_secs(3600);
        let list = vec![
            source("1.2.3.4", 7000, expired),
            source("5.6.7.8", 7001, expired),
            source("9.9.9.9", 0, future),
            Source::default(),
        ];
        let mut peers = HashMap::new();
        peers.insert(7000, HashSet::from(["1.2.3.4".parse::<IpAddr>().unwrap()]));

        let (trusted, lapsed) = effective_trusted(&list, now, &HashMap::new(), &peers, true);
        assert_eq!(prefix_strings(&trusted), ["1.2.3.4", "9.9.9.9"]);
        assert_eq!(lapsed.len(), 1);
        assert!(lapsed.contains_key(&trust_key(&list[1])));

        let (trusted, lapsed) =
            effective_trusted(&list, now, &HashMap::new(), &HashMap::new(), false);
        assert_eq!(prefix_strings(&trusted), ["9.9.9.9"]);
        assert!(lapsed.is_empty());

        let (trusted, lapsed) = effective_trusted(&list, now, &lapsed, &peers, true);
        assert_eq!(prefix_strings(&trusted), ["1.2.3.4", "9.9.9.9"]);
        assert_eq!(lapsed.len(), 1);
    }

    #[test]
    fn poll_once_writes_trusted_allow_and_retries_after_failure() {
        let now = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let runner = FakeRunner::new(false);
        let mut firewall = Firewall::with_nft(Arc::new(runner.clone()), "nft");
        firewall.apply(&input(now, Vec::new()));

        let first = PollInput {
            now: now + Duration::from_secs(1),
            listening: Some(HashSet::from([443])),
            trusted: vec![source("1.2.3.4", 0, now + Duration::from_secs(3600))],
            ..PollInput::default()
        };
        let result = firewall.poll_once(&first);
        assert!(result.trust_ok);
        let calls = runner.calls();
        assert!(calls
            .iter()
            .any(|call| call.contains("add element inet gately allow4 { 1.2.3.4 }")));
        let writes = calls
            .iter()
            .filter(|call| call.contains("flush set inet gately allow4"))
            .count();

        assert!(firewall.poll_once(&first).trust_ok);
        assert_eq!(
            runner
                .calls()
                .iter()
                .filter(|call| call.contains("flush set inet gately allow4"))
                .count(),
            writes
        );

        runner.set_allow_error("nft busy");
        let second = PollInput {
            now: now + Duration::from_secs(2),
            listening: Some(HashSet::from([443])),
            trusted: vec![source("5.6.7.8", 0, now + Duration::from_secs(3600))],
            ..PollInput::default()
        };
        assert!(!firewall.poll_once(&second).trust_ok);
        assert_eq!(firewall.trust_text, TRUST_RETRY);

        runner.clear_allow_error();
        assert!(firewall.poll_once(&second).trust_ok);
        let calls = runner.calls();
        assert!(calls
            .iter()
            .any(|call| call.contains("add element inet gately allow4 { 5.6.7.8 }")));
    }

    #[test]
    fn poll_once_writes_trusted_source_to_iptables_nat() {
        let now = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let runner = FakeRunner::new(false);
        let backend = IptBackend {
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
        };
        let mut firewall = Firewall::with_ipt(Arc::new(runner.clone()), backend);
        firewall.apply(&input(now, Vec::new()));
        let result = firewall.poll_once(&PollInput {
            now: now + Duration::from_secs(1),
            listening: Some(HashSet::from([443])),
            trusted: vec![source("1.2.3.4", 0, now + Duration::from_secs(3600))],
            ..PollInput::default()
        });
        assert!(result.trust_ok);
        assert!(runner
            .calls()
            .iter()
            .any(|call| call.contains("iptables-restore")
                && call.contains("-s 1.2.3.4/32 -j RETURN")));
    }

    #[test]
    fn loop_scheduler_follows_go_timers() {
        let start = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let mut scheduler = LoopScheduler::new(start);
        assert_eq!(
            scheduler.advance(LoopInput {
                now: start + Duration::from_secs(2),
                ..LoopInput::default()
            }),
            LoopActions::default()
        );
        assert_eq!(
            scheduler.advance(LoopInput {
                now: start + Duration::from_secs(3),
                ..LoopInput::default()
            }),
            LoopActions {
                poll: true,
                ..LoopActions::default()
            }
        );
        assert_eq!(
            scheduler.advance(LoopInput {
                now: start + Duration::from_secs(10),
                ..LoopInput::default()
            }),
            LoopActions {
                poll: true,
                flush: true,
                ports_changed: true,
                ..LoopActions::default()
            }
        );
        for tick in 2..RETRY_EVERY {
            let actions = scheduler.advance(LoopInput {
                now: start + Duration::from_secs(10 * tick),
                ..LoopInput::default()
            });
            assert!(!actions.retry, "tick {tick} 不应重试");
            assert!(actions.poll && actions.flush);
        }
        let actions = scheduler.advance(LoopInput {
            now: start + Duration::from_secs(10 * RETRY_EVERY),
            ..LoopInput::default()
        });
        assert!(actions.retry);
        assert!(actions.poll && actions.flush && actions.ports_changed);
    }

    #[test]
    fn loop_scheduler_coalesces_ports_and_flush() {
        let start = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let mut scheduler = LoopScheduler::new(start);
        scheduler.advance(LoopInput {
            now: start + Duration::from_secs(10),
            ..LoopInput::default()
        });

        assert_eq!(
            scheduler.advance(LoopInput {
                now: start + Duration::from_millis(10_100),
                kick: true,
                ..LoopInput::default()
            }),
            LoopActions::default()
        );
        assert_eq!(
            scheduler.advance(LoopInput {
                now: start + Duration::from_millis(10_200),
                kick: true,
                ..LoopInput::default()
            }),
            LoopActions::default()
        );
        assert_eq!(
            scheduler.advance(LoopInput {
                now: start + Duration::from_millis(10_250),
                ..LoopInput::default()
            }),
            LoopActions {
                flush: true,
                ..LoopActions::default()
            }
        );

        assert_eq!(
            scheduler.advance(LoopInput {
                now: start + Duration::from_millis(11_000),
                ports_changed: true,
                ..LoopInput::default()
            }),
            LoopActions::default()
        );
        assert_eq!(
            scheduler.advance(LoopInput {
                now: start + Duration::from_millis(11_200),
                ports_changed: true,
                ..LoopInput::default()
            }),
            LoopActions::default()
        );
        assert_eq!(
            scheduler.advance(LoopInput {
                now: start + Duration::from_millis(11_300),
                ..LoopInput::default()
            }),
            LoopActions {
                refresh_ports: true,
                ports_changed: true,
                ..LoopActions::default()
            }
        );
        assert_eq!(
            scheduler.advance(LoopInput {
                now: start + Duration::from_millis(11_400),
                trust_changed: true,
                ..LoopInput::default()
            }),
            LoopActions {
                refresh_trust: true,
                ..LoopActions::default()
            }
        );
    }

    #[test]
    fn drive_loop_executes_early_poll() {
        let start = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let runner = FakeRunner::new(false);
        let mut firewall = Firewall::with_nft(Arc::new(runner.clone()), "nft");
        firewall.apply(&input(start, Vec::new()));
        let mut scheduler = LoopScheduler::new(start);
        let at = start + EARLY_POLL_DELAY;
        let poll = PollInput {
            now: at,
            listening: Some(HashSet::from([443])),
            ..PollInput::default()
        };

        let actions = firewall.drive_loop(
            &mut scheduler,
            LoopInput {
                now: at,
                ..LoopInput::default()
            },
            &poll,
            &[],
        );
        assert_eq!(
            actions,
            LoopActions {
                poll: true,
                ..LoopActions::default()
            }
        );
        assert_eq!(firewall.snapshot().checked_at, Some(at));
        assert!(runner
            .calls()
            .iter()
            .any(|call| call.contains("nft -j list table inet gately")));
    }

    #[test]
    fn port_ban_reason_matches_go() {
        assert_eq!(port_ban_reason(SOURCE_SCAN, &[]), "端口扫描");
        assert_eq!(
            port_ban_reason(SOURCE_SCAN, &[22, 3306]),
            "端口扫描（端口 22, 3306）"
        );
        assert_eq!(
            port_ban_reason(SOURCE_SCAN, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
            "端口扫描（端口 1, 2, 3, 4, 5, 6, 7, 8 等 10 个）"
        );
        assert_eq!(port_ban_reason(SOURCE_TRAP, &[]), "连接诱饵端口");
        assert_eq!(
            port_ban_reason(SOURCE_TRAP, &[23, 3389]),
            "连接诱饵端口 23, 3389"
        );
    }

    #[test]
    fn import_ban_batch_writes_handshake_bans() {
        let store = Store::new();
        let mut config = settings();
        config.trap.ban_seconds = 600;
        config.scan.ban_seconds = 300;

        let trap_addr = ip("203.0.113.5");
        let mut ports = PortHits::new();
        ports.add(trap_addr, 23);
        let batch = BanBatch {
            source: SOURCE_TRAP,
            addrs: vec![trap_addr],
            ports,
        };
        assert_eq!(import_ban_batch(&store, &config, &batch).len(), 1);
        let entry = store.get("203.0.113.5").unwrap();
        assert_eq!(entry.reason, "连接诱饵端口 23");
        assert_eq!(entry.source, SOURCE_TRAP);
        assert!(import_ban_batch(&store, &config, &batch).is_empty());

        let scan_addr = ip("198.51.100.7");
        let mut ports = PortHits::new();
        for port in [1001, 1002, 1003, 1004] {
            ports.add(scan_addr, port);
        }
        let batch = BanBatch {
            source: SOURCE_SCAN,
            addrs: vec![scan_addr],
            ports,
        };
        assert_eq!(import_ban_batch(&store, &config, &batch).len(), 1);
        let entry = store.get("198.51.100.7").unwrap();
        assert_eq!(entry.reason, "端口扫描（端口 1001, 1002, 1003, 1004）");
        assert_eq!(entry.source, SOURCE_SCAN);
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn handshake_firewall(now: SystemTime, config: Settings, allow: Vec<Prefix>) -> Firewall {
        let runner = FakeRunner::new(false);
        let mut firewall = Firewall::with_nft(Arc::new(runner), "nft");
        let mut cfg = input(now, Vec::new());
        cfg.settings = config;
        cfg.allow = allow;
        firewall.apply(&cfg);
        firewall
    }

    #[test]
    fn handshake_trap_bans_first_hit_and_batches() {
        let now = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let mut firewall = handshake_firewall(now, settings(), Vec::new());
        let addr = ip("203.0.113.5");

        assert_eq!(
            firewall.on_handshake(HandshakeKind::Trap, addr, 23, now),
            HandshakeOutcome::Banned
        );
        assert_eq!(firewall.snapshot().hits["trap"], 1);
        assert_eq!(firewall.base_hits["trap"], 1);
        assert!(firewall
            .flush_pending(now + HS_BATCH_DELAY - Duration::from_millis(1))
            .is_empty());

        let batches = firewall.flush_pending(now + HS_BATCH_DELAY);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].source, SOURCE_TRAP);
        assert_eq!(batches[0].addrs, vec![addr]);
        assert_eq!(
            batches[0].ports.get(&key_for(addr)),
            Some(&[23][..]),
            "封禁原因应带原目的端口"
        );
        assert!(firewall.flush_pending(now + HS_BATCH_DELAY).is_empty());
        assert!(firewall.pending_ports.is_empty());
    }

    #[test]
    fn handshake_scan_threshold_and_window() {
        let now = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let mut config = settings();
        config.scan.threshold = 3;
        let mut firewall = handshake_firewall(now, config, Vec::new());
        let scanner = ip("198.51.100.7");

        for (i, port) in [1001, 1002, 1003].into_iter().enumerate() {
            let at = now + Duration::from_secs(i as u64);
            assert_eq!(
                firewall.on_handshake(HandshakeKind::Scan, scanner, port, at),
                HandshakeOutcome::Counted,
                "第 {} 次未超过阈值，不应封禁",
                i + 1
            );
            assert!(firewall.flush_pending(at + HS_BATCH_DELAY).is_empty());
        }
        assert_eq!(
            firewall.on_handshake(
                HandshakeKind::Scan,
                scanner,
                1004,
                now + Duration::from_secs(3)
            ),
            HandshakeOutcome::Banned
        );
        let batches = firewall.flush_pending(now + Duration::from_secs(4));
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].source, SOURCE_SCAN);
        assert_eq!(batches[0].addrs, vec![scanner]);
        assert_eq!(
            batches[0].ports.get(&key_for(scanner)),
            Some(&[1001, 1002, 1003, 1004][..])
        );
        assert_eq!(firewall.snapshot().hits["scan"], 4);

        let other = ip("198.51.100.8");
        for port in [2001, 2002, 2003] {
            assert_eq!(
                firewall.on_handshake(HandshakeKind::Scan, other, port, now),
                HandshakeOutcome::Counted
            );
        }
        let key = key_for(other);
        assert_eq!(firewall.scans[&key].count, 3);
        firewall.scans.get_mut(&key).unwrap().start = now - SCAN_WINDOW - Duration::from_secs(1);
        assert_eq!(
            firewall.on_handshake(HandshakeKind::Scan, other, 2004, now),
            HandshakeOutcome::Counted
        );
        assert_eq!(firewall.scans[&key].count, 1, "窗口过期后应重新计数");
        assert_eq!(firewall.scans[&key].ports, vec![2004]);
    }

    #[test]
    fn handshake_scan_dedups_and_caps_ports() {
        let now = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let mut config = settings();
        config.scan.threshold = 100;
        let mut firewall = handshake_firewall(now, config, Vec::new());
        let scanner = ip("198.51.100.9");
        let key = key_for(scanner);

        assert_eq!(
            firewall.on_handshake(HandshakeKind::Scan, scanner, 3000, now),
            HandshakeOutcome::Counted
        );
        assert_eq!(
            firewall.on_handshake(HandshakeKind::Scan, scanner, 3000, now),
            HandshakeOutcome::Counted
        );
        assert_eq!(firewall.scans[&key].count, 2);
        assert_eq!(firewall.scans[&key].ports, vec![3000]);

        for offset in 0..80u16 {
            assert_eq!(
                firewall.on_handshake(HandshakeKind::Scan, scanner, 4000 + offset, now),
                HandshakeOutcome::Counted
            );
        }
        assert_eq!(firewall.scans[&key].count, 82);
        assert_eq!(firewall.scans[&key].ports.len(), MAX_SCAN_PORTS);
        assert_eq!(firewall.scans[&key].ports.first(), Some(&3000));
    }

    #[test]
    fn handshake_ipv6_strict_bans_first_hit_after_ready() {
        let now = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let mut config = settings();
        config.scan.threshold = 3;
        config.scan.ipv6_strict = true;
        let mut firewall = handshake_firewall(now, config, Vec::new());
        let before_ready = ip("2001:db8:9::1");

        assert_eq!(
            firewall.on_handshake(HandshakeKind::Scan, before_ready, 80, now),
            HandshakeOutcome::Counted
        );
        assert!(firewall.flush_pending(now + HS_BATCH_DELAY).is_empty());

        firewall.strict_ready = true;
        let after_ready = ip("2001:db8:a::1");
        assert_eq!(
            firewall.on_handshake(
                HandshakeKind::Scan,
                after_ready,
                81,
                now + Duration::from_secs(2),
            ),
            HandshakeOutcome::Banned
        );
        let batches = firewall.flush_pending(now + Duration::from_secs(3));
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].source, SOURCE_SCAN);
        assert_eq!(batches[0].addrs, vec![after_ready]);
    }

    #[test]
    fn handshake_ignores_allow_trusted_loopback_and_inactive_firewall() {
        let now = UNIX_EPOCH + Duration::from_secs(1_735_689_600);
        let allow = vec![Prefix::parse("203.0.113.0/24").unwrap()];
        let mut firewall = handshake_firewall(now, settings(), allow);
        firewall.trusted = vec![Prefix::from_addr(ip("198.51.100.20"))];

        for value in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "::",
            "203.0.113.9",
            "198.51.100.20",
        ] {
            assert_eq!(
                firewall.on_handshake(HandshakeKind::Trap, ip(value), 23, now),
                HandshakeOutcome::Ignored,
                "{value} 不应计入握手封禁"
            );
        }
        assert_eq!(firewall.snapshot().hits.get("trap"), None);

        assert_eq!(
            firewall.on_handshake(HandshakeKind::Trap, ip("198.51.100.30"), 23, now),
            HandshakeOutcome::Banned
        );
        let batches = firewall.flush_pending(now + HS_BATCH_DELAY);
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].source, SOURCE_TRAP);
        assert_eq!(batches[0].addrs, vec![ip("198.51.100.30")]);

        firewall.redir_ok = false;
        assert_eq!(
            firewall.on_handshake(HandshakeKind::Trap, ip("198.51.100.31"), 23, now),
            HandshakeOutcome::Ignored
        );
        firewall.redir_ok = true;
        firewall.status.active = false;
        assert_eq!(
            firewall.on_handshake(HandshakeKind::Trap, ip("198.51.100.32"), 23, now),
            HandshakeOutcome::Ignored
        );
        firewall.status.active = true;
        firewall.settings.trap.enable = false;
        assert_eq!(
            firewall.on_handshake(HandshakeKind::Trap, ip("198.51.100.33"), 23, now),
            HandshakeOutcome::Ignored
        );
        firewall.settings.trap.enable = true;
        firewall.settings.scan.enable = false;
        assert_eq!(
            firewall.on_handshake(HandshakeKind::Scan, ip("198.51.100.34"), 1000, now),
            HandshakeOutcome::Ignored
        );
        assert_eq!(firewall.snapshot().hits["trap"], 1);
    }
}
