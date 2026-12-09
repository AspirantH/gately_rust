//! 自动放行 Gately 自身监听端口与虚拟网卡。
//!
//! 与 Go 版 `internal/fwopen` 行为一致：在宿主机已有防火墙的 input 链前面插入带
//! `gately-open:` 注释的放行规则；firewalld 改为通过 `firewall-cmd` 写运行时规则，
//! 并把写入记录保存在配置目录的 `fwopen-firewalld.json`。防火墙重载后由 30 秒对账补回。

use gately_logbuf::LogBuffer;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const COMMENT_PREFIX: &str = "gately-open:";
const RECONCILE_INTERVAL: Duration = Duration::from_secs(30);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

static INSTANCE: Mutex<String> = Mutex::new(String::new());
static SETUP_ONCE: Once = Once::new();
static STD_MANAGER: OnceLock<Arc<Manager>> = OnceLock::new();
static FWD_STATE: OnceLock<Mutex<FwdStore>> = OnceLock::new();

/// 只监听本机回环地址时展示的说明。
pub const LOOPBACK_NOTE: &str = "只监听本机回环地址，无需放行防火墙";

// Go 版导出的 PascalCase 名称在迁移期保留，便于逐模块替换。
#[allow(non_snake_case, non_upper_case_globals)]
pub const LoopbackNote: &str = LOOPBACK_NOTE;

/// 按配置目录设置本实例标识；必须在首次放行前调用。
pub fn set_instance(dir: impl AsRef<Path>) {
    let dir = dir.as_ref();
    let absolute = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(dir)
    };
    let text = absolute.to_string_lossy();
    let digest = sha256_hex(text.as_bytes());
    if let Ok(mut instance) = INSTANCE.lock() {
        *instance = digest[..8].to_string();
    }
    set_firewalld_state_dir(&absolute);
}

/// Go 版兼容名称。
#[allow(non_snake_case)]
pub fn SetInstance(dir: impl AsRef<Path>) {
    set_instance(dir);
}

/// 设置实例标识，并在后台清理上次运行遗留的规则；多次调用只有第一次生效。
pub fn setup(dir: impl AsRef<Path>) {
    SETUP_ONCE.call_once(|| {
        set_instance(dir);
        let manager = global_manager();
        thread::spawn(move || manager.reconcile(false));
    });
}

/// Go 版兼容名称。
#[allow(non_snake_case)]
pub fn Setup(dir: impl AsRef<Path>) {
    setup(dir);
}

fn global_manager() -> Arc<Manager> {
    STD_MANAGER
        .get_or_init(|| Arc::new(Manager::new(new_backend())))
        .clone()
}

fn own_prefix() -> String {
    let instance = INSTANCE.lock().map_or_else(
        |_| "default".to_string(),
        |guard| {
            if guard.is_empty() {
                "default".to_string()
            } else {
                guard.clone()
            }
        },
    );
    format!("{COMMENT_PREFIX}{instance}:")
}

fn in_container() -> bool {
    ["/.dockerenv", "/run/.containerenv"]
        .iter()
        .any(|path| Path::new(path).exists())
}

/// 登记 owner 需要放行的端口，立即对账并返回状态说明与是否全部成功。
pub fn set(owner: &str, ports: Vec<Port>, log: Option<Arc<LogBuffer>>) -> (String, bool) {
    global_manager().set(&safe_owner(owner), ports, log)
}

/// Go 版兼容名称。
#[allow(non_snake_case)]
pub fn Set(owner: &str, ports: Vec<Port>, log: Option<Arc<LogBuffer>>) -> (String, bool) {
    set(owner, ports, log)
}

/// 撤销 owner 的放行。
pub fn clear(owner: &str) {
    global_manager().clear(&safe_owner(owner));
}

/// Go 版兼容名称。
#[allow(non_snake_case)]
pub fn Clear(owner: &str) {
    clear(owner);
}

/// 返回 owner 最近一次对账的状态说明。
pub fn status(owner: &str) -> String {
    global_manager().status(&safe_owner(owner))
}

/// Go 版兼容名称。
#[allow(non_snake_case)]
pub fn Status(owner: &str) -> String {
    status(owner)
}

/// 对账一次，清理上次运行遗留的规则。
pub fn sweep() {
    global_manager().reconcile(false);
}

/// Go 版兼容名称。
#[allow(non_snake_case)]
pub fn Sweep() {
    sweep();
}

/// 把全局后端换为不会修改系统防火墙的实现，供其他包测试调用。
pub fn for_testing() {
    let manager = global_manager();
    if let Ok(mut backend) = manager.be.lock() {
        *backend = Box::new(UnsupportedBackend);
    };
}

/// Go 版兼容名称。
#[allow(non_snake_case)]
pub fn ForTesting() {
    for_testing();
}

/// 一条需要放行的端口、端口区间或网卡。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Port {
    pub proto: String,
    pub port: u16,
    /// 大于 `port` 时表示连续端口区间。
    pub end: u16,
    /// `"4"`、`"6"` 或空字符串。
    pub family: String,
    /// 监听绑定的具体地址；空表示所有地址。
    pub addr: String,
    /// 非空时放行网卡而不是端口。
    pub iface: String,
    /// 网卡登记：true 表示转发到该网卡，false 表示来自该网卡。
    pub out: bool,
}

impl Port {
    pub fn tcp(port: u16) -> Self {
        Self::new("tcp", port)
    }

    pub fn udp(port: u16) -> Self {
        Self::new("udp", port)
    }

    pub fn new(proto: impl Into<String>, port: u16) -> Self {
        Self {
            proto: proto.into(),
            port,
            end: 0,
            family: String::new(),
            addr: String::new(),
            iface: String::new(),
            out: false,
        }
    }

    pub fn iface(name: impl Into<String>) -> Self {
        Self {
            proto: String::new(),
            port: 0,
            end: 0,
            family: String::new(),
            addr: String::new(),
            iface: name.into(),
            out: false,
        }
    }

    fn last(&self) -> u16 {
        if self.end > self.port {
            self.end
        } else {
            self.port
        }
    }

    fn port_text(&self) -> String {
        if self.last() > self.port {
            format!("{}-{}", self.port, self.last())
        } else {
            self.port.to_string()
        }
    }

    fn v4(&self) -> bool {
        self.family != "6"
    }

    fn v6(&self) -> bool {
        self.family != "4"
    }

    fn key(&self) -> String {
        if !self.iface.is_empty() {
            let mut key = format!("if{}-{}", self.family, self.iface);
            if self.out {
                key.push_str("-out");
            }
            return key;
        }
        let mut key = format!("{}{}-{}", self.proto, self.family, self.port_text());
        if !self.addr.is_empty() {
            key.push('-');
            key.push_str(&sha256_hex(self.addr.as_bytes())[..8]);
        }
        key
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.iface.is_empty() {
            return write!(f, "网卡 {}", self.iface);
        }
        write!(f, "{} ", self.proto.to_ascii_uppercase())?;
        if !self.addr.is_empty() {
            if self.addr.contains(':') {
                write!(f, "[{}]:{}", self.addr, self.port_text())
            } else {
                write!(f, "{}:{}", self.addr, self.port_text())
            }
        } else {
            write!(f, "{}", self.port_text())?;
            match self.family.as_str() {
                "4" => write!(f, " (IPv4)"),
                "6" => write!(f, " (IPv6)"),
                _ => Ok(()),
            }
        }
    }
}

/// 保留阶段一骨架中的网卡类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface(pub String);

impl Interface {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }
}

/// 返回放行一块网卡需要的两条登记：入站/转发与转发到该网卡。
pub fn for_iface(name: impl Into<String>) -> Vec<Port> {
    let name = name.into();
    let mut out = Port::iface(name.clone());
    out.out = true;
    vec![Port::iface(name), out]
}

/// Go 版兼容名称。
#[allow(non_snake_case)]
pub fn ForIface(name: impl Into<String>) -> Vec<Port> {
    for_iface(name)
}

/// 根据成功监听的地址与端口计算放行项；回环地址不需要放行。
pub fn for_listen(network: &str, host: &str, ports: &[u16]) -> Vec<Port> {
    let network = network.to_ascii_lowercase();
    let proto = network.trim_end_matches(['4', '6']);
    if proto != "tcp" && proto != "udp" {
        return Vec::new();
    }
    let family = network.strip_prefix(proto).unwrap_or("").to_string();
    let mut host = host.trim().trim_matches(['[', ']']).to_string();
    if let Some((before, _)) = host.split_once('%') {
        host = before.to_string();
    }
    let addr = if host.is_empty() {
        String::new()
    } else {
        match host.parse::<IpAddr>() {
            Ok(ip) => {
                let effective = match ip {
                    IpAddr::V4(v4) => IpAddr::V4(v4),
                    IpAddr::V6(v6) => v6.to_ipv4().map_or(IpAddr::V6(v6), IpAddr::V4),
                };
                if is_loopback_addr(effective) {
                    return Vec::new();
                }
                if effective.is_unspecified() {
                    String::new()
                } else {
                    effective.to_string()
                }
            }
            Err(_) => return Vec::new(),
        }
    };
    collapse(ports)
        .into_iter()
        .map(|(start, end)| Port {
            proto: proto.to_string(),
            port: start,
            end,
            family: family.clone(),
            addr: addr.clone(),
            iface: String::new(),
            out: false,
        })
        .collect()
}

/// Go 版兼容名称。
#[allow(non_snake_case)]
pub fn ForListen(network: &str, host: &str, ports: &[u16]) -> Vec<Port> {
    for_listen(network, host, ports)
}

/// 判断监听地址是否为本机回环地址。
pub fn is_loopback(host: &str) -> bool {
    let host = host.trim().trim_matches(['[', ']']);
    let host = host.split_once('%').map_or(host, |(before, _)| before);
    host.parse::<IpAddr>().is_ok_and(is_loopback_addr)
}

/// Go 版兼容名称。
#[allow(non_snake_case)]
pub fn IsLoopback(host: &str) -> bool {
    is_loopback(host)
}

fn is_loopback_addr(ip: IpAddr) -> bool {
    ip.is_loopback()
}

fn collapse(ports: &[u16]) -> Vec<(u16, u16)> {
    let mut list: Vec<u16> = ports.iter().copied().filter(|p| *p > 0).collect();
    list.sort_unstable();
    list.dedup();
    let mut out = Vec::new();
    let mut i = 0;
    while i < list.len() {
        let mut j = i;
        while j + 1 < list.len() && list[j + 1] == list[j] + 1 {
            j += 1;
        }
        out.push((list[i], if j > i { list[j] } else { 0 }));
        i = j + 1;
    }
    out
}

/// 规范化、去重并排序，过滤无效端口、地址与网卡名。
fn normalize(input: Vec<Port>) -> Vec<Port> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for mut port in input {
        if !port.iface.is_empty() {
            if !valid_iface(&port.iface) {
                continue;
            }
            port = Port {
                proto: String::new(),
                port: 0,
                end: 0,
                family: if port.family == "4" || port.family == "6" {
                    port.family
                } else {
                    String::new()
                },
                addr: String::new(),
                iface: port.iface,
                out: port.out,
            };
            if seen.insert(port.clone()) {
                out.push(port);
            }
            continue;
        }
        if port.out {
            continue;
        }
        port.proto = port.proto.to_ascii_lowercase();
        if port.port == 0 || (port.proto != "tcp" && port.proto != "udp") {
            continue;
        }
        if port.end <= port.port {
            port.end = 0;
        }
        if !port.addr.is_empty() {
            match port.addr.parse::<IpAddr>() {
                Ok(ip) => {
                    let (text, family) = match ip {
                        IpAddr::V4(v4) => (IpAddr::V4(v4).to_string(), "4"),
                        IpAddr::V6(v6) => match v6.to_ipv4() {
                            Some(mapped) => (IpAddr::V4(mapped).to_string(), "4"),
                            None => (IpAddr::V6(v6).to_string(), "6"),
                        },
                    };
                    port.addr = text;
                    port.family = family.to_string();
                }
                Err(_) => continue,
            }
        }
        if port.family != "4" && port.family != "6" {
            port.family.clear();
        }
        if seen.insert(port.clone()) {
            out.push(port);
        }
    }
    out.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.key().cmp(&b.key())));
    out
}

fn valid_iface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn safe_owner(owner: &str) -> String {
    let valid = !owner.is_empty()
        && owner.len() <= 48
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'));
    if valid {
        owner.to_string()
    } else {
        format!("h-{}", &sha256_hex(owner.as_bytes())[..16])
    }
}

fn comment_with_instance(owner: &str, port: &Port, instance: &str) -> String {
    format!("{COMMENT_PREFIX}{instance}:{owner}:{}", port.key())
}

fn comment(owner: &str, port: &Port) -> String {
    let prefix = own_prefix();
    let instance = prefix
        .strip_prefix(COMMENT_PREFIX)
        .and_then(|rest| rest.strip_suffix(':'))
        .unwrap_or("default");
    comment_with_instance(owner, port, instance)
}

fn owner_of(comment: &str) -> Option<String> {
    let prefix = own_prefix();
    let rest = comment.strip_prefix(&prefix)?;
    let (owner, _) = rest.rsplit_once(':')?;
    Some(owner.to_string())
}

fn has_comment(owner: &str, ports: &[Port], target: &Target, comment: &str) -> bool {
    ports
        .iter()
        .any(|port| target.accepts(port) && comment_fn(owner, port) == comment)
}

fn comment_fn(owner: &str, port: &Port) -> String {
    comment(owner, port)
}

/// 一条可插入规则的防火墙链。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub kind: String,
    pub family: String,
    pub table: String,
    pub chain: String,
    pub hook: String,
    pub policy: String,
    pub busy: bool,
}

impl Target {
    fn nft(family: &str, table: &str, chain: &str, hook: &str, policy: &str) -> Self {
        Self {
            kind: "nft".into(),
            family: family.into(),
            table: table.into(),
            chain: chain.into(),
            hook: hook.into(),
            policy: policy.to_ascii_lowercase(),
            busy: false,
        }
    }

    fn iptables(chain: &str) -> Self {
        Self {
            kind: "iptables".into(),
            family: "ip".into(),
            table: "filter".into(),
            chain: chain.into(),
            hook: if chain == "FORWARD" {
                "forward"
            } else {
                "input"
            }
            .into(),
            policy: String::new(),
            busy: false,
        }
    }

    fn firewalld(zone: &str, hook: &str) -> Self {
        Self {
            kind: FWD_KIND.into(),
            family: "inet".into(),
            table: "firewalld".into(),
            chain: zone.into(),
            hook: hook.into(),
            policy: "drop".into(),
            busy: false,
        }
    }

    fn firewalld_missing() -> Self {
        Self {
            kind: FWD_MISSING.into(),
            family: "inet".into(),
            table: "firewalld".into(),
            chain: "INPUT".into(),
            hook: "input".into(),
            policy: "drop".into(),
            busy: false,
        }
    }

    fn accepts(&self, port: &Port) -> bool {
        match self.kind.as_str() {
            FWD_KIND => {
                if self.hook == "iface" {
                    !port.iface.is_empty() && !port.out
                } else {
                    port.iface.is_empty()
                }
            }
            FWD_MISSING => !port.out,
            _ => {
                if self.hook == "forward" {
                    if port.iface.is_empty() {
                        return false;
                    }
                } else if !port.iface.is_empty() && port.out {
                    return false;
                }
                match self.kind.as_str() {
                    "ip6tables" => port.v6(),
                    "iptables" => port.v4(),
                    _ => match self.family.as_str() {
                        "ip6" => port.v6(),
                        "ip" => port.v4(),
                        _ => true,
                    },
                }
            }
        }
    }

    fn needed(&self) -> bool {
        self.policy == "drop" || self.busy
    }

    fn firewalld_key(zone: &str) -> String {
        Self::firewalld(zone, "").to_string()
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind.as_str() {
            FWD_KIND => write!(f, "firewalld 区域 {}", self.chain),
            FWD_MISSING => write!(f, "firewalld"),
            "iptables" | "ip6tables" => write!(f, "{} {}", self.kind, self.chain),
            _ => write!(f, "nftables {} {} {}", self.family, self.table, self.chain),
        }
    }
}

/// 链中一条已有的 Gately 规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Existing {
    pub comment: String,
    /// nft 规则句柄或 iptables 规则参数。
    pub ref_text: String,
}

/// 后端一次扫描得到的链与已有规则。
pub type FirewallTargets = (Vec<Target>, HashMap<String, Vec<Existing>>);
/// 后端操作结果。
pub type BackendResult = Result<FirewallTargets, String>;

/// 后端抽象，测试时可以替换为内存实现。
pub trait Backend: Send {
    fn targets(&mut self) -> BackendResult;
    fn add(&mut self, target: &Target, comment: &str, port: &Port) -> Result<(), String>;
    fn del(&mut self, target: &Target, existing: &Existing) -> Result<(), String>;
}

struct UnsupportedBackend;

impl Backend for UnsupportedBackend {
    fn targets(&mut self) -> BackendResult {
        Err("自动放行防火墙只支持 Linux".into())
    }

    fn add(&mut self, _: &Target, _: &str, _: &Port) -> Result<(), String> {
        Err("自动放行防火墙只支持 Linux".into())
    }

    fn del(&mut self, _: &Target, _: &Existing) -> Result<(), String> {
        Err("自动放行防火墙只支持 Linux".into())
    }
}

#[derive(Debug, Clone)]
struct OwnerState {
    ports: Vec<Port>,
    log: Option<Arc<LogBuffer>>,
    status: String,
    ok: bool,
}

/// 管理所有 owner 的放行登记与对账。
pub struct Manager {
    mu: Mutex<HashMap<String, OwnerState>>,
    run: Mutex<()>,
    be: Mutex<Box<dyn Backend>>,
    looping: Mutex<bool>,
}

impl Manager {
    /// 创建使用自定义后端的管理器，主要供测试使用。
    pub fn with_backend(backend: Box<dyn Backend>) -> Arc<Self> {
        Arc::new(Self::new(backend))
    }

    fn new(backend: Box<dyn Backend>) -> Self {
        Self {
            mu: Mutex::new(HashMap::new()),
            run: Mutex::new(()),
            be: Mutex::new(backend),
            looping: Mutex::new(false),
        }
    }

    pub fn set(
        self: &Arc<Self>,
        owner: &str,
        ports: Vec<Port>,
        log: Option<Arc<LogBuffer>>,
    ) -> (String, bool) {
        let ports = normalize(ports);
        if ports.is_empty() {
            self.clear(owner);
            return (String::new(), true);
        }
        let start = {
            let mut owners = match self.mu.lock() {
                Ok(guard) => guard,
                Err(_) => return (String::new(), false),
            };
            let entry = owners
                .entry(owner.to_string())
                .or_insert_with(|| OwnerState {
                    ports: Vec::new(),
                    log: None,
                    status: String::new(),
                    ok: false,
                });
            entry.ports = ports;
            entry.log = log;
            let mut looping = match self.looping.lock() {
                Ok(guard) => guard,
                Err(_) => return (String::new(), false),
            };
            let start = !*looping;
            *looping = true;
            start
        };
        if start {
            let manager = Arc::clone(self);
            thread::spawn(move || manager.loop_forever());
        }
        self.reconcile(false);
        let owners = match self.mu.lock() {
            Ok(guard) => guard,
            Err(_) => return (String::new(), false),
        };
        owners.get(owner).map_or_else(
            || (String::new(), false),
            |state| (state.status.clone(), state.ok),
        )
    }

    pub fn clear(&self, owner: &str) {
        let existed = match self.mu.lock() {
            Ok(mut owners) => owners.remove(owner).is_some(),
            Err(_) => false,
        };
        if existed {
            self.reconcile(false);
        }
    }

    pub fn status(&self, owner: &str) -> String {
        match self.mu.lock() {
            Ok(owners) => owners
                .get(owner)
                .map_or_else(String::new, |o| o.status.clone()),
            Err(_) => String::new(),
        }
    }

    pub fn failed(&self, owner: &str) -> bool {
        match self.mu.lock() {
            Ok(owners) => owners
                .get(owner)
                .is_some_and(|o| !o.status.is_empty() && !o.ok),
            Err(_) => false,
        }
    }

    fn loop_forever(self: Arc<Self>) {
        loop {
            thread::sleep(RECONCILE_INTERVAL);
            let has_owners = match self.mu.lock() {
                Ok(owners) => !owners.is_empty(),
                Err(_) => false,
            };
            if !has_owners {
                if let Ok(mut looping) = self.looping.lock() {
                    *looping = false;
                }
                return;
            }
            self.reconcile(true);
        }
    }

    fn reconcile(&self, periodic: bool) {
        let _run = match self.run.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        let want = {
            let owners = match self.mu.lock() {
                Ok(guard) => guard,
                Err(_) => return,
            };
            owners
                .iter()
                .map(|(owner, state)| (owner.clone(), state.ports.clone()))
                .collect::<HashMap<_, _>>()
        };
        let mut results: HashMap<String, OwnerResult> = want
            .iter()
            .map(|(owner, ports)| (owner.clone(), OwnerResult::new(ports.clone())))
            .collect();

        let mut backend = match self.be.lock() {
            Ok(guard) => guard,
            Err(_) => {
                let message = "防火墙后端不可用".to_string();
                for result in results.values_mut() {
                    result.fail.push(message.clone());
                }
                self.publish(&results, periodic);
                return;
            }
        };
        let (targets, have) = match backend.targets() {
            Ok(value) => value,
            Err(err) => {
                for result in results.values_mut() {
                    result.fail.push(err.clone());
                }
                self.publish(&results, periodic);
                return;
            }
        };

        for target in &targets {
            let key = target.to_string();
            let mut present = HashSet::new();
            for existing in have.get(&key).into_iter().flatten() {
                let Some(owner) = owner_of(&existing.comment) else {
                    present.insert(existing.comment.clone());
                    continue;
                };
                let ports = want.get(&owner);
                let keep = ports
                    .is_some_and(|ports| has_comment(&owner, ports, target, &existing.comment))
                    && target.needed()
                    && !present.contains(&existing.comment);
                if keep {
                    present.insert(existing.comment.clone());
                    continue;
                }
                if let Err(err) = backend.del(target, existing) {
                    if let Some(result) = results.get_mut(&owner) {
                        result.fail.push(format!("{target}: {err}"));
                    }
                }
            }
            if !target.needed() {
                continue;
            }
            for (owner, ports) in &want {
                let result = match results.get_mut(owner) {
                    Some(result) => result,
                    None => continue,
                };
                let mut all_ok = true;
                let mut used = false;
                for port in ports {
                    if !target.accepts(port) {
                        continue;
                    }
                    used = true;
                    let text = comment_fn(owner, port);
                    if present.contains(&text) {
                        continue;
                    }
                    match backend.add(target, &text, port) {
                        Ok(()) => result.added += 1,
                        Err(err) => {
                            all_ok = false;
                            result.fail.push(format!("{target}: {err}"));
                        }
                    }
                }
                if all_ok && used {
                    result.targets.push(key.clone());
                }
            }
        }
        drop(backend);
        self.publish(&results, periodic);
    }

    fn publish(&self, results: &HashMap<String, OwnerResult>, periodic: bool) {
        let mut owners = match self.mu.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        for (owner, result) in results {
            let Some(state) = owners.get_mut(owner) else {
                continue;
            };
            let (status_text, ok) = describe(result);
            if let (true, Some(log)) = (periodic, state.log.as_ref()) {
                match (ok, result.added) {
                    (false, _) if status_text != state.status => {
                        log.push("warn", "fwopen", status_text.clone())
                    }
                    (true, added) if added > 0 => log.push(
                        "info",
                        "fwopen",
                        format!(
                            "防火墙规则被清除（例如防火墙重新加载），已重新放行：{status_text}"
                        ),
                    ),
                    _ => {}
                }
            }
            state.status = status_text;
            state.ok = ok;
        }
    }
}

#[derive(Debug)]
struct OwnerResult {
    ports: Vec<Port>,
    targets: Vec<String>,
    fail: Vec<String>,
    added: usize,
}

impl OwnerResult {
    fn new(ports: Vec<Port>) -> Self {
        Self {
            ports,
            targets: Vec::new(),
            fail: Vec::new(),
            added: 0,
        }
    }
}

fn describe(result: &OwnerResult) -> (String, bool) {
    let mut texts = Vec::new();
    for port in &result.ports {
        let text = port.to_string();
        if !texts.contains(&text) {
            texts.push(text);
        }
    }
    let port_text = texts.join("、");
    if !result.fail.is_empty() {
        return (
            format!(
                "放行防火墙端口 {} 失败：{}",
                port_text,
                result.fail.join("；")
            ),
            false,
        );
    }
    if result.targets.is_empty() {
        if in_container() {
            return (
                "容器内没有发现会拦截入站连接的防火墙规则，无需放行；Docker bridge 网络的映射端口需要在宿主机或路由器的防火墙中放行".into(),
                true,
            );
        }
        return (
            "没有发现会拦截入站连接的防火墙规则（nftables / iptables），无需放行".into(),
            true,
        );
    }
    (
        format!(
            "已在防火墙放行 {}（{}）",
            port_text,
            result.targets.join("、")
        ),
        true,
    )
}

/// 按 key 管理多条放行，写防火墙的操作在后台串行执行。
pub struct Group {
    prefix: String,
    manager: Arc<Manager>,
    op: Mutex<()>,
    state: Mutex<GroupState>,
}

#[derive(Default)]
struct GroupState {
    want: HashMap<String, GroupEntry>,
    applied: HashMap<String, Vec<Port>>,
    last: HashMap<String, String>,
    pending: HashSet<String>,
    running: bool,
}

#[derive(Debug, Clone, Default)]
struct GroupEntry {
    ports: Vec<Port>,
    log: Option<Arc<LogBuffer>>,
}

impl Group {
    pub fn new(prefix: impl Into<String>) -> Arc<Self> {
        Self::with_manager(prefix, global_manager())
    }

    pub fn with_manager(prefix: impl Into<String>, manager: Arc<Manager>) -> Arc<Self> {
        Arc::new(Self {
            prefix: prefix.into(),
            manager,
            op: Mutex::new(()),
            state: Mutex::new(GroupState::default()),
        })
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    fn owner(&self, key: &str) -> String {
        safe_owner(&format!("{}:{}", self.prefix, key))
    }

    /// 登记 key 的期望放行端口；空端口表示撤销。
    pub fn want(self: &Arc<Self>, key: &str, ports: Vec<Port>, log: Option<Arc<LogBuffer>>) {
        let ports = normalize(ports);
        let start = {
            let mut state = match self.state.lock() {
                Ok(guard) => guard,
                Err(_) => return,
            };
            if ports.is_empty() {
                if !state.want.contains_key(key) && state.applied.get(key).is_none_or(Vec::is_empty)
                {
                    return;
                }
                state.want.remove(key);
            } else {
                state.want.insert(
                    key.to_string(),
                    GroupEntry {
                        ports: ports.clone(),
                        log,
                    },
                );
            }
            state.pending.insert(key.to_string());
            if !state.running {
                state.running = true;
                true
            } else {
                false
            }
        };
        if start {
            let group = Arc::clone(self);
            thread::spawn(move || group.worker());
        }
    }

    /// Go 版兼容名称。
    #[allow(non_snake_case)]
    pub fn Want(self: &Arc<Self>, key: &str, ports: Vec<Port>, log: Option<Arc<LogBuffer>>) {
        self.want(key, ports, log);
    }

    pub fn status(&self, key: &str) -> String {
        let (wanted, pending) = match self.state.lock() {
            Ok(state) => (state.want.contains_key(key), state.pending.contains(key)),
            Err(_) => return String::new(),
        };
        if !wanted {
            return String::new();
        }
        let result = self.manager.status(&self.owner(key));
        if !result.is_empty() && !pending {
            result
        } else {
            "正在放行防火墙端口".into()
        }
    }

    /// Go 版兼容名称。
    #[allow(non_snake_case)]
    pub fn Status(&self, key: &str) -> String {
        self.status(key)
    }

    pub fn failed(&self, key: &str) -> bool {
        let (wanted, pending) = match self.state.lock() {
            Ok(state) => (state.want.contains_key(key), state.pending.contains(key)),
            Err(_) => return false,
        };
        wanted && !pending && self.manager.failed(&self.owner(key))
    }

    /// Go 版兼容名称。
    #[allow(non_snake_case)]
    pub fn Failed(&self, key: &str) -> bool {
        self.failed(key)
    }

    /// 同步撤销本组的全部放行。
    pub fn clear_all(self: &Arc<Self>) {
        let mut keys = HashSet::new();
        {
            let mut state = match self.state.lock() {
                Ok(guard) => guard,
                Err(_) => return,
            };
            keys.extend(state.want.keys().cloned());
            keys.extend(state.applied.keys().cloned());
            state.want.clear();
            state.pending.clear();
        }
        let _op = match self.op.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        {
            let mut state = match self.state.lock() {
                Ok(guard) => guard,
                Err(_) => return,
            };
            keys.extend(state.applied.keys().cloned());
            state.applied.clear();
            state.last.clear();
        }
        for key in keys {
            self.manager.clear(&self.owner(&key));
        }
    }

    /// Go 版兼容名称。
    #[allow(non_snake_case)]
    pub fn ClearAll(self: &Arc<Self>) {
        self.clear_all();
    }

    fn worker(self: Arc<Self>) {
        loop {
            let key = {
                let mut state = match self.state.lock() {
                    Ok(guard) => guard,
                    Err(_) => return,
                };
                let Some(key) = state.pending.iter().next().cloned() else {
                    state.running = false;
                    return;
                };
                key
            };
            let _op = match self.op.lock() {
                Ok(guard) => guard,
                Err(_) => return,
            };
            let (entry, previous, wanted, pending) = {
                let state = match self.state.lock() {
                    Ok(guard) => guard,
                    Err(_) => return,
                };
                if !state.pending.contains(&key) {
                    continue;
                }
                let entry = state.want.get(&key).cloned();
                let previous = state.applied.get(&key).cloned().unwrap_or_default();
                let wanted = entry.is_some();
                (entry.unwrap_or_default(), previous, wanted, true)
            };
            if !pending {
                continue;
            }
            let mut status = String::new();
            let mut ok = true;
            let owner = self.owner(&key);
            if !wanted {
                self.manager.clear(&owner);
            } else if previous == entry.ports && !self.manager.status(&owner).is_empty() {
                // 端口未变且定时对账仍在维护，无需重复写入。
            } else {
                let result = self
                    .manager
                    .set(&owner, entry.ports.clone(), entry.log.clone());
                status = result.0;
                ok = result.1;
            }
            let log_it = {
                let mut state = match self.state.lock() {
                    Ok(guard) => guard,
                    Err(_) => return,
                };
                if !wanted {
                    state.applied.remove(&key);
                    state.last.remove(&key);
                } else {
                    state.applied.insert(key.clone(), entry.ports.clone());
                }
                let current = state.want.get(&key);
                if current.is_some() == wanted
                    && current.is_none_or(|current| current.ports == entry.ports)
                {
                    state.pending.remove(&key);
                }
                let log_it = wanted && !status.is_empty() && state.last.get(&key) != Some(&status);
                if log_it {
                    state.last.insert(key.clone(), status.clone());
                }
                log_it
            };
            if log_it {
                if let Some(log) = &entry.log {
                    let level = if ok { "info" } else { "warn" };
                    log.push(level, "fwopen", status.clone());
                }
            }
        }
    }
}

const FWD_KIND: &str = "firewalld";
const FWD_MISSING: &str = "firewalld-missing";
const FWD_TRUSTED: &str = "trusted";
const ERR_FIREWALLED_NO_CMD: &str = "系统防火墙由 firewalld 管理，它的规则表不允许其他程序写入，且找不到 firewall-cmd 命令（容器内部署时请在宿主机用 firewall-cmd 放行）";

const NFT_PATHS: &[&str] = &["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"];
const IPTABLES_PATHS: &[&str] = &["/usr/sbin/iptables", "/sbin/iptables", "/usr/bin/iptables"];
const IP6TABLES_PATHS: &[&str] = &[
    "/usr/sbin/ip6tables",
    "/sbin/ip6tables",
    "/usr/bin/ip6tables",
];
const FIREWALL_CMD_PATHS: &[&str] = &[
    "/usr/bin/firewall-cmd",
    "/bin/firewall-cmd",
    "/usr/sbin/firewall-cmd",
];

fn new_backend() -> Box<dyn Backend> {
    if cfg!(target_os = "linux") {
        Box::new(CmdBackend::new())
    } else {
        Box::new(UnsupportedBackend)
    }
}

fn demo_enabled() -> bool {
    std::env::var_os("GATELY_DEMO").is_some()
}

fn look_path<S: AsRef<str>>(name: &str, candidates: &[S]) -> Option<String> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    candidates
        .iter()
        .find(|candidate| Path::new(candidate.as_ref()).is_file())
        .map(|candidate| candidate.as_ref().to_string())
}

fn run_command(bin: &str, args: &[String], stdin: &str) -> Result<String, String> {
    if demo_enabled() {
        return Err("演示模式下不执行防火墙命令".into());
    }
    let mut child = match Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => return Err(classify(&err.to_string())),
    };
    if let Some(mut input) = child.stdin.take() {
        let _ = input.write_all(stdin.as_bytes());
    }
    let mut stdout = match child.stdout.take() {
        Some(pipe) => pipe,
        None => return Err("无法读取命令输出".into()),
    };
    let mut stderr = match child.stderr.take() {
        Some(pipe) => pipe,
        None => return Err("无法读取命令错误输出".into()),
    };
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
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("防火墙命令执行超时".into());
            }
            Err(err) => return Err(classify(&err.to_string())),
        }
    };
    let out = out_thread.join().unwrap_or_default();
    let err = err_thread.join().unwrap_or_default();
    if status.success() {
        Ok(String::from_utf8_lossy(&out).into_owned())
    } else {
        Err(classify(&String::from_utf8_lossy(&err)))
    }
}

fn classify(message: &str) -> String {
    let lower = message.to_ascii_lowercase();
    if lower.contains("operation not permitted") || lower.contains("permission denied") {
        return "没有修改防火墙的权限（需要 root；Docker 部署需要 host 网络与 cap_add: NET_ADMIN）"
            .into();
    }
    message.chars().take(300).collect()
}

fn kernel_no_nft(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    [
        "invalid argument",
        "protocol not supported",
        "address family not supported",
        "operation not supported",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

#[derive(Debug, Default)]
struct CmdBackend {
    nft: Option<String>,
    iptables: Option<String>,
    ip6tables: Option<String>,
    ipt_nft: bool,
    ip6t_nft: bool,
    chain: Option<ChainState>,
    fwd: Option<String>,
}

impl CmdBackend {
    fn new() -> Self {
        Self::default()
    }

    fn detect(&mut self) {
        self.nft = look_path("nft", NFT_PATHS);
        self.iptables = look_path("iptables", IPTABLES_PATHS);
        self.ip6tables = look_path("ip6tables", IP6TABLES_PATHS);
        self.ipt_nft = self
            .iptables
            .as_deref()
            .and_then(|bin| run_command(bin, &["-V".into()], "").ok())
            .is_some_and(|version| version.contains("nf_tables"));
        self.ip6t_nft = self
            .ip6tables
            .as_deref()
            .and_then(|bin| run_command(bin, &["-V".into()], "").ok())
            .is_some_and(|version| version.contains("nf_tables"));
        self.fwd = look_firewall_cmd().filter(|bin| fwd_running(bin));
    }

    fn bin(&self, target: &Target) -> Option<&str> {
        match target.kind.as_str() {
            "ip6tables" => self.ip6tables.as_deref(),
            _ => self.iptables.as_deref(),
        }
    }

    fn add_nft(&self, target: &Target, comment: &str, port: &Port) -> Result<(), String> {
        let bin = self
            .nft
            .as_deref()
            .ok_or_else(|| "没有 nft 命令".to_string())?;
        let statement = format!(
            "insert rule {} {} {} {} counter accept comment {:?}\n",
            target.family,
            target.table,
            target.chain,
            nft_match(target, port),
            comment
        );
        run_command(bin, &["-f".into(), "-".into()], &statement).map(|_| ())
    }

    fn del_nft(&self, target: &Target, existing: &Existing) -> Result<(), String> {
        let bin = self
            .nft
            .as_deref()
            .ok_or_else(|| "没有 nft 命令".to_string())?;
        let statement = format!(
            "delete rule {} {} {} handle {}\n",
            target.family, target.table, target.chain, existing.ref_text
        );
        run_command(bin, &["-f".into(), "-".into()], &statement).map(|_| ())
    }
}

impl Backend for CmdBackend {
    fn targets(&mut self) -> BackendResult {
        if self.chain.is_some() {
            return self.chain_targets();
        }
        self.detect();
        if self.nft.is_none() && self.iptables.is_none() && self.fwd.is_none() {
            return Err("没有找到 nft 或 iptables 命令，无法放行防火墙".into());
        }
        let mut list = Vec::new();
        let mut have: HashMap<String, Vec<Existing>> = HashMap::new();
        let mut has_ip_filter = false;
        let mut has_ip6_filter = false;
        let mut ip_fwd = false;
        let mut ip6_fwd = false;
        if let Some(bin) = self.nft.clone() {
            let chains_out = match run_command(
                &bin,
                &["-j".into(), "list".into(), "chains".into()],
                "",
            ) {
                Ok(out) => out,
                Err(err) if kernel_no_nft(&err) => {
                    let fams = find_chain_fams();
                    if fams.is_empty() {
                        return Err(format!(
                                "当前系统内核不支持 nftables，且没有 iptables（legacy）命令，无法放行防火墙: {err}"
                            ));
                    }
                    self.chain = Some(ChainState {
                        fams,
                        known: HashMap::new(),
                    });
                    return self.chain_targets();
                }
                Err(err) => return Err(err),
            };
            let chains = parse_nft_chains(&chains_out)?;
            if has_firewalld_table(&chains) && self.fwd.is_none() {
                list.push(Target::firewalld_missing());
            }
            for chain in chains {
                if chain.table == "firewalld" {
                    continue;
                }
                if chain.family == "ip"
                    && chain.table == "filter"
                    && (chain.chain == "INPUT" || chain.chain == "FORWARD")
                    && self.ipt_nft
                {
                    if chain.chain == "INPUT" {
                        has_ip_filter = true;
                    } else {
                        ip_fwd = true;
                    }
                    continue;
                }
                if chain.family == "ip6"
                    && chain.table == "filter"
                    && (chain.chain == "INPUT" || chain.chain == "FORWARD")
                    && self.ip6t_nft
                {
                    if chain.chain == "INPUT" {
                        has_ip6_filter = true;
                    } else {
                        ip6_fwd = true;
                    }
                    continue;
                }
                let out = run_command(
                    &bin,
                    &[
                        "-j".into(),
                        "-a".into(),
                        "list".into(),
                        "chain".into(),
                        chain.family.clone(),
                        chain.table.clone(),
                        chain.chain.clone(),
                    ],
                    "",
                )?;
                let (busy, rules) = parse_nft_rules(&out)?;
                let mut target = chain;
                target.busy = busy;
                let key = target.to_string();
                have.insert(key, rules);
                list.push(target);
            }
        }

        if self.iptables.is_some() && (!self.ipt_nft || has_ip_filter || self.nft.is_none()) {
            let bin = self.iptables.clone().unwrap_or_default();
            if self.nft.is_none() && !self.ipt_nft && !ipt_has_comment(&bin) {
                let fams = find_chain_fams();
                if !fams.is_empty() {
                    self.chain = Some(ChainState {
                        fams,
                        known: HashMap::new(),
                    });
                    return self.chain_targets();
                }
            }
            let out = run_command(&bin, &["-w".into(), "-S".into(), "INPUT".into()], "")?;
            let (target, rules) = parse_iptables(&out, "INPUT");
            have.insert(target.to_string(), rules);
            list.push(target);
            if !self.ipt_nft || ip_fwd || self.nft.is_none() {
                if let Ok(out) =
                    run_command(&bin, &["-w".into(), "-S".into(), "FORWARD".into()], "")
                {
                    let (target, rules) = parse_iptables(&out, "FORWARD");
                    have.insert(target.to_string(), rules);
                    list.push(target);
                }
            }
        }

        if let Some(bin) = self.fwd.clone() {
            let (firewalld_targets, firewalld_have) = self.firewalld_targets(&bin)?;
            list.extend(firewalld_targets);
            for (key, rules) in firewalld_have {
                have.entry(key).or_default().extend(rules);
            }
        }

        if self.ip6tables.is_some() && (!self.ip6t_nft || has_ip6_filter || self.nft.is_none()) {
            let bin = self.ip6tables.clone().unwrap_or_default();
            match run_command(&bin, &["-w".into(), "-S".into(), "INPUT".into()], "") {
                Ok(out) => {
                    let (mut target, rules) = parse_iptables(&out, "INPUT");
                    target.kind = "ip6tables".into();
                    target.family = "ip6".into();
                    have.insert(target.to_string(), rules);
                    list.push(target);
                    if !self.ip6t_nft || ip6_fwd || self.nft.is_none() {
                        if let Ok(out) =
                            run_command(&bin, &["-w".into(), "-S".into(), "FORWARD".into()], "")
                        {
                            let (mut target, rules) = parse_iptables(&out, "FORWARD");
                            target.kind = "ip6tables".into();
                            target.family = "ip6".into();
                            have.insert(target.to_string(), rules);
                            list.push(target);
                        }
                    }
                }
                Err(err) => {
                    if self.iptables.is_none() && self.nft.is_none() && self.fwd.is_none() {
                        return Err(err);
                    }
                }
            }
        }
        Ok((list, have))
    }

    fn add(&mut self, target: &Target, comment: &str, port: &Port) -> Result<(), String> {
        if self.chain.is_some() {
            return self.chain_add(target, comment, port);
        }
        match target.kind.as_str() {
            FWD_KIND => {
                let bin = self
                    .fwd
                    .clone()
                    .ok_or_else(|| ERR_FIREWALLED_NO_CMD.to_string())?;
                return self.fwd_add(&bin, target, comment, port);
            }
            FWD_MISSING => return Err(ERR_FIREWALLED_NO_CMD.into()),
            _ => {}
        }
        if target.kind == "iptables" || target.kind == "ip6tables" {
            let bin = self
                .bin(target)
                .ok_or_else(|| "没有 iptables 命令".to_string())?;
            let mut args = vec!["-w".into(), "-I".into(), target.chain.clone(), "1".into()];
            args.extend(ipt_args(port));
            args.extend([
                "-m".into(),
                "comment".into(),
                "--comment".into(),
                comment.into(),
                "-j".into(),
                "ACCEPT".into(),
            ]);
            return run_command(bin, &args, "").map(|_| ());
        }
        self.add_nft(target, comment, port)
    }

    fn del(&mut self, target: &Target, existing: &Existing) -> Result<(), String> {
        if self.chain.is_some() {
            return self.chain_del(target, existing);
        }
        match target.kind.as_str() {
            FWD_KIND => {
                let bin = self
                    .fwd
                    .clone()
                    .ok_or_else(|| ERR_FIREWALLED_NO_CMD.to_string())?;
                return self.fwd_del(&bin, target, existing);
            }
            FWD_MISSING => return Ok(()),
            _ => {}
        }
        if target.kind == "iptables" || target.kind == "ip6tables" {
            let bin = self
                .bin(target)
                .ok_or_else(|| "没有 iptables 命令".to_string())?;
            let mut args = vec!["-w".into(), "-D".into(), target.chain.clone()];
            args.extend(existing.ref_text.split_whitespace().map(str::to_string));
            return run_command(bin, &args, "").map(|_| ());
        }
        self.del_nft(target, existing)
    }
}

fn ipt_has_comment(bin: &str) -> bool {
    let args = vec!["-m".into(), "comment".into(), "-h".into()];
    match run_command(bin, &args, "") {
        Ok(_) => true,
        Err(err) => !err.contains("comment"),
    }
}

fn nft_match(target: &Target, port: &Port) -> String {
    let mut parts = Vec::new();
    if !port.iface.is_empty() {
        if target.family == "inet" && port.family == "4" {
            parts.push("meta nfproto ipv4".to_string());
        } else if target.family == "inet" && port.family == "6" {
            parts.push("meta nfproto ipv6".to_string());
        }
        let direction = if port.out { "oifname" } else { "iifname" };
        parts.push(format!("{direction} {:?}", port.iface));
        return parts.join(" ");
    }
    match (
        port.addr.as_str(),
        port.family.as_str(),
        target.family.as_str(),
    ) {
        (addr, "6", _) if !addr.is_empty() => parts.push(format!("ip6 daddr {addr}")),
        (addr, _, _) if !addr.is_empty() => parts.push(format!("ip daddr {addr}")),
        (_, "4", "inet") => parts.push("meta nfproto ipv4".into()),
        (_, "6", "inet") => parts.push("meta nfproto ipv6".into()),
        _ => {}
    }
    parts.push(format!("{} dport {}", port.proto, port.port_text()));
    parts.join(" ")
}

fn ipt_args(port: &Port) -> Vec<String> {
    if !port.iface.is_empty() {
        let flag = if port.out { "-o" } else { "-i" };
        return vec![flag.into(), port.iface.clone()];
    }
    let range = if port.last() > port.port {
        format!("{}:{}", port.port, port.last())
    } else {
        port.port.to_string()
    };
    let mut args = vec!["-p".into(), port.proto.clone(), "--dport".into(), range];
    if !port.addr.is_empty() {
        args.push("-d".into());
        args.push(port.addr.clone());
    }
    args
}

fn parse_nft_chains(raw: &str) -> Result<Vec<Target>, String> {
    let doc = parse_json(raw).ok_or_else(|| "解析 nft 输出失败".to_string())?;
    let mut out = Vec::new();
    let Some(items) = doc.get("nftables").and_then(Json::as_array) else {
        return Ok(out);
    };
    for item in items {
        let Some(chain) = item.get("chain") else {
            continue;
        };
        let family = chain.get("family").and_then(Json::as_str).unwrap_or("");
        let table = chain.get("table").and_then(Json::as_str).unwrap_or("");
        let name = chain.get("name").and_then(Json::as_str).unwrap_or("");
        let hook = chain.get("hook").and_then(Json::as_str).unwrap_or("");
        let kind = chain.get("type").and_then(Json::as_str).unwrap_or("");
        let prio = chain.get("prio").and_then(Json::as_i64).unwrap_or(0);
        let policy = chain.get("policy").and_then(Json::as_str).unwrap_or("");
        if (hook != "input" && hook != "forward") || kind != "filter" {
            continue;
        }
        if !matches!(family, "ip" | "ip6" | "inet") {
            continue;
        }
        if family == "inet" && table == "gately" {
            continue;
        }
        if hook == "forward" && prio < 0 {
            continue;
        }
        if !safe_name(table) || !safe_name(name) {
            continue;
        }
        out.push(Target::nft(family, table, name, hook, policy));
    }
    Ok(out)
}

fn parse_nft_rules(raw: &str) -> Result<(bool, Vec<Existing>), String> {
    let doc = parse_json(raw).ok_or_else(|| "解析 nft 输出失败".to_string())?;
    let mut busy = false;
    let mut rules = Vec::new();
    let Some(items) = doc.get("nftables").and_then(Json::as_array) else {
        return Ok((busy, rules));
    };
    for item in items {
        let Some(rule) = item.get("rule") else {
            continue;
        };
        let comment = rule.get("comment").and_then(Json::as_str).unwrap_or("");
        if comment.starts_with(COMMENT_PREFIX) {
            let handle = rule.get("handle").and_then(Json::as_i64).unwrap_or(0);
            rules.push(Existing {
                comment: comment.to_string(),
                ref_text: handle.to_string(),
            });
        } else {
            busy = true;
        }
    }
    Ok((busy, rules))
}

fn parse_iptables(output: &str, chain_name: &str) -> (Target, Vec<Existing>) {
    let mut target = Target::iptables(chain_name);
    let mut rules = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 || fields[1] != chain_name {
            continue;
        }
        match fields[0] {
            "-P" => {
                if let Some(policy) = fields.get(2) {
                    target.policy = policy.to_ascii_lowercase();
                }
            }
            "-A" => {
                let mut comment = String::new();
                for pair in fields.windows(2) {
                    if pair[0] == "--comment" {
                        comment = pair[1].trim_matches('"').to_string();
                    }
                }
                if comment.starts_with(COMMENT_PREFIX) {
                    let ref_text = fields[2..]
                        .iter()
                        .map(|part| part.trim_matches('"'))
                        .collect::<Vec<_>>()
                        .join(" ");
                    rules.push(Existing { comment, ref_text });
                } else {
                    target.busy = true;
                }
            }
            _ => {}
        }
    }
    (target, rules)
}

fn has_firewalld_table(chains: &[Target]) -> bool {
    chains
        .iter()
        .any(|chain| chain.family == "inet" && chain.table == "firewalld")
}

fn look_firewall_cmd() -> Option<String> {
    look_path("firewall-cmd", FIREWALL_CMD_PATHS)
}

fn fwd_running(bin: &str) -> bool {
    run_command(bin, &["--state".into()], "").is_ok_and(|out| out.trim() == "running")
}

fn parse_active_zones(output: &str) -> Vec<String> {
    output
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with(' ') && !line.starts_with('\t'))
        .map(|line| {
            line.trim()
                .trim_end_matches(" (default)")
                .trim()
                .to_string()
        })
        .filter(|line| !line.is_empty())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct FwdEntry {
    comment: String,
    zone: String,
    rule: String,
    iface: bool,
}

#[derive(Debug, Default)]
struct FwdStore {
    path: PathBuf,
    entries: Vec<FwdEntry>,
    loaded: bool,
}

fn fwd_state() -> &'static Mutex<FwdStore> {
    FWD_STATE.get_or_init(|| Mutex::new(FwdStore::default()))
}

fn set_firewalld_state_dir(dir: impl AsRef<Path>) {
    let path = dir.as_ref().join("fwopen-firewalld.json");
    if let Ok(mut state) = fwd_state().lock() {
        state.path = path;
        state.entries.clear();
        state.loaded = false;
    }
}

impl FwdStore {
    fn load(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;
        if self.path.as_os_str().is_empty() {
            return;
        }
        let Ok(bytes) = fs::read(&self.path) else {
            return;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            return;
        };
        let Some(Json::Array(items)) = parse_json(&text) else {
            return;
        };
        self.entries = items.iter().filter_map(fwd_entry_from_json).collect();
    }

    fn save(&self) {
        if self.path.as_os_str().is_empty() {
            return;
        }
        if self.entries.is_empty() {
            let _ = fs::remove_file(&self.path);
            return;
        }
        let text = encode_fwd_entries(&self.entries);
        if fs::write(&self.path, text).is_ok() {
            protect_file(&self.path);
        }
    }

    fn list(&mut self) -> Vec<FwdEntry> {
        self.load();
        self.entries.clone()
    }

    fn add(&mut self, entry: FwdEntry) {
        self.load();
        if !self.entries.contains(&entry) {
            self.entries.push(entry);
            self.save();
        }
    }

    fn remove(&mut self, entry: &FwdEntry) {
        self.load();
        self.entries.retain(|existing| existing != entry);
        self.save();
    }
}

fn fwd_entry_from_json(value: &Json) -> Option<FwdEntry> {
    Some(FwdEntry {
        comment: value.get("comment")?.as_str()?.to_string(),
        zone: value.get("zone")?.as_str()?.to_string(),
        rule: value.get("rule")?.as_str()?.to_string(),
        iface: value.get("iface").and_then(Json::as_bool).unwrap_or(false),
    })
}

fn json_quote(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn encode_fwd_entries(entries: &[FwdEntry]) -> String {
    let mut out = String::from("[\n");
    for (index, entry) in entries.iter().enumerate() {
        out.push_str("  {\n");
        out.push_str(&format!(
            "    \"comment\": {},\n",
            json_quote(&entry.comment)
        ));
        out.push_str(&format!("    \"zone\": {},\n", json_quote(&entry.zone)));
        out.push_str(&format!("    \"rule\": {}", json_quote(&entry.rule)));
        if entry.iface {
            out.push_str(",\n    \"iface\": true\n");
        } else {
            out.push('\n');
        }
        out.push_str("  }");
        if index + 1 < entries.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("]\n");
    out
}

fn protect_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn fwd_rich(port: &Port) -> String {
    let mut parts = Vec::new();
    match port.family.as_str() {
        "4" => parts.push("family=\"ipv4\"".to_string()),
        "6" => parts.push("family=\"ipv6\"".to_string()),
        _ => {}
    }
    if !port.addr.is_empty() {
        parts.push(format!("destination address=\"{}\"", port.addr));
    }
    parts.push(format!(
        "port port=\"{}\" protocol=\"{}\"",
        port.port_text(),
        port.proto
    ));
    parts.push("accept".into());
    format!("rule {}", parts.join(" "))
}

impl CmdBackend {
    fn firewalld_targets(&mut self, bin: &str) -> BackendResult {
        let default_zone = run_command(bin, &["--get-default-zone".into()], "")?;
        let mut zones = vec![default_zone.trim().to_string()];
        if let Ok(out) = run_command(bin, &["--get-active-zones".into()], "") {
            zones.extend(parse_active_zones(&out));
        }
        let mut list = Vec::new();
        let mut seen = HashSet::new();
        for zone in zones {
            if zone.is_empty()
                || zone == FWD_TRUSTED
                || !seen.insert(zone.clone())
                || !safe_name(&zone)
            {
                continue;
            }
            list.push(Target::firewalld(&zone, "input"));
        }
        list.push(Target::firewalld(FWD_TRUSTED, "iface"));

        let mut current: HashMap<String, HashSet<String>> = HashMap::new();
        for target in &list {
            let args = if target.chain == FWD_TRUSTED {
                vec![
                    format!("--zone={}", target.chain),
                    "--list-interfaces".into(),
                ]
            } else {
                vec![
                    format!("--zone={}", target.chain),
                    "--list-rich-rules".into(),
                ]
            };
            let out = run_command(bin, &args, "")?;
            let set = if target.chain == FWD_TRUSTED {
                out.split_whitespace().map(str::to_string).collect()
            } else {
                out.lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(str::to_string)
                    .collect()
            };
            current.insert(target.chain.clone(), set);
        }

        let mut have: HashMap<String, Vec<Existing>> = HashMap::new();
        let entries = fwd_state()
            .lock()
            .map_err(|_| "firewalld 状态不可用".to_string())?
            .list();
        for entry in entries {
            let Some(set) = current.get(&entry.zone) else {
                self.fwd_remove(bin, &entry)?;
                fwd_state()
                    .lock()
                    .map_err(|_| "firewalld 状态不可用".to_string())?
                    .remove(&entry);
                continue;
            };
            if !set.contains(&entry.rule) {
                fwd_state()
                    .lock()
                    .map_err(|_| "firewalld 状态不可用".to_string())?
                    .remove(&entry);
                continue;
            }
            have.entry(Target::firewalld_key(&entry.zone))
                .or_default()
                .push(Existing {
                    comment: entry.comment,
                    ref_text: entry.rule,
                });
        }
        Ok((list, have))
    }

    fn fwd_add(
        &mut self,
        bin: &str,
        target: &Target,
        comment: &str,
        port: &Port,
    ) -> Result<(), String> {
        let mut entry = FwdEntry {
            comment: comment.to_string(),
            zone: target.chain.clone(),
            rule: String::new(),
            iface: false,
        };
        let flag = if !port.iface.is_empty() {
            entry.rule = port.iface.clone();
            entry.iface = true;
            format!("--add-interface={}", port.iface)
        } else {
            entry.rule = fwd_rich(port);
            format!("--add-rich-rule={}", entry.rule)
        };
        let args = vec![format!("--zone={}", target.chain), flag];
        if let Err(err) = run_command(bin, &args, "") {
            if err.contains("ZONE_CONFLICT") {
                return Err(format!(
                    "网卡 {} 已绑定到 firewalld 的其他区域，请在该区域中放行，或用 firewall-cmd 把它移到 trusted 区域",
                    port.iface
                ));
            }
            return Err(err);
        }
        fwd_state()
            .lock()
            .map_err(|_| "firewalld 状态不可用".to_string())?
            .add(entry);
        Ok(())
    }

    fn fwd_del(&mut self, bin: &str, target: &Target, existing: &Existing) -> Result<(), String> {
        let entry = FwdEntry {
            comment: existing.comment.clone(),
            zone: target.chain.clone(),
            rule: existing.ref_text.clone(),
            iface: target.chain == FWD_TRUSTED,
        };
        {
            let mut state = fwd_state()
                .lock()
                .map_err(|_| "firewalld 状态不可用".to_string())?;
            state.remove(&entry);
            let shared = state
                .list()
                .iter()
                .any(|other| other.zone == entry.zone && other.rule == entry.rule);
            if shared {
                return Ok(());
            }
        }
        self.fwd_remove(bin, &entry)
    }

    fn fwd_remove(&self, bin: &str, entry: &FwdEntry) -> Result<(), String> {
        let args = if entry.iface {
            vec![
                format!("--zone={}", entry.zone),
                format!("--remove-interface={}", entry.rule),
            ]
        } else {
            vec![
                format!("--zone={}", entry.zone),
                format!("--remove-rich-rule={}", entry.rule),
            ]
        };
        run_command(bin, &args, "").map(|_| ())
    }
}

const CHAIN_PREFIX: &str = "GTLY_OPEN_";
const SYN_O_INPUT: &str = "PRIMITIVE_INPUT";

#[derive(Debug, Clone)]
struct ChainFam {
    v6: bool,
    bin: String,
    save: String,
    input: String,
}

impl ChainFam {
    fn builtin(&self) -> &str {
        if self.input.is_empty() {
            "INPUT"
        } else {
            &self.input
        }
    }

    fn kind(&self) -> &'static str {
        if self.v6 {
            "ip6tables"
        } else {
            "iptables"
        }
    }
}

#[derive(Debug, Default)]
struct ChainState {
    fams: Vec<ChainFam>,
    known: HashMap<String, Vec<String>>,
}

fn chain_name() -> String {
    let instance = INSTANCE.lock().map_or_else(
        |_| "default".to_string(),
        |guard| {
            if guard.is_empty() {
                "default".to_string()
            } else {
                guard.clone()
            }
        },
    );
    format!("{CHAIN_PREFIX}{instance}")
}

fn legacy_candidates(name: &str) -> Vec<String> {
    ["/usr/sbin", "/sbin", "/usr/bin"]
        .iter()
        .map(|dir| format!("{dir}/{name}"))
        .collect()
}

fn find_chain_fams() -> Vec<ChainFam> {
    let mut out = Vec::new();
    for v6 in [false, true] {
        let name = if v6 { "ip6tables" } else { "iptables" };
        let mut fam = ChainFam {
            v6,
            bin: String::new(),
            save: String::new(),
            input: String::new(),
        };
        let legacy = format!("{name}-legacy");
        let candidates = legacy_candidates(&legacy);
        if let Some(path) = look_path(&legacy, &candidates) {
            fam.bin = path;
            let save_name = format!("{legacy}-save");
            fam.save = look_path(&save_name, &legacy_candidates(&save_name)).unwrap_or_default();
        } else if let Some(path) = look_path(name, &legacy_candidates(name)) {
            let version = run_command(&path, &["-V".into()], "").unwrap_or_default();
            if !version.contains("nf_tables") {
                fam.bin = path;
                let save_name = format!("{name}-save");
                fam.save =
                    look_path(&save_name, &legacy_candidates(&save_name)).unwrap_or_default();
            }
        }
        if fam.bin.is_empty() || fam.save.is_empty() {
            continue;
        }
        let args = vec!["-w".into(), "-S".into(), SYN_O_INPUT.into()];
        if run_command(&fam.bin, &args, "").is_ok() {
            fam.input = SYN_O_INPUT.into();
        }
        out.push(fam);
    }
    out
}

#[derive(Debug, Default)]
struct SavedTable {
    policy: String,
    input: Vec<String>,
    own: Vec<String>,
    has_own: bool,
    jump_pos: isize,
    jumps: usize,
}

fn parse_saved_filter(output: &str, own_chain: &str) -> SavedTable {
    let mut table = SavedTable {
        jump_pos: -1,
        ..SavedTable::default()
    };
    let jump = format!("-j {own_chain}");
    for line in output.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix(":INPUT ") {
            if let Some(policy) = rest.split_whitespace().next() {
                table.policy = policy.to_ascii_lowercase();
            }
        } else if line.starts_with(&format!(":{own_chain} ")) {
            table.has_own = true;
        } else if let Some(args) = line.strip_prefix("-A INPUT ") {
            if args == jump {
                if table.jump_pos < 0 {
                    table.jump_pos = table.input.len() as isize;
                }
                table.jumps += 1;
            }
            table.input.push(args.to_string());
        } else if let Some(args) = line.strip_prefix(&format!("-A {own_chain} ")) {
            table.own.push(args.to_string());
        }
    }
    table
}

impl SavedTable {
    fn jump_ok(&self) -> bool {
        if self.jumps != 1 || self.jump_pos < 0 {
            return false;
        }
        self.input[..self.jump_pos as usize].iter().all(|rule| {
            let fields: Vec<&str> = rule.split_whitespace().collect();
            fields.len() == 2 && fields[0] == "-j" && fields[1].starts_with(CHAIN_PREFIX)
        })
    }

    fn busy(&self, own_chain: &str) -> bool {
        let jump = format!("-j {own_chain}");
        self.input.iter().any(|rule| rule != &jump)
    }
}

fn rule_key(v6: bool, args: &str) -> String {
    let fields: Vec<&str> = args.split_whitespace().collect();
    let mut proto = String::new();
    let mut port = String::new();
    let mut addr = String::new();
    let mut iface = String::new();
    for pair in fields.windows(2) {
        match pair[0] {
            "-i" => iface = format!("i{}", pair[1]),
            "-o" => iface = format!("o{}", pair[1]),
            "-p" => proto = pair[1].to_string(),
            "--dport" => port = pair[1].to_string(),
            "-d" => {
                addr = pair[1]
                    .trim_end_matches("/32")
                    .trim_end_matches("/128")
                    .to_string()
            }
            _ => {}
        }
    }
    format!(
        "{}|{}|{}|{}|{}",
        if v6 { "6" } else { "4" },
        proto,
        port,
        addr,
        iface
    )
}

fn port_key(v6: bool, port: &Port) -> String {
    rule_key(v6, &ipt_args(port).join(" "))
}

impl CmdBackend {
    fn chain_targets(&mut self) -> BackendResult {
        let Some(state) = self.chain.as_ref() else {
            return Ok((Vec::new(), HashMap::new()));
        };
        let fams = state.fams.clone();
        let known = state.known.clone();
        let own = chain_name();
        let mut list = Vec::new();
        let mut have: HashMap<String, Vec<Existing>> = HashMap::new();
        for (index, fam) in fams.iter().enumerate() {
            let out = match run_command(&fam.save, &["-t".into(), "filter".into()], "") {
                Ok(out) => out,
                Err(_) if fam.v6 && index > 0 => continue,
                Err(err) => return Err(err),
            };
            let table = parse_saved_filter(&out, &own);
            let mut target = Target::iptables("INPUT");
            target.family = if fam.v6 { "ip6" } else { "ip" }.into();
            target.kind = fam.kind().into();
            target.policy = table.policy.clone();
            target.busy = table.busy(&own);
            if !table.own.is_empty() && !table.jump_ok() {
                self.fix_chain_jump(fam, &own, table.jumps)?;
            }
            let mut used: HashMap<String, usize> = HashMap::new();
            for args in &table.own {
                let key = rule_key(fam.v6, args);
                let position = used.entry(key.clone()).or_default();
                let known_comment = known
                    .get(&key)
                    .and_then(|comments| comments.get(*position))
                    .cloned();
                *position += 1;
                let comment =
                    known_comment.unwrap_or_else(|| format!("{}{}:{}", own_prefix(), "?", key));
                have.entry(target.to_string()).or_default().push(Existing {
                    comment,
                    ref_text: args.clone(),
                });
            }
            list.push(target);
        }
        Ok((list, have))
    }

    fn fix_chain_jump(&self, fam: &ChainFam, own: &str, jumps: usize) -> Result<(), String> {
        for _ in 0..jumps {
            run_command(
                &fam.bin,
                &[
                    "-w".into(),
                    "-D".into(),
                    fam.builtin().into(),
                    "-j".into(),
                    own.into(),
                ],
                "",
            )?;
        }
        run_command(
            &fam.bin,
            &[
                "-w".into(),
                "-I".into(),
                fam.builtin().into(),
                "1".into(),
                "-j".into(),
                own.into(),
            ],
            "",
        )
        .map(|_| ())
    }

    fn chain_add(&mut self, target: &Target, comment: &str, port: &Port) -> Result<(), String> {
        let Some(state) = self.chain.as_mut() else {
            return Ok(());
        };
        let Some(fam) = state
            .fams
            .iter()
            .find(|fam| fam.kind() == target.kind)
            .cloned()
        else {
            return Err(format!("没有 {} 命令", target.kind));
        };
        let own = chain_name();
        let out = run_command(&fam.save, &["-t".into(), "filter".into()], "")?;
        let table = parse_saved_filter(&out, &own);
        if !table.has_own {
            run_command(&fam.bin, &["-w".into(), "-N".into(), own.clone()], "")?;
        }
        if !table.jump_ok() {
            self.fix_chain_jump(&fam, &own, table.jumps)?;
        }
        let mut args = vec!["-w".into(), "-A".into(), own];
        args.extend(ipt_args(port));
        args.extend(["-j".into(), "ACCEPT".into()]);
        run_command(&fam.bin, &args, "")?;
        let key = port_key(fam.v6, port);
        if let Some(state) = self.chain.as_mut() {
            state
                .known
                .entry(key)
                .or_default()
                .push(comment.to_string());
        }
        Ok(())
    }

    fn chain_del(&mut self, target: &Target, existing: &Existing) -> Result<(), String> {
        let Some(state) = self.chain.as_ref() else {
            return Ok(());
        };
        let Some(fam) = state
            .fams
            .iter()
            .find(|fam| fam.kind() == target.kind)
            .cloned()
        else {
            return Err(format!("没有 {} 命令", target.kind));
        };
        let mut args = vec!["-w".into(), "-D".into(), chain_name()];
        args.extend(existing.ref_text.split_whitespace().map(str::to_string));
        run_command(&fam.bin, &args, "")?;
        let key = rule_key(fam.v6, &existing.ref_text);
        if let Some(state) = self.chain.as_mut() {
            if let Some(comments) = state.known.get_mut(&key) {
                if let Some(position) = comments.iter().position(|item| item == &existing.comment) {
                    comments.remove(position);
                } else if !comments.is_empty() {
                    comments.remove(0);
                }
                if comments.is_empty() {
                    state.known.remove(&key);
                }
            }
        }
        self.drop_empty_chain(&fam);
        Ok(())
    }

    fn drop_empty_chain(&self, fam: &ChainFam) {
        let own = chain_name();
        let Ok(out) = run_command(&fam.save, &["-t".into(), "filter".into()], "") else {
            return;
        };
        let table = parse_saved_filter(&out, &own);
        if !table.has_own || !table.own.is_empty() {
            return;
        }
        for _ in 0..table.jumps {
            let args = vec![
                "-w".into(),
                "-D".into(),
                fam.builtin().into(),
                "-j".into(),
                own.clone(),
            ];
            if run_command(&fam.bin, &args, "").is_err() {
                return;
            }
        }
        let _ = run_command(&fam.bin, &["-w".into(), "-X".into(), own], "");
    }
}

// 极简 JSON 解析器：只依赖标准库，覆盖 nft 输出与 fwopen-firewalld.json 所需的对象、数组、
// 字符串、整数与布尔值。
#[derive(Debug, Clone)]
enum Json {
    Null,
    Bool(bool),
    Number(i64),
    String(String),
    Array(Vec<Json>),
    Object(HashMap<String, Json>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Object(map) => map.get(key),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::String(text) => Some(text),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Number(value) => Some(*value),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(value) => Some(*value),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Array(items) => Some(items),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(text: &str) -> Option<Json> {
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.value()?;
    parser.skip_ws();
    (parser.pos == parser.bytes.len()).then_some(value)
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn value(&mut self) -> Option<Json> {
        self.skip_ws();
        match self.peek()? {
            b'{' => self.object(),
            b'[' => self.array(),
            b'"' => self.string().map(Json::String),
            b't' => {
                self.literal(b"true")?;
                Some(Json::Bool(true))
            }
            b'f' => {
                self.literal(b"false")?;
                Some(Json::Bool(false))
            }
            b'n' => {
                self.literal(b"null")?;
                Some(Json::Null)
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn literal(&mut self, word: &[u8]) -> Option<()> {
        if self.bytes.get(self.pos..self.pos + word.len())? == word {
            self.pos += word.len();
            Some(())
        } else {
            None
        }
    }

    fn number(&mut self) -> Option<Json> {
        let start = self.pos;
        while let Some(byte) = self.peek() {
            if byte.is_ascii_digit() || matches!(byte, b'-' | b'+' | b'.' | b'e' | b'E') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        Some(Json::Number(text.parse::<i64>().unwrap_or(0)))
    }

    fn string(&mut self) -> Option<String> {
        if self.peek()? != b'"' {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let escaped = self.peek()?;
                    self.pos += 1;
                    match escaped {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xd800..=0xdbff).contains(&first)
                                && self.bytes.get(self.pos..self.pos + 2) == Some(&b"\\u"[..])
                            {
                                self.pos += 2;
                                let second = self.hex4()?;
                                if (0xdc00..=0xdfff).contains(&second) {
                                    0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
                                } else {
                                    0xfffd
                                }
                            } else {
                                first
                            };
                            out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                        }
                        _ => return None,
                    }
                }
                _ => {
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).ok()?;
                    let ch = rest.chars().next()?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        None
    }

    fn hex4(&mut self) -> Option<u32> {
        let text = std::str::from_utf8(self.bytes.get(self.pos..self.pos + 4)?).ok()?;
        self.pos += 4;
        u32::from_str_radix(text, 16).ok()
    }

    fn array(&mut self) -> Option<Json> {
        self.pos += 1;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek()? == b']' {
                self.pos += 1;
                return Some(Json::Array(items));
            }
            items.push(self.value()?);
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(Json::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn object(&mut self) -> Option<Json> {
        self.pos += 1;
        let mut map = HashMap::new();
        loop {
            self.skip_ws();
            if self.peek()? == b'}' {
                self.pos += 1;
                return Some(Json::Object(map));
            }
            let key = self.string()?;
            self.skip_ws();
            if self.peek()? != b':' {
                return None;
            }
            self.pos += 1;
            let value = self.value()?;
            map.insert(key, value);
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(Json::Object(map));
                }
                _ => return None,
            }
        }
    }
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(data: &[u8]) -> String {
    let mut hash = [
        0x6a09e667_u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    let bit_len = (data.len() as u64) * 8;
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.as_chunks::<64>().0 {
        let mut words = [0_u32; 64];
        for (index, word) in words.iter_mut().enumerate().take(16) {
            let offset = index * 4;
            *word = u32::from_be_bytes([
                chunk[offset],
                chunk[offset + 1],
                chunk[offset + 2],
                chunk[offset + 3],
            ]);
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let mut a = hash[0];
        let mut b = hash[1];
        let mut c = hash[2];
        let mut d = hash[3];
        let mut e = hash[4];
        let mut f = hash[5];
        let mut g = hash[6];
        let mut h = hash[7];
        for (index, word) in words.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choice = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(SHA256_K[index])
                .wrapping_add(*word);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        hash[0] = hash[0].wrapping_add(a);
        hash[1] = hash[1].wrapping_add(b);
        hash[2] = hash[2].wrapping_add(c);
        hash[3] = hash[3].wrapping_add(d);
        hash[4] = hash[4].wrapping_add(e);
        hash[5] = hash[5].wrapping_add(f);
        hash[6] = hash[6].wrapping_add(g);
        hash[7] = hash[7].wrapping_add(h);
    }
    let mut out = String::with_capacity(64);
    for value in hash {
        out.push_str(&format!("{value:08x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    type Rules = Arc<Mutex<HashMap<String, Vec<Existing>>>>;

    struct RecordingBackend {
        chains: Vec<Target>,
        rules: Rules,
        add_err: Option<String>,
        next: u32,
    }

    impl Backend for RecordingBackend {
        fn targets(&mut self) -> BackendResult {
            let rules = self
                .rules
                .lock()
                .map_err(|_| "rules unavailable".to_string())?
                .clone();
            Ok((self.chains.clone(), rules))
        }

        fn add(&mut self, target: &Target, comment: &str, _: &Port) -> Result<(), String> {
            if let Some(err) = &self.add_err {
                return Err(err.clone());
            }
            self.next += 1;
            let reference = char::from_u32('a' as u32 + self.next)
                .unwrap_or('?')
                .to_string();
            self.rules
                .lock()
                .map_err(|_| "rules unavailable".to_string())?
                .entry(target.to_string())
                .or_default()
                .push(Existing {
                    comment: comment.to_string(),
                    ref_text: reference,
                });
            Ok(())
        }

        fn del(&mut self, target: &Target, existing: &Existing) -> Result<(), String> {
            let mut rules = self
                .rules
                .lock()
                .map_err(|_| "rules unavailable".to_string())?;
            let entries = rules
                .get_mut(&target.to_string())
                .ok_or_else(|| "not found".to_string())?;
            let position = entries
                .iter()
                .position(|rule| rule.ref_text == existing.ref_text)
                .ok_or_else(|| "not found".to_string())?;
            entries.remove(position);
            Ok(())
        }
    }

    fn test_manager(backend: RecordingBackend) -> (Arc<Manager>, Rules) {
        let rules = backend.rules.clone();
        let manager = Arc::new(Manager {
            mu: Mutex::new(HashMap::new()),
            run: Mutex::new(()),
            be: Mutex::new(Box::new(backend)),
            looping: Mutex::new(true),
        });
        (manager, rules)
    }

    fn comments(rules: &Rules, key: &str) -> Vec<String> {
        rules
            .lock()
            .unwrap()
            .get(key)
            .map(|entries| entries.iter().map(|entry| entry.comment.clone()).collect())
            .unwrap_or_default()
    }

    fn rule_count(rules: &Rules, key: &str) -> usize {
        rules.lock().unwrap().get(key).map_or(0, Vec::len)
    }

    #[test]
    fn sha_matches_known_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn normalizes_ports_and_interfaces() {
        let ports = normalize(vec![
            Port::new("TCP", 443),
            Port::new("tcp", 443),
            Port::new("udp", 0),
            Port::new("icmp", 80),
            Port {
                iface: "tun0".into(),
                family: "9".into(),
                ..Port::iface("tun0")
            },
            Port::iface("bad iface"),
        ]);
        assert_eq!(ports.len(), 2);
        let tcp = ports.iter().find(|port| port.proto == "tcp").unwrap();
        assert_eq!(tcp.port, 443);
        let iface = ports.iter().find(|port| !port.iface.is_empty()).unwrap();
        assert_eq!(iface.iface, "tun0");
        assert!(iface.family.is_empty());
    }

    #[test]
    fn comments_are_scoped_to_instance_and_owner() {
        let port = Port::new("udp", 5000);
        let first = comment_with_instance("stun:a", &port, "aaaaaaaa");
        let second = comment_with_instance("stun:a", &port, "bbbbbbbb");
        assert_ne!(first, second);
        assert_eq!(first, "gately-open:aaaaaaaa:stun:a:udp-5000");
    }

    #[test]
    fn manager_adds_restores_and_removes_rules() {
        let mut fw4 = Target::nft("inet", "fw4", "input", "input", "accept");
        fw4.busy = true;
        let idle = Target::nft("ip", "other", "input", "input", "accept");
        let rules: Rules = Arc::new(Mutex::new(HashMap::new()));
        rules.lock().unwrap().insert(
            fw4.to_string(),
            vec![Existing {
                comment: comment_with_instance("stun:old", &Port::tcp(1000), "default"),
                ref_text: "z".into(),
            }],
        );
        let backend = RecordingBackend {
            chains: vec![fw4.clone(), idle.clone()],
            rules: rules.clone(),
            add_err: None,
            next: 0,
        };
        let (manager, rules) = test_manager(backend);
        let instance = own_prefix();
        let owner = "stun:k1";
        let (status, ok) = manager.set(
            owner,
            vec![
                Port::tcp(34811),
                Port::new("TCP", 34811),
                Port::new("udp", 0),
            ],
            None,
        );
        assert!(ok);
        assert!(status.contains("TCP 34811"));
        assert!(status.contains("nftables inet fw4 input"));
        let expected = format!("{instance}{owner}:tcp-34811");
        assert_eq!(comments(&rules, &fw4.to_string()), vec![expected]);
        assert_eq!(rule_count(&rules, &idle.to_string()), 0);

        manager.set(owner, vec![Port::tcp(34811)], None);
        assert_eq!(rule_count(&rules, &fw4.to_string()), 1);

        rules.lock().unwrap().remove(&fw4.to_string());
        manager.reconcile(true);
        assert_eq!(rule_count(&rules, &fw4.to_string()), 1);

        manager.clear(owner);
        assert!(comments(&rules, &fw4.to_string()).is_empty());
        assert_eq!(manager.status(owner), "");
    }

    #[test]
    fn manager_reports_failures_and_no_firewall() {
        let backend = RecordingBackend {
            chains: Vec::new(),
            rules: Arc::new(Mutex::new(HashMap::new())),
            add_err: None,
            next: 0,
        };
        let (manager, _) = test_manager(backend);
        let (status, ok) = manager.set("a", vec![Port::udp(5000)], None);
        assert!(ok);
        assert!(status.contains("无需放行"));

        let mut ipt = Target::iptables("INPUT");
        ipt.policy = "drop".into();
        let backend = RecordingBackend {
            chains: vec![ipt],
            rules: Arc::new(Mutex::new(HashMap::new())),
            add_err: Some("boom".into()),
            next: 0,
        };
        let (manager, _) = test_manager(backend);
        let (status, ok) = manager.set("a", vec![Port::udp(5000)], None);
        assert!(!ok);
        assert!(status.contains("失败"));
        assert!(status.contains("boom"));
    }

    #[test]
    fn group_want_and_clear_all() {
        let mut fw4 = Target::nft("inet", "fw4", "input", "input", "accept");
        fw4.busy = true;
        let backend = RecordingBackend {
            chains: vec![fw4.clone()],
            rules: Arc::new(Mutex::new(HashMap::new())),
            add_err: None,
            next: 0,
        };
        let (manager, rules) = test_manager(backend);
        let group = Group::with_manager("web", manager);
        group.want("a", vec![Port::udp(5000)], None);
        group.want("b", vec![Port::tcp(22)], None);
        wait_idle(&group);
        assert_eq!(rule_count(&rules, &fw4.to_string()), 2);

        group.want("a", vec![], None);
        wait_idle(&group);
        assert_eq!(rule_count(&rules, &fw4.to_string()), 1);
        assert_eq!(group.status("a"), "");

        group.clear_all();
        wait_idle(&group);
        assert_eq!(rule_count(&rules, &fw4.to_string()), 0);
    }

    fn wait_idle(group: &Group) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let idle = group
                .state
                .lock()
                .is_ok_and(|state| !state.running && state.pending.is_empty());
            if idle {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        panic!("Group 未在 3 秒内处理完");
    }

    #[test]
    fn for_listen_covers_families_and_ranges() {
        let ports = for_listen("tcp6", "::", &[443, 444, 80]);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].port, 80);
        assert_eq!(ports[1].port, 443);
        assert_eq!(ports[1].end, 444);
        assert_eq!(ports[0].family, "6");
        assert!(for_listen("tcp", "127.0.0.1", &[80]).is_empty());
        assert_eq!(for_listen("udp", "10.0.0.1", &[53])[0].addr, "10.0.0.1");
    }

    #[test]
    fn firewalld_helpers_match_go_output() {
        assert_eq!(
            fwd_rich(&Port::tcp(34101)),
            "rule port port=\"34101\" protocol=\"tcp\" accept"
        );
        let mut port = Port::new("udp", 8000);
        port.end = 8010;
        port.family = "4".into();
        port.addr = "10.1.2.3".into();
        assert_eq!(
            fwd_rich(&port),
            "rule family=\"ipv4\" destination address=\"10.1.2.3\" port port=\"8000-8010\" protocol=\"udp\" accept"
        );
        let zones = parse_active_zones("public (default)\n  interfaces: eth0\nlibvirt\n");
        assert_eq!(zones, vec!["public", "libvirt"]);
    }

    #[test]
    fn firewalld_state_round_trip() {
        static LOCK: Mutex<()> = Mutex::new(());
        let _guard = LOCK.lock().unwrap();
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-fwopen-{unique}"));
        fs::create_dir_all(&dir).unwrap();
        set_firewalld_state_dir(&dir);
        let entry = FwdEntry {
            comment: "gately-open:default:a:tcp-80".into(),
            zone: "public".into(),
            rule: fwd_rich(&Port::tcp(80)),
            iface: false,
        };
        fwd_state().lock().unwrap().add(entry.clone());
        let path = dir.join("fwopen-firewalld.json");
        assert!(path.exists());
        {
            let mut state = fwd_state().lock().unwrap();
            state.loaded = false;
            assert_eq!(state.list(), vec![entry.clone()]);
            state.remove(&entry);
        }
        assert!(!path.exists());
        set_firewalld_state_dir(Path::new(""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_nft_and_iptables_output() {
        let chains = r#"{"nftables":[{"metainfo":{"version":"1.0.6"}},
            {"chain":{"family":"inet","table":"fw4","name":"input","handle":1,"type":"filter","hook":"input","prio":0,"policy":"accept"}},
            {"chain":{"family":"inet","table":"fw4","name":"input_wan","handle":2}},
            {"chain":{"family":"inet","table":"gately","name":"input","type":"filter","hook":"input","prio":-10,"policy":"accept"}},
            {"chain":{"family":"ip6","table":"x","name":"input","type":"filter","hook":"input","policy":"drop"}},
            {"chain":{"family":"inet","table":"firewalld","name":"filter_INPUT","type":"filter","hook":"input","prio":10,"policy":"accept"}},
            {"chain":{"family":"ip","table":"nat","name":"PREROUTING","type":"nat","hook":"prerouting","policy":"accept"}}]}"#;
        let list = parse_nft_chains(chains).unwrap();
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].table, "fw4");
        assert_eq!(list[1].family, "ip6");
        assert_eq!(list[2].chain, "filter_INPUT");
        let rules = r#"{"nftables":[{"metainfo":{}},
            {"rule":{"family":"inet","table":"fw4","chain":"input","handle":7,"comment":"gately-open:stun:k:tcp:1","expr":[]}},
            {"rule":{"family":"inet","table":"fw4","chain":"input","handle":8,"comment":"!fw4: Handle traffic","expr":[]}}]}"#;
        let (busy, rules) = parse_nft_rules(rules).unwrap();
        assert!(busy);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].ref_text, "7");

        let iptables = "-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 34811 -m comment --comment \"gately-open:stun:k:tcp:34811\" -j ACCEPT\n-A INPUT -i lo -j ACCEPT\n";
        let (target, rules) = parse_iptables(iptables, "INPUT");
        assert_eq!(target.policy, "drop");
        assert!(target.busy);
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0].ref_text,
            "-p tcp -m tcp --dport 34811 -m comment --comment gately-open:stun:k:tcp:34811 -j ACCEPT"
        );
    }

    #[test]
    fn parses_saved_filter_and_rule_keys() {
        let out = ":INPUT ACCEPT [0:0]\n:GTLY_OPEN_abcd - [0:0]\n-A INPUT -j GTLY_OPEN_abcd\n-A GTLY_OPEN_abcd -p tcp -m tcp --dport 443 -j ACCEPT\n";
        let table = parse_saved_filter(out, "GTLY_OPEN_abcd");
        assert!(table.has_own);
        assert!(table.jump_ok());
        assert!(!table.busy("GTLY_OPEN_abcd"));
        assert_eq!(table.own.len(), 1);
        assert_eq!(rule_key(false, &table.own[0]), "4|tcp|443||");
    }
}
