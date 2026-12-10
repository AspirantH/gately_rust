//! Go 版 `internal/knockgate` 的进程内敲门授权登记表。
//!
//! 规则由各模块发布，授权由敲门报文或网页登录登记；连接入口按来源地址与规则 key 查询。
//! 本 crate 不依赖真实网络、防火墙或敲门模块，并实现 `gately_iplist::KnockGate`
//! 供来源访问控制直接接线。

use gately_iplist::{unmap, KnockGate, Prefix};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime};

/// 同时保存的授权数上限，超过时先清理到期授权。
pub const MAX_GRANTS: usize = 65_536;
/// 同一用户经网页登录对同一规则同时持有的授权数上限。
pub const MAX_WEB_GRANTS_PER_USER: usize = 16;
/// 一个网页登录授权记录的实际地址数上限。
pub const MAX_WEB_ADDRS: usize = 8;

pub const SOURCE_SPA: &str = "spa";
pub const SOURCE_WEB: &str = "web";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnockError {
    Unavailable,
    RuleDisabled,
    InvalidAddress,
    GrantLimit,
    Other(String),
}

impl fmt::Display for KnockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Unavailable => "端口敲门模块未运行",
            Self::RuleDisabled => "敲门规则不存在或已停用",
            Self::InvalidAddress => "地址无效",
            Self::GrantLimit => "授权数量已达上限",
            Self::Other(message) => message,
        };
        f.write_str(message)
    }
}

impl std::error::Error for KnockError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub key: String,
    pub name: String,
    pub enable: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Owner {
    pub user: String,
    pub site: String,
    pub site_name: String,
    pub cred: String,
    pub aliases: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub prefix: Prefix,
    pub rule: String,
    pub until: SystemTime,
    pub source: String,
    pub owner: Owner,
    pub addrs: Vec<IpAddr>,
}

impl Grant {
    pub fn addr(&self) -> IpAddr {
        self.prefix.addr()
    }

    pub fn is_single(&self) -> bool {
        self.prefix.bits() == max_bits(self.prefix.addr())
    }
}

impl fmt::Display for Grant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_single() {
            write!(f, "{}", self.prefix.addr())
        } else {
            write!(f, "{}", self.prefix)
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Lookup {
    pub remaining: Duration,
    pub known: bool,
    pub full: bool,
}

pub type Submitter = Arc<dyn Fn(&[u8], IpAddr, &str) -> Result<(), KnockError> + Send + Sync>;
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;
pub type ChangeHook = Arc<dyn Fn() + Send + Sync>;

fn system_now() -> SystemTime {
    SystemTime::now()
}

fn max_bits(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn single_prefix(addr: IpAddr) -> Prefix {
    let addr = unmap(addr);
    Prefix::from_parts(addr, max_bits(addr))
}

fn normalized_prefix(prefix: Prefix) -> Option<Prefix> {
    let addr = prefix.addr();
    let bits = prefix.bits();
    if let IpAddr::V6(v6) = addr {
        if let Some(v4) = v6.to_ipv4_mapped() {
            if bits < 96 {
                return None;
            }
            return Some(Prefix::from_parts(IpAddr::V4(v4), bits - 96).masked());
        }
    }
    Some(prefix.masked())
}

fn prefix_with_bits(addr: IpAddr, bits: u8) -> Option<Prefix> {
    if bits > max_bits(addr) {
        return None;
    }
    Some(Prefix::from_parts(addr, bits).masked())
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct GrantKey {
    addr: IpAddr,
    bits: u8,
    rule: String,
}

impl GrantKey {
    fn new(prefix: Prefix, rule: &str) -> Self {
        Self {
            addr: prefix.addr(),
            bits: prefix.bits(),
            rule: rule.to_string(),
        }
    }

    fn prefix(&self) -> Prefix {
        Prefix::from_parts(self.addr, self.bits)
    }

    fn is_v6_subnet(&self) -> bool {
        matches!(self.addr, IpAddr::V6(_)) && self.bits < 128
    }
}

#[derive(Clone)]
struct GrantInfo {
    until: SystemTime,
    source: String,
    owner: Owner,
    addrs: Vec<IpAddr>,
}

fn grant_of(key: &GrantKey, info: &GrantInfo) -> Grant {
    Grant {
        prefix: key.prefix(),
        rule: key.rule.clone(),
        until: info.until,
        source: info.source.clone(),
        owner: info.owner.clone(),
        addrs: info.addrs.clone(),
    }
}

fn add_addr(list: &[IpAddr], addr: Option<IpAddr>) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = list
        .iter()
        .copied()
        .filter(|current| Some(*current) != addr)
        .collect();
    if let Some(addr) = addr {
        out.push(addr);
    }
    if out.len() > MAX_WEB_ADDRS {
        out.drain(..out.len() - MAX_WEB_ADDRS);
    }
    out
}

fn cmp_addr(a: IpAddr, b: IpAddr) -> Ordering {
    match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => a.cmp(&b),
        (IpAddr::V6(a), IpAddr::V6(b)) => a.cmp(&b),
        (IpAddr::V4(_), IpAddr::V6(_)) => Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => Ordering::Greater,
    }
}

#[derive(Default)]
struct Inner {
    grants: HashMap<GrantKey, GrantInfo>,
    v6_bits: HashMap<u8, usize>,
    rules: Vec<Rule>,
    submit: Option<Submitter>,
    users: HashMap<String, HashMap<String, Vec<String>>>,
    spa_ports: HashMap<String, Vec<u16>>,
    protected: Vec<String>,
    now: Option<Clock>,
}

impl Inner {
    fn now(&self) -> SystemTime {
        self.now.as_ref().map_or_else(system_now, |clock| clock())
    }

    fn rule_enabled(&self, key: &str) -> bool {
        self.rules.iter().any(|rule| rule.key == key && rule.enable)
    }

    fn delete_locked(&mut self, key: &GrantKey) {
        if self.grants.remove(key).is_none() {
            return;
        }
        if key.is_v6_subnet() {
            let count = self.v6_bits.get_mut(&key.bits);
            if let Some(count) = count {
                if *count <= 1 {
                    self.v6_bits.remove(&key.bits);
                } else {
                    *count -= 1;
                }
            }
        }
    }

    fn put_locked(&mut self, key: GrantKey, info: GrantInfo) -> Result<(), KnockError> {
        if let Some(old) = self.grants.get_mut(&key) {
            if info.until > old.until {
                old.until = info.until;
            }
            return Ok(());
        }
        if self.grants.len() >= MAX_GRANTS {
            self.prune_locked();
            if self.grants.len() >= MAX_GRANTS {
                return Err(KnockError::GrantLimit);
            }
        }
        if key.is_v6_subnet() {
            *self.v6_bits.entry(key.bits).or_insert(0) += 1;
        }
        self.grants.insert(key, info);
        Ok(())
    }

    fn prune_locked(&mut self) -> usize {
        let now = self.now();
        let expired: Vec<GrantKey> = self
            .grants
            .iter()
            .filter(|(_, info)| now >= info.until)
            .map(|(key, _)| (*key).clone())
            .collect();
        let count = expired.len();
        for key in expired {
            self.delete_locked(&key);
        }
        count
    }
}

/// 共享的敲门授权登记表。
pub struct Registry {
    inner: RwLock<Inner>,
    on_change: Mutex<Option<ChangeHook>>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(Inner::default()),
            on_change: Mutex::new(None),
        }
    }

    /// 替换判断到期使用的时钟，`None` 恢复系统时钟。
    pub fn set_clock(&self, clock: Option<Clock>) {
        self.inner.write().unwrap().now = clock;
    }

    pub fn set_rules(&self, rules: &[Rule]) {
        self.inner.write().unwrap().rules = rules.to_vec();
    }

    pub fn rules(&self) -> Vec<Rule> {
        self.inner.read().unwrap().rules.clone()
    }

    pub fn rule_name(&self, key: &str) -> Option<String> {
        self.inner
            .read()
            .unwrap()
            .rules
            .iter()
            .find(|rule| rule.key == key)
            .map(|rule| rule.name.clone())
    }

    /// 登记敲门报文取得的授权。
    pub fn allow(&self, addr: IpAddr, rule: &str, until: SystemTime) -> Result<(), KnockError> {
        self.allow_spa(addr, rule, until, Owner::default())
    }

    /// 登记敲门报文及其身份；同一地址再次敲门时改记为最近一次的身份。
    pub fn allow_spa(
        &self,
        addr: IpAddr,
        rule: &str,
        until: SystemTime,
        owner: Owner,
    ) -> Result<(), KnockError> {
        let key = GrantKey::new(single_prefix(addr), rule);
        let mut inner = self.inner.write().unwrap();
        if let Some(old) = inner.grants.get_mut(&key) {
            if old.source == SOURCE_SPA {
                old.owner = owner;
                if until > old.until {
                    old.until = until;
                }
                return Ok(());
            }
        }
        inner.put_locked(
            key,
            GrantInfo {
                until,
                source: SOURCE_SPA.to_string(),
                owner,
                addrs: Vec::new(),
            },
        )
    }

    /// 登记网页登录取得的授权；`seen` 为实际登录或探测的单个地址。
    pub fn allow_web(
        &self,
        prefix: Prefix,
        rule: &str,
        until: SystemTime,
        owner: Owner,
        seen: Option<IpAddr>,
    ) -> Result<(), KnockError> {
        let Some(prefix) = normalized_prefix(prefix) else {
            return Err(KnockError::InvalidAddress);
        };
        let seen = seen.map(unmap);
        let seen = if seen.is_some_and(|addr| prefix.contains(addr)) {
            seen
        } else {
            None
        };
        let result = self.allow_web_inner(prefix, rule, until, owner, seen);
        if result.is_ok() {
            self.notify();
        }
        result
    }

    /// 字符串形式的 [`Registry::allow_web`]，用于校验手填网段。
    pub fn allow_web_str(
        &self,
        prefix: &str,
        rule: &str,
        until: SystemTime,
        owner: Owner,
        seen: Option<IpAddr>,
    ) -> Result<(), KnockError> {
        let prefix = Prefix::parse(prefix).map_err(|_| KnockError::InvalidAddress)?;
        self.allow_web(prefix, rule, until, owner, seen)
    }

    fn allow_web_inner(
        &self,
        prefix: Prefix,
        rule: &str,
        until: SystemTime,
        owner: Owner,
        seen: Option<IpAddr>,
    ) -> Result<(), KnockError> {
        let mut inner = self.inner.write().unwrap();
        if !inner.rule_enabled(rule) {
            return Err(KnockError::RuleDisabled);
        }
        let key = GrantKey::new(prefix, rule);
        let mut info = GrantInfo {
            until,
            source: SOURCE_WEB.to_string(),
            owner: owner.clone(),
            addrs: add_addr(&[], seen),
        };
        if let Some(old) = inner.grants.get(&key) {
            if old.until > info.until {
                info.until = old.until;
            }
            info.addrs = add_addr(&old.addrs, seen);
            inner.grants.insert(key, info);
            return Ok(());
        }
        let mut oldest: Option<GrantKey> = None;
        let mut count = 0;
        for (candidate, grant) in &inner.grants {
            if grant.source != SOURCE_WEB
                || grant.owner.user != owner.user
                || candidate.rule != rule
            {
                continue;
            }
            if oldest
                .as_ref()
                .is_none_or(|key: &GrantKey| grant.until < inner.grants[key].until)
            {
                oldest = Some(candidate.clone());
            }
            count += 1;
        }
        if count >= MAX_WEB_GRANTS_PER_USER {
            if let Some(oldest) = oldest {
                inner.delete_locked(&oldest);
            }
        }
        inner.put_locked(key, info)
    }

    /// 设置授权新增、延长或撤销后的回调；敲门报文授权不触发回调。
    pub fn set_on_change(&self, hook: Option<ChangeHook>) {
        *self.on_change.lock().unwrap() = hook;
    }

    fn notify(&self) {
        let hook = self.on_change.lock().unwrap().clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// 判断地址当前是否持有规则的有效授权。
    pub fn allowed(&self, addr: IpAddr, rule: &str) -> bool {
        if rule.is_empty() {
            return false;
        }
        let addr = unmap(addr);
        let inner = self.inner.read().unwrap();
        let now = inner.now();
        let single = GrantKey::new(single_prefix(addr), rule);
        if inner
            .grants
            .get(&single)
            .is_some_and(|info| now < info.until)
        {
            return true;
        }
        let IpAddr::V6(_) = addr else {
            return false;
        };
        for bits in inner.v6_bits.keys() {
            let Some(prefix) = prefix_with_bits(addr, *bits) else {
                continue;
            };
            let key = GrantKey::new(prefix, rule);
            if inner.grants.get(&key).is_some_and(|info| now < info.until) {
                return true;
            }
        }
        false
    }

    pub fn remaining(&self, prefix: Prefix, rule: &str) -> Duration {
        let Some(prefix) = normalized_prefix(prefix) else {
            return Duration::ZERO;
        };
        let inner = self.inner.read().unwrap();
        let Some(info) = inner.grants.get(&GrantKey::new(prefix, rule)) else {
            return Duration::ZERO;
        };
        info.until
            .duration_since(inner.now())
            .unwrap_or(Duration::ZERO)
    }

    pub fn lookup(&self, prefix: Prefix, rule: &str, seen: Option<IpAddr>) -> Lookup {
        let Some(prefix) = normalized_prefix(prefix) else {
            return Lookup::default();
        };
        let seen = seen.map(unmap);
        let inner = self.inner.read().unwrap();
        let Some(info) = inner.grants.get(&GrantKey::new(prefix, rule)) else {
            return Lookup::default();
        };
        Lookup {
            remaining: info
                .until
                .duration_since(inner.now())
                .unwrap_or(Duration::ZERO),
            known: seen.is_some_and(|addr| info.addrs.contains(&addr)),
            full: info.addrs.len() >= MAX_WEB_ADDRS,
        }
    }

    /// 撤销单个地址的授权；`rule` 为空时撤销该地址的全部授权。
    pub fn revoke(&self, addr: IpAddr, rule: &str) -> usize {
        self.revoke_prefix(single_prefix(addr), rule)
    }

    pub fn revoke_prefix(&self, prefix: Prefix, rule: &str) -> usize {
        let Some(prefix) = normalized_prefix(prefix) else {
            return 0;
        };
        self.revoke_func(|grant| grant.prefix == prefix && (rule.is_empty() || grant.rule == rule))
    }

    /// 撤销满足条件的授权；回调在持有锁时调用，不能再访问登记表。
    pub fn revoke_func<F>(&self, mut matches: F) -> usize
    where
        F: FnMut(&Grant) -> bool,
    {
        let mut inner = self.inner.write().unwrap();
        let keys: Vec<GrantKey> = inner
            .grants
            .iter()
            .filter(|(key, info)| matches(&grant_of(key, info)))
            .map(|(key, _)| (*key).clone())
            .collect();
        for key in &keys {
            inner.delete_locked(key);
        }
        drop(inner);
        if !keys.is_empty() {
            self.notify();
        }
        keys.len()
    }

    pub fn revoke_rule(&self, rule: &str) {
        self.revoke_func(|grant| grant.rule == rule);
    }

    pub fn clear(&self) {
        let mut inner = self.inner.write().unwrap();
        inner.grants.clear();
        inner.v6_bits.clear();
    }

    /// 返回未到期的授权，按到期时间从晚到早排列。
    pub fn list(&self) -> Vec<Grant> {
        let inner = self.inner.read().unwrap();
        let now = inner.now();
        let mut out: Vec<Grant> = inner
            .grants
            .iter()
            .filter(|(_, info)| now < info.until)
            .map(|(key, info)| grant_of(key, info))
            .collect();
        out.sort_by(|a, b| {
            b.until
                .cmp(&a.until)
                .then_with(|| {
                    cmp_addr(a.prefix.addr(), b.prefix.addr())
                        .then_with(|| a.prefix.bits().cmp(&b.prefix.bits()))
                })
                .then_with(|| a.rule.cmp(&b.rule))
        });
        out
    }

    /// 清除已到期的授权，返回清除数量。
    pub fn prune(&self) -> usize {
        let mut inner = self.inner.write().unwrap();
        inner.prune_locked()
    }

    #[cfg(test)]
    fn v6_bits_snapshot(&self) -> HashMap<u8, usize> {
        self.inner.read().unwrap().v6_bits.clone()
    }

    pub fn set_users(&self, owner: &str, users: HashMap<String, Vec<String>>) {
        let mut inner = self.inner.write().unwrap();
        if users.is_empty() {
            inner.users.remove(owner);
        } else {
            inner.users.insert(owner.to_string(), users);
        }
    }

    pub fn users(&self, rule: &str) -> Vec<String> {
        let inner = self.inner.read().unwrap();
        let mut owners: Vec<&String> = inner.users.keys().collect();
        owners.sort_unstable();
        let mut out = Vec::new();
        for owner in owners {
            if let Some(labels) = inner.users[owner].get(rule) {
                out.extend(labels.iter().cloned());
            }
        }
        out
    }

    pub fn set_submitter(&self, submitter: Option<Submitter>) {
        self.inner.write().unwrap().submit = submitter;
    }

    pub fn submit(&self, packet: &[u8], src: IpAddr, via: &str) -> Result<(), KnockError> {
        let submitter = self.inner.read().unwrap().submit.clone();
        let Some(submitter) = submitter else {
            return Err(KnockError::Unavailable);
        };
        submitter(packet, unmap(src), via)
    }

    pub fn set_spa_ports(&self, owner: &str, ports: &[u16]) {
        let mut inner = self.inner.write().unwrap();
        if ports.is_empty() {
            inner.spa_ports.remove(owner);
        } else {
            inner.spa_ports.insert(owner.to_string(), ports.to_vec());
        }
    }

    pub fn spa_ports(&self) -> Vec<u16> {
        let inner = self.inner.read().unwrap();
        let mut out: Vec<u16> = inner.spa_ports.values().flatten().copied().collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    pub fn set_protected(&self, ports: &[String]) {
        self.inner.write().unwrap().protected = ports.to_vec();
    }

    pub fn protected(&self, proto: &str, port: u16) -> bool {
        let entry = format!("{proto}/{port}");
        self.inner.read().unwrap().protected.contains(&entry)
    }
}

impl KnockGate for Registry {
    fn rule_exists(&self, key: &str) -> bool {
        self.rule_name(key).is_some()
    }

    fn allowed(&self, addr: IpAddr, key: &str) -> bool {
        Registry::allowed(self, addr, key)
    }

    fn set_users(&self, owner: &str, users: HashMap<String, Vec<String>>) {
        Registry::set_users(self, owner, users);
    }
}

static DEFAULT: OnceLock<Arc<Registry>> = OnceLock::new();

pub fn default_registry() -> Arc<Registry> {
    DEFAULT.get_or_init(|| Arc::new(Registry::new())).clone()
}

/// 把共享登记表安装为 `gately-iplist` 的敲门门面。
pub fn install() {
    gately_iplist::set_knock_gate(Some(default_registry()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;
    use std::sync::Mutex;
    use std::time::UNIX_EPOCH;

    fn unix(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn addr(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn prefix(value: &str) -> Prefix {
        Prefix::parse(value).unwrap()
    }

    fn fixed(now: &Arc<Mutex<SystemTime>>) -> Clock {
        let now = Arc::clone(now);
        Arc::new(move || *now.lock().unwrap())
    }

    fn advance(now: &Arc<Mutex<SystemTime>>, seconds: u64) {
        let mut guard = now.lock().unwrap();
        *guard += Duration::from_secs(seconds);
    }

    #[test]
    fn registry_grant_lifecycle() {
        let now = Arc::new(Mutex::new(unix(1000)));
        let registry = Registry::new();
        registry.set_clock(Some(fixed(&now)));
        let a = addr("::ffff:203.0.113.1");
        registry.allow(a, "k1", unix(1060)).unwrap();
        assert!(registry.allowed(addr("203.0.113.1"), "k1"));
        assert!(!registry.allowed(addr("203.0.113.1"), "k2"));
        assert!(!registry.allowed(addr("203.0.113.2"), "k1"));
        assert!(!registry.allowed(addr("203.0.113.1"), ""));

        registry.allow(a, "k1", unix(1001)).unwrap();
        advance(&now, 30);
        assert!(registry.allowed(a, "k1"));
        let list = registry.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].rule, "k1");

        advance(&now, 31);
        assert!(!registry.allowed(a, "k1"));
        assert!(registry.list().is_empty());
        assert_eq!(registry.prune(), 1);
        registry.allow(a, "k1", unix(1122)).unwrap();
        registry.allow(a, "k2", unix(1122)).unwrap();
        assert_eq!(registry.revoke(a, "k1"), 1);
        assert!(registry.allowed(a, "k2"));
        registry.revoke_rule("k2");
        assert!(!registry.allowed(a, "k2"));
    }

    #[test]
    fn rules_and_submit() {
        let registry = Registry::new();
        registry.set_rules(&[Rule {
            key: "k1".into(),
            name: "SSH".into(),
            enable: true,
        }]);
        assert_eq!(registry.rule_name("k1").as_deref(), Some("SSH"));
        assert!(registry.rule_name("x").is_none());
        assert_eq!(
            registry.submit(b"x", addr("1.2.3.4"), "t"),
            Err(KnockError::Unavailable)
        );
        let got = Arc::new(Mutex::new(None));
        let sink = Arc::clone(&got);
        registry.set_submitter(Some(Arc::new(move |_packet, src, _via| {
            *sink.lock().unwrap() = Some(src);
            Ok(())
        })));
        registry.submit(b"x", addr("::ffff:1.2.3.4"), "t").unwrap();
        assert_eq!(*got.lock().unwrap(), Some(addr("1.2.3.4")));
    }

    #[test]
    fn allow_cap() {
        let now = Arc::new(Mutex::new(unix(1000)));
        let registry = Registry::new();
        registry.set_clock(Some(fixed(&now)));
        for i in 0..MAX_GRANTS as u32 {
            let bytes = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let mut bytes = bytes;
            bytes[12] = (i >> 24) as u8;
            bytes[13] = (i >> 16) as u8;
            bytes[14] = (i >> 8) as u8;
            bytes[15] = i as u8;
            registry
                .allow(IpAddr::V6(Ipv6Addr::from(bytes)), "k", unix(1001))
                .unwrap();
        }
        assert_eq!(
            registry.allow(addr("192.0.2.1"), "k", unix(1001)),
            Err(KnockError::GrantLimit)
        );
        advance(&now, 2);
        registry.allow(addr("192.0.2.1"), "k", unix(1003)).unwrap();
    }

    #[test]
    fn allow_spa_owner() {
        let now = Arc::new(Mutex::new(unix(1000)));
        let registry = Registry::new();
        registry.set_clock(Some(fixed(&now)));
        registry.set_rules(&[Rule {
            key: "k".into(),
            name: "ssh".into(),
            enable: true,
        }]);
        let a = addr("203.0.113.1");
        registry
            .allow_spa(
                a,
                "k",
                unix(1060),
                Owner {
                    user: "alice".into(),
                    cred: "i1:aa".into(),
                    ..Owner::default()
                },
            )
            .unwrap();
        registry
            .allow_spa(
                a,
                "k",
                unix(1030),
                Owner {
                    user: "bob".into(),
                    cred: "i2:bb".into(),
                    ..Owner::default()
                },
            )
            .unwrap();
        let grant = &registry.list()[0];
        assert_eq!(grant.owner.user, "bob");
        assert_eq!(grant.owner.cred, "i2:bb");
        assert_eq!(grant.until, unix(1060));
        assert_eq!(grant.source, SOURCE_SPA);

        let b = addr("203.0.113.2");
        registry
            .allow_web(
                single_prefix(b),
                "k",
                unix(1060),
                Owner {
                    user: "web-user".into(),
                    site: "l/s".into(),
                    ..Owner::default()
                },
                Some(b),
            )
            .unwrap();
        registry
            .allow_spa(
                b,
                "k",
                unix(3600),
                Owner {
                    user: "alice".into(),
                    ..Owner::default()
                },
            )
            .unwrap();
        let grant = registry
            .list()
            .into_iter()
            .find(|grant| grant.addr() == b)
            .unwrap();
        assert_eq!(grant.source, SOURCE_WEB);
        assert_eq!(grant.owner.user, "web-user");
        assert_eq!(grant.until, unix(3600));
    }

    #[test]
    fn allow_web_prefix() {
        let now = Arc::new(Mutex::new(unix(1000)));
        let registry = Registry::new();
        registry.set_clock(Some(fixed(&now)));
        registry.set_rules(&[
            Rule {
                key: "k".into(),
                name: "web".into(),
                enable: true,
            },
            Rule {
                key: "off".into(),
                name: "off".into(),
                enable: false,
            },
        ]);
        let network = prefix("2001:db8:1:2:aaaa::1/64");
        registry
            .allow_web(
                network,
                "k",
                unix(4600),
                Owner {
                    user: "alice".into(),
                    site: "s1".into(),
                    cred: "c1".into(),
                    ..Owner::default()
                },
                None,
            )
            .unwrap();
        for value in ["2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff"] {
            assert!(registry.allowed(addr(value), "k"), "{value}");
        }
        for value in ["2001:db8:1:3::1", "203.0.113.1"] {
            assert!(!registry.allowed(addr(value), "k"), "{value}");
        }
        let list = registry.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].to_string(), "2001:db8:1:2::/64");
        assert_eq!(list[0].source, SOURCE_WEB);
        assert_eq!(list[0].owner.user, "alice");
        assert_eq!(list[0].owner.site, "s1");
        assert_eq!(list[0].owner.cred, "c1");
        assert_eq!(registry.remaining(network, "k"), Duration::from_secs(3600));
        assert_eq!(registry.revoke_prefix(network, ""), 1);
        assert!(registry.v6_bits_snapshot().is_empty());
        assert!(!registry.allowed(addr("2001:db8:1:2::1"), "k"));
    }

    #[test]
    fn allow_web_rule_and_addr() {
        let now = Arc::new(Mutex::new(unix(1000)));
        let registry = Registry::new();
        registry.set_clock(Some(fixed(&now)));
        registry.set_rules(&[
            Rule {
                key: "k".into(),
                name: "web".into(),
                enable: true,
            },
            Rule {
                key: "off".into(),
                name: "off".into(),
                enable: false,
            },
        ]);
        for rule in ["off", "missing"] {
            assert_eq!(
                registry.allow_web(
                    prefix("203.0.113.1/32"),
                    rule,
                    unix(4600),
                    Owner::default(),
                    None
                ),
                Err(KnockError::RuleDisabled)
            );
        }
        assert_eq!(
            registry.allow_web_str("", "k", unix(4600), Owner::default(), None),
            Err(KnockError::InvalidAddress)
        );
        registry
            .allow_web_str(
                "::ffff:203.0.113.9/128",
                "k",
                unix(4600),
                Owner::default(),
                None,
            )
            .unwrap();
        assert!(registry.allowed(addr("203.0.113.9"), "k"));
        assert_eq!(registry.list()[0].to_string(), "203.0.113.9");

        registry
            .allow_web_str(
                "203.0.113.9/32",
                "k",
                unix(100 + 60),
                Owner {
                    user: "bob".into(),
                    cred: "c2".into(),
                    ..Owner::default()
                },
                None,
            )
            .unwrap();
        let grant = &registry.list()[0];
        assert_eq!(grant.until, unix(4600));
        assert_eq!(grant.owner.user, "bob");
        assert_eq!(grant.owner.cred, "c2");

        registry
            .allow(addr("203.0.113.9"), "k", unix(7200))
            .unwrap();
        let grant = &registry.list()[0];
        assert_eq!(grant.source, SOURCE_WEB);
        assert_eq!(grant.owner.user, "bob");
        assert_eq!(grant.until, unix(7200));
    }

    #[test]
    fn allow_web_per_user_cap() {
        let now = Arc::new(Mutex::new(unix(1000)));
        let registry = Registry::new();
        registry.set_clock(Some(fixed(&now)));
        registry.set_rules(&[Rule {
            key: "k".into(),
            name: "web".into(),
            enable: true,
        }]);
        for i in 0..MAX_WEB_GRANTS_PER_USER + 4 {
            let text = format!("198.51.100.{}/32", i + 1);
            registry
                .allow_web_str(
                    &text,
                    "k",
                    unix(1000 + (i as u64 + 1) * 60),
                    Owner {
                        user: "mallory".into(),
                        site: "s".into(),
                        ..Owner::default()
                    },
                    None,
                )
                .unwrap();
        }
        assert_eq!(registry.list().len(), MAX_WEB_GRANTS_PER_USER);
        for i in 0..4 {
            assert!(!registry.allowed(addr(&format!("198.51.100.{}", i + 1)), "k"));
        }
        registry
            .allow_web_str(
                "192.0.2.1/32",
                "k",
                unix(1060),
                Owner {
                    user: "alice".into(),
                    site: "s".into(),
                    ..Owner::default()
                },
                None,
            )
            .unwrap();
        registry.allow(addr("192.0.2.2"), "k", unix(1060)).unwrap();
        assert_eq!(registry.list().len(), MAX_WEB_GRANTS_PER_USER + 2);
    }

    #[test]
    fn revoke_func_and_prune() {
        let now = Arc::new(Mutex::new(unix(1000)));
        let registry = Registry::new();
        registry.set_clock(Some(fixed(&now)));
        registry.set_rules(&[Rule {
            key: "k".into(),
            name: "web".into(),
            enable: true,
        }]);
        registry
            .allow_web_str(
                "2001:db8::/56",
                "k",
                unix(1060),
                Owner {
                    user: "a".into(),
                    site: "s1".into(),
                    ..Owner::default()
                },
                None,
            )
            .unwrap();
        registry
            .allow_web_str(
                "2001:db9::/64",
                "k",
                unix(4600),
                Owner {
                    user: "b".into(),
                    site: "s2".into(),
                    ..Owner::default()
                },
                None,
            )
            .unwrap();
        registry
            .allow(addr("2001:dba::1"), "k", unix(4600))
            .unwrap();
        assert_eq!(registry.v6_bits_snapshot().len(), 2);
        assert_eq!(registry.revoke_func(|grant| grant.owner.site == "s2"), 1);
        advance(&now, 120);
        assert_eq!(registry.prune(), 1);
        assert!(registry.v6_bits_snapshot().is_empty());
        assert!(registry.allowed(addr("2001:dba::1"), "k"));

        registry
            .allow_web_str(
                "2001:dba::/64",
                "k",
                unix(4600),
                Owner {
                    user: "a".into(),
                    site: "s1".into(),
                    ..Owner::default()
                },
                None,
            )
            .unwrap();
        assert_eq!(registry.revoke(addr("2001:dba::1"), ""), 1);
        assert!(registry.allowed(addr("2001:dba::1"), "k"));
        registry.clear();
        assert!(registry.v6_bits_snapshot().is_empty());
        assert!(registry.list().is_empty());
    }

    #[test]
    fn lookup_full() {
        let now = Arc::new(Mutex::new(unix(1000)));
        let registry = Registry::new();
        registry.set_clock(Some(fixed(&now)));
        registry.set_rules(&[Rule {
            key: "k".into(),
            name: "web".into(),
            enable: true,
        }]);
        let network = prefix("2001:db8:7::/64");
        let first = addr("2001:db8:7::1");
        assert_eq!(
            registry.lookup(network, "k", Some(first)),
            Lookup::default()
        );
        for i in 1..=MAX_WEB_ADDRS as u8 {
            let mut bytes = [0u8; 16];
            bytes[0] = 0x20;
            bytes[1] = 0x01;
            bytes[2] = 0x0d;
            bytes[3] = 0xb8;
            bytes[5] = 7;
            bytes[15] = i;
            let address = IpAddr::V6(Ipv6Addr::from(bytes));
            registry
                .allow_web(network, "k", unix(4600), Owner::default(), Some(address))
                .unwrap();
            let lookup = registry.lookup(network, "k", Some(address));
            assert!(lookup.known);
            assert_eq!(lookup.full, i as usize == MAX_WEB_ADDRS);
        }
        let lookup = registry.lookup(network, "k", Some(addr("2001:db8:7::ff")));
        assert_eq!(lookup.remaining, Duration::from_secs(3600));
        assert!(!lookup.known);
        assert!(lookup.full);
    }

    #[test]
    fn metadata_and_knock_gate() {
        let now = Arc::new(Mutex::new(unix(1000)));
        let registry = Registry::new();
        registry.set_clock(Some(fixed(&now)));
        registry.set_rules(&[Rule {
            key: "k".into(),
            name: "web".into(),
            enable: true,
        }]);
        let mut users = HashMap::new();
        users.insert("k".to_string(), vec!["web / site".to_string()]);
        registry.set_users("web", users);
        assert_eq!(registry.users("k"), ["web / site"]);

        registry.set_spa_ports("protoroute", &[443, 80, 443]);
        registry.set_spa_ports("portforward", &[8443]);
        assert_eq!(registry.spa_ports(), [80, 443, 8443]);
        registry.set_protected(&["tcp/22".to_string()]);
        assert!(registry.protected("tcp", 22));
        assert!(!registry.protected("udp", 22));

        let gate: &dyn KnockGate = &registry;
        assert!(gate.rule_exists("k"));
        assert!(!gate.rule_exists("missing"));
        assert!(!gate.allowed(addr("203.0.113.1"), "k"));
        registry
            .allow(addr("203.0.113.1"), "k", unix(3600))
            .unwrap();
        assert!(gate.allowed(addr("203.0.113.1"), "k"));
    }

    #[test]
    fn change_hook_notifies_web_only() {
        let registry = Registry::new();
        registry.set_rules(&[Rule {
            key: "k".into(),
            name: "web".into(),
            enable: true,
        }]);
        let calls = Arc::new(Mutex::new(0));
        let sink = Arc::clone(&calls);
        registry.set_on_change(Some(Arc::new(move || *sink.lock().unwrap() += 1)));
        registry
            .allow(addr("203.0.113.1"), "k", unix(3600))
            .unwrap();
        assert_eq!(*calls.lock().unwrap(), 0);
        registry
            .allow_web_str("203.0.113.2/32", "k", unix(3600), Owner::default(), None)
            .unwrap();
        assert_eq!(*calls.lock().unwrap(), 1);
        registry.revoke(addr("203.0.113.2"), "k");
        assert_eq!(*calls.lock().unwrap(), 2);
    }
}
