//! Go 版 `internal/iplist` 的解析、区间查询与来源 IP 访问控制。
//!
//! IP 列表按 IPv4/IPv6 分别保存为有序闭区间，查询时还原 IPv4 映射地址并二分查找。
//! 规则级访问控制保留 Go 版的“先拒绝、后名单”语义，订阅列表按 key 实时查询，
//! 敲门能力通过 [`KnockGate`] 注入，避免本 crate 依赖尚未迁移的敲门模块。

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock, RwLock};

/// 单个列表允许的最大条目数，防止误填超大文件占满内存。
pub const MAX_ENTRIES: usize = 1_000_000;
const MAX_LINE_BYTES: usize = 1024 * 1024;

/// 访问控制模式，`MODE_OFF` 对应 Go 的空字符串。
pub const MODE_OFF: &str = "";
pub const MODE_WHITELIST: &str = "whitelist";
pub const MODE_BLACKLIST: &str = "blacklist";

/// [`Filter::reason`] 的拒绝原因。
pub const DENY_LIST: &str = "list";
pub const DENY_KNOCK: &str = "knock";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IplistError(pub String);

impl IplistError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for IplistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for IplistError {}

fn invalid_prefix(value: &str) -> IplistError {
    IplistError::new(format!("无效的网段 {value:?}"))
}

fn invalid_ip(value: &str) -> IplistError {
    IplistError::new(format!("无效的 IP {value:?}"))
}

fn parse_addr(value: &str) -> Option<IpAddr> {
    value.parse().ok()
}

/// 对应 Go 的 `netip.Addr.Unmap()`。
pub fn unmap(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(addr) => addr.to_ipv4_mapped().map_or(IpAddr::V6(addr), IpAddr::V4),
        addr => addr,
    }
}

fn mask_value(value: u128, bits: u8, max: u8) -> u128 {
    if bits == 0 {
        0
    } else {
        value & (u128::MAX << (max - bits))
    }
}

fn host_mask(bits: u8, max: u8) -> u128 {
    let host_bits = max - bits;
    if host_bits == 0 {
        0
    } else if host_bits == 128 {
        u128::MAX
    } else {
        (1u128 << host_bits) - 1
    }
}

fn mask_addr(addr: IpAddr, bits: u8) -> IpAddr {
    match addr {
        IpAddr::V4(addr) => IpAddr::V4(Ipv4Addr::from(
            mask_value(u32::from(addr) as u128, bits, 32) as u32,
        )),
        IpAddr::V6(addr) => IpAddr::V6(Ipv6Addr::from(mask_value(u128::from(addr), bits, 128))),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AddrKey {
    V4(u32),
    V6(u128),
}

impl AddrKey {
    fn from_ip(addr: IpAddr) -> Self {
        match addr {
            IpAddr::V4(addr) => Self::V4(u32::from(addr)),
            IpAddr::V6(addr) => Self::V6(u128::from(addr)),
        }
    }

    fn next(self) -> Option<Self> {
        match self {
            Self::V4(value) => value.checked_add(1).map(Self::V4),
            Self::V6(value) => value.checked_add(1).map(Self::V6),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Span {
    lo: AddrKey,
    hi: AddrKey,
}

/// Go 版 `netip.Prefix` 的最小等价表示，保留填写时的主机位直到 `masked()`。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Prefix {
    addr: IpAddr,
    bits: u8,
}

impl Prefix {
    pub fn from_parts(addr: IpAddr, bits: u8) -> Self {
        Self { addr, bits }
    }

    pub fn parse(value: &str) -> Result<Self, IplistError> {
        let (addr, bits) = value.split_once('/').ok_or_else(|| invalid_prefix(value))?;
        if bits.is_empty() || !bits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_prefix(value));
        }
        let bits: u8 = bits.parse().map_err(|_| invalid_prefix(value))?;
        let addr = parse_addr(addr).ok_or_else(|| invalid_prefix(value))?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if bits > max {
            return Err(invalid_prefix(value));
        }
        Ok(Self { addr, bits })
    }

    pub fn from_addr(addr: IpAddr) -> Self {
        let addr = unmap(addr);
        let bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self { addr, bits }
    }

    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn bits(&self) -> u8 {
        self.bits
    }

    pub fn masked(&self) -> Self {
        Self {
            addr: mask_addr(self.addr, self.bits),
            bits: self.bits,
        }
    }

    pub fn contains(&self, addr: IpAddr) -> bool {
        let addr = unmap(addr);
        match (self.addr, addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                mask_value(u32::from(a) as u128, self.bits, 32)
                    == mask_value(u32::from(b) as u128, self.bits, 32)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                mask_value(u128::from(a), self.bits, 128)
                    == mask_value(u128::from(b), self.bits, 128)
            }
            _ => false,
        }
    }

    fn span(&self) -> Span {
        let masked = self.masked().addr;
        let lo = AddrKey::from_ip(masked);
        let hi = match masked {
            IpAddr::V4(addr) => AddrKey::V4(u32::from(addr) | host_mask(self.bits, 32) as u32),
            IpAddr::V6(addr) => AddrKey::V6(u128::from(addr) | host_mask(self.bits, 128)),
        };
        Span { lo, hi }
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

/// 对应 Go `parseEntry` 的映射网段处理：小于 /96 的 IPv4 映射 IPv6 网段无效。
fn unmap_prefix_strict(prefix: Prefix) -> Result<Prefix, IplistError> {
    if let IpAddr::V6(addr) = prefix.addr {
        if let Some(v4) = addr.to_ipv4_mapped() {
            if prefix.bits < 96 {
                return Err(IplistError::new("IPv4 映射网段的位数不足 96"));
            }
            return Ok(Prefix::new(IpAddr::V4(v4), prefix.bits - 96));
        }
    }
    Ok(prefix)
}

/// 对应 Go `unmapPrefix`：只在能够完整转换为 IPv4 网段时还原。
fn unmap_prefix(prefix: Prefix) -> Prefix {
    if let IpAddr::V6(addr) = prefix.addr {
        if let Some(v4) = addr.to_ipv4_mapped() {
            if prefix.bits >= 96 {
                return Prefix::new(IpAddr::V4(v4), prefix.bits - 96);
            }
        }
    }
    prefix
}

impl Prefix {
    fn new(addr: IpAddr, bits: u8) -> Self {
        Self { addr, bits }
    }
}

/// 已解析的只读 IP 列表。
#[derive(Debug, Clone, Default)]
pub struct Set {
    v4: Vec<Span>,
    v6: Vec<Span>,
    entries: usize,
}

impl Set {
    /// 返回合并前的有效条目数。
    pub fn len(&self) -> usize {
        self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries == 0
    }

    /// 判断地址是否在列表中；IPv4 映射的 IPv6 地址按 IPv4 处理。
    pub fn contains(&self, addr: IpAddr) -> bool {
        let addr = unmap(addr);
        let key = AddrKey::from_ip(addr);
        let list = match addr {
            IpAddr::V4(_) => &self.v4,
            IpAddr::V6(_) => &self.v6,
        };
        let index = list.partition_point(|span| span.hi < key);
        index < list.len() && list[index].lo <= key
    }
}

fn strip_comment(line: &str) -> &str {
    let mut end = line.len();
    for mark in ["#", ";", "//"] {
        if let Some(index) = line.find(mark) {
            end = end.min(index);
        }
    }
    &line[..end]
}

fn parse_span(value: &str) -> Option<Span> {
    if let Some((lo, hi)) = value.split_once('-') {
        let lo = unmap(parse_addr(lo.trim())?);
        let hi = unmap(parse_addr(hi.trim())?);
        let lo = AddrKey::from_ip(lo);
        let hi = AddrKey::from_ip(hi);
        if !matches!(
            (lo, hi),
            (AddrKey::V4(_), AddrKey::V4(_)) | (AddrKey::V6(_), AddrKey::V6(_))
        ) || lo > hi
        {
            return None;
        }
        return Some(Span { lo, hi });
    }
    if value.contains('/') {
        let prefix = Prefix::parse(value).ok()?;
        let prefix = unmap_prefix_strict(prefix).ok()?;
        return Some(prefix.masked().span());
    }
    let addr = unmap(parse_addr(value)?);
    let key = AddrKey::from_ip(addr);
    Some(Span { lo: key, hi: key })
}

fn merge(mut list: Vec<Span>) -> Vec<Span> {
    if list.is_empty() {
        return Vec::new();
    }
    list.sort_unstable_by_key(|span| span.lo);
    let mut out: Vec<Span> = Vec::with_capacity(list.len());
    for span in list {
        if let Some(last) = out.last_mut() {
            let adjacent = last.hi.next() == Some(span.lo);
            if span.lo <= last.hi || adjacent {
                if span.hi > last.hi {
                    last.hi = span.hi;
                }
                continue;
            }
        }
        out.push(span);
    }
    out.shrink_to_fit();
    out
}

/// 解析 IP 列表文本，返回列表与无法识别的行数。
pub fn parse(input: &str) -> Result<(Set, usize), IplistError> {
    let mut set = Set::default();
    let mut skipped = 0;
    for raw in input.lines() {
        if raw.len() > MAX_LINE_BYTES {
            return Err(IplistError::new("单行超过 1MB 上限"));
        }
        let line = strip_comment(raw);
        let first = line.split([' ', '\t', ',']).find(|field| !field.is_empty());
        let Some(first) = first else {
            continue;
        };
        let Some(span) = parse_span(first) else {
            skipped += 1;
            continue;
        };
        set.entries += 1;
        if set.entries > MAX_ENTRIES {
            return Err(IplistError::new(format!("条目超过 {MAX_ENTRIES} 条上限")));
        }
        if matches!(span.lo, AddrKey::V6(_)) {
            set.v6.push(span);
        } else {
            set.v4.push(span);
        }
    }
    if set.entries == 0 {
        return Err(IplistError::new("没有识别到任何 IP 或网段"));
    }
    set.v4 = merge(set.v4);
    set.v6 = merge(set.v6);
    Ok((set, skipped))
}

pub fn valid_mode(mode: &str) -> bool {
    matches!(mode, MODE_OFF | MODE_WHITELIST | MODE_BLACKLIST)
}

/// 解析手填的 IP 或网段，单个 IP 按完整前缀处理。
pub fn parse_prefixes(list: &[String]) -> Result<Vec<Prefix>, IplistError> {
    let mut out = Vec::new();
    for value in list {
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if value.contains('/') {
            let prefix = Prefix::parse(value)?;
            out.push(unmap_prefix(prefix).masked());
            continue;
        }
        let addr = parse_addr(value).ok_or_else(|| invalid_ip(value))?;
        out.push(Prefix::from_addr(addr));
    }
    Ok(out)
}

/// 规范化优先拒绝名单：校验手填网段，并按顺序去掉重复或空白的订阅 key。
pub fn clean_deny(
    list: &[String],
    sets: &[String],
) -> Result<(Vec<String>, Vec<String>), IplistError> {
    let mut cleaned = Vec::new();
    for value in list {
        let value = value.trim();
        if !value.is_empty() {
            cleaned.push(value.to_string());
        }
    }
    parse_prefixes(&cleaned)?;
    let mut keys = Vec::new();
    for key in sets {
        let key = key.trim();
        if !key.is_empty() && !keys.iter().any(|existing| existing == key) {
            keys.push(key.to_string());
        }
    }
    Ok((cleaned, keys))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub key: String,
    pub name: String,
}

#[derive(Debug, Default)]
struct Meta {
    catalog: HashMap<String, String>,
    users: HashMap<String, HashMap<String, Vec<String>>>,
}

/// 保存已加载列表与目录、引用信息的注册表。
#[derive(Debug, Default)]
pub struct Registry {
    sets: RwLock<HashMap<String, Arc<Set>>>,
    meta: RwLock<Meta>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// 设置或替换列表；传入 `None` 删除。
    pub fn store(&self, key: &str, set: Option<Arc<Set>>) {
        let mut guard = self.sets.write().unwrap();
        if let Some(set) = set {
            guard.insert(key.to_string(), set);
        } else {
            guard.remove(key);
        }
    }

    pub fn get(&self, key: &str) -> Option<Arc<Set>> {
        self.sets.read().unwrap().get(key).cloned()
    }

    pub fn set_catalog(&self, list: &[Info]) {
        let catalog = list
            .iter()
            .map(|info| (info.key.clone(), info.name.clone()))
            .collect();
        self.meta.write().unwrap().catalog = catalog;
    }

    pub fn name(&self, key: &str) -> Option<String> {
        self.meta.read().unwrap().catalog.get(key).cloned()
    }

    pub fn set_users(&self, owner: &str, users: HashMap<String, Vec<String>>) {
        let mut guard = self.meta.write().unwrap();
        if users.is_empty() {
            guard.users.remove(owner);
        } else {
            guard.users.insert(owner.to_string(), users);
        }
    }

    /// 返回所有模块中引用该列表的描述，按模块名排序。
    pub fn users(&self, key: &str) -> Vec<String> {
        self.users_from(key, None)
    }

    /// 返回除 `owner` 以外其他模块登记的描述，供调用方合并本地扫描结果时去重。
    pub fn users_excluding(&self, owner: &str, key: &str) -> Vec<String> {
        self.users_from(key, Some(owner))
    }

    fn users_from(&self, key: &str, excluded: Option<&str>) -> Vec<String> {
        let guard = self.meta.read().unwrap();
        let mut owners: Vec<&String> = guard.users.keys().collect();
        owners.sort_unstable();
        let mut out = Vec::new();
        for owner in owners {
            if let Some(excluded) = excluded {
                if owner.as_str() == excluded {
                    continue;
                }
            }
            if let Some(labels) = guard.users[owner].get(key) {
                out.extend(labels.iter().cloned());
            }
        }
        out
    }

    /// 判断地址是否命中手填网段或任一订阅列表。
    pub fn matches(&self, addr: IpAddr, prefixes: &[Prefix], sets: &[String]) -> bool {
        let addr = unmap(addr);
        if prefixes.iter().any(|prefix| prefix.contains(addr)) {
            return true;
        }
        sets.iter()
            .any(|key| self.get(key).is_some_and(|set| set.contains(addr)))
    }

    pub fn allowed(&self, mode: &str, addr: IpAddr, prefixes: &[Prefix], sets: &[String]) -> bool {
        match mode {
            MODE_WHITELIST => self.matches(addr, prefixes, sets),
            MODE_BLACKLIST => !self.matches(addr, prefixes, sets),
            _ => true,
        }
    }
}

static DEFAULT_REGISTRY: OnceLock<Arc<Registry>> = OnceLock::new();

pub fn default_registry() -> Arc<Registry> {
    DEFAULT_REGISTRY
        .get_or_init(|| Arc::new(Registry::new()))
        .clone()
}

/// 与 `Registry::users_excluding` 对应的全局注册表查询。
pub fn users_excluding(owner: &str, key: &str) -> Vec<String> {
    default_registry().users_excluding(owner, key)
}

/// 敲门门面：本 crate 只依赖规则是否存在与地址是否持有有效授权。
pub trait KnockGate: Send + Sync {
    fn rule_exists(&self, key: &str) -> bool;
    fn allowed(&self, addr: IpAddr, key: &str) -> bool;
    fn set_users(&self, owner: &str, users: HashMap<String, Vec<String>>);
}

static KNOCK_GATE: RwLock<Option<Arc<dyn KnockGate>>> = RwLock::new(None);

pub fn set_knock_gate(gate: Option<Arc<dyn KnockGate>>) {
    *KNOCK_GATE.write().unwrap() = gate;
}

pub fn knock_gate() -> Option<Arc<dyn KnockGate>> {
    KNOCK_GATE.read().unwrap().clone()
}

/// 规则级来源 IP 访问控制配置。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Access {
    pub ip_mode: String,
    pub ip_list: Vec<String>,
    pub ip_sets: Vec<String>,
    pub ip_deny_list: Vec<String>,
    pub ip_deny_sets: Vec<String>,
    pub knock: String,
}

impl Access {
    /// 校验配置并去掉空白条目与重复订阅 key。
    pub fn normalize(&mut self) -> Result<(), IplistError> {
        if !valid_mode(&self.ip_mode) {
            return Err(IplistError::new(format!(
                "未知的访问控制模式 {:?}",
                self.ip_mode
            )));
        }
        let mut list = Vec::new();
        for value in &self.ip_list {
            let value = value.trim();
            if !value.is_empty() {
                list.push(value.to_string());
            }
        }
        self.ip_list = list;
        parse_prefixes(&self.ip_list)?;
        let mut sets = Vec::new();
        for key in &self.ip_sets {
            let key = key.trim();
            if !key.is_empty() && !sets.iter().any(|existing| existing == key) {
                sets.push(key.to_string());
            }
        }
        self.ip_sets = sets;
        let (deny_list, deny_sets) = clean_deny(&self.ip_deny_list, &self.ip_deny_sets)?;
        self.ip_deny_list = deny_list;
        self.ip_deny_sets = deny_sets;
        self.knock = self.knock.trim().to_string();
        if self.ip_mode == MODE_WHITELIST && self.ip_list.is_empty() && self.ip_sets.is_empty() {
            return Err(IplistError::new(
                "白名单模式需要填写 IP / 网段或选择订阅列表",
            ));
        }
        Ok(())
    }

    /// 检查启用的访问控制引用的订阅列表与敲门规则是否存在。
    pub fn check_sets(&self) -> Result<(), IplistError> {
        let gate = knock_gate();
        self.check_sets_with(&default_registry(), gate.as_deref())
    }

    pub fn check_sets_with(
        &self,
        registry: &Registry,
        gate: Option<&dyn KnockGate>,
    ) -> Result<(), IplistError> {
        if !self.knock.is_empty() {
            let exists = gate.is_some_and(|gate| gate.rule_exists(&self.knock));
            if !exists {
                return Err(IplistError::new(format!(
                    "引用的敲门规则 {:?} 不存在",
                    self.knock
                )));
            }
        }
        let refs: Vec<&String> = if self.ip_mode == MODE_OFF {
            self.ip_deny_sets.iter().collect()
        } else {
            self.ip_sets
                .iter()
                .chain(self.ip_deny_sets.iter())
                .collect()
        };
        for key in refs {
            if registry.name(key).is_none() {
                return Err(IplistError::new(format!("引用的 IP 列表 {:?} 不存在", key)));
            }
        }
        Ok(())
    }

    /// 把规则对订阅列表的引用追加到 `users`。
    pub fn add_users(&self, users: &mut HashMap<String, Vec<String>>, label: &str) {
        if self.ip_mode != MODE_OFF {
            for key in &self.ip_sets {
                users
                    .entry(key.clone())
                    .or_default()
                    .push(label.to_string());
            }
        }
        for key in &self.ip_deny_sets {
            let labels = users.entry(key.clone()).or_default();
            if !labels.iter().any(|existing| existing == label) {
                labels.push(label.to_string());
            }
        }
    }

    /// 编译过滤器；关闭模式且没有拒绝名单或敲门要求时返回 `None`。
    pub fn compile(&self) -> Option<Filter> {
        let gate = knock_gate();
        self.compile_with(default_registry(), gate)
    }

    pub fn compile_with(
        &self,
        registry: Arc<Registry>,
        gate: Option<Arc<dyn KnockGate>>,
    ) -> Option<Filter> {
        if self.ip_mode == MODE_OFF
            && self.knock.is_empty()
            && self.ip_deny_list.is_empty()
            && self.ip_deny_sets.is_empty()
        {
            return None;
        }
        let prefixes = parse_prefixes(&self.ip_list).unwrap_or_default();
        let deny_prefixes = parse_prefixes(&self.ip_deny_list).unwrap_or_default();
        Some(Filter {
            mode: self.ip_mode.clone(),
            prefixes,
            sets: self.ip_sets.clone(),
            deny_prefixes,
            deny_sets: self.ip_deny_sets.clone(),
            knock: self.knock.clone(),
            registry,
            gate,
        })
    }
}

/// 编译后的只读访问控制过滤器；订阅列表与敲门授权都在查询时实时生效。
#[derive(Clone)]
pub struct Filter {
    mode: String,
    prefixes: Vec<Prefix>,
    sets: Vec<String>,
    deny_prefixes: Vec<Prefix>,
    deny_sets: Vec<String>,
    knock: String,
    registry: Arc<Registry>,
    gate: Option<Arc<dyn KnockGate>>,
}

impl Filter {
    pub fn allows(&self, addr: Option<SocketAddr>) -> bool {
        self.reason(addr).is_empty()
    }

    /// 返回拒绝原因，允许时返回空串；`None` 表示无法解析出来源地址。
    pub fn reason(&self, addr: Option<SocketAddr>) -> &'static str {
        match addr {
            Some(addr) => self.reason_ip(addr.ip()),
            None if self.mode == MODE_WHITELIST => DENY_LIST,
            None if !self.knock.is_empty() => DENY_KNOCK,
            None => "",
        }
    }

    pub fn reason_ip(&self, addr: IpAddr) -> &'static str {
        let addr = unmap(addr);
        if (!self.deny_prefixes.is_empty() || !self.deny_sets.is_empty())
            && self
                .registry
                .matches(addr, &self.deny_prefixes, &self.deny_sets)
        {
            return DENY_LIST;
        }
        if !self
            .registry
            .allowed(&self.mode, addr, &self.prefixes, &self.sets)
        {
            return DENY_LIST;
        }
        if !self.knock.is_empty() {
            let allowed = self
                .gate
                .as_ref()
                .is_some_and(|gate| gate.allowed(addr, &self.knock));
            if !allowed {
                return DENY_KNOCK;
            }
        }
        ""
    }
}

/// 对应 Go 版 `AddrOf` 的 `addr:port` 文本解析。
pub fn parse_peer_addr(value: &str) -> Option<SocketAddr> {
    value.parse().ok()
}

/// 向全局注册表登记 owner 模块中各规则引用的订阅列表与敲门规则。
pub fn publish_users<T, F>(owner: &str, items: &[T], get: F)
where
    F: Fn(&T) -> (&Access, String),
{
    let gate = knock_gate();
    publish_users_with(
        owner,
        items,
        get,
        &default_registry(),
        gate.as_ref().map(Arc::as_ref),
    );
}

pub fn publish_users_with<T, F>(
    owner: &str,
    items: &[T],
    get: F,
    registry: &Registry,
    gate: Option<&dyn KnockGate>,
) where
    F: Fn(&T) -> (&Access, String),
{
    let mut users = HashMap::new();
    let mut knocks: HashMap<String, Vec<String>> = HashMap::new();
    for item in items {
        let (access, label) = get(item);
        access.add_users(&mut users, &label);
        if !access.knock.is_empty() {
            knocks.entry(access.knock.clone()).or_default().push(label);
        }
    }
    registry.set_users(owner, users);
    if let Some(gate) = gate {
        gate.set_users(owner, knocks);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn addr(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    fn peer(value: &str) -> Option<SocketAddr> {
        Some(value.parse().unwrap())
    }

    fn allows(filter: Option<&Filter>, address: Option<SocketAddr>) -> bool {
        filter.is_none_or(|filter| filter.allows(address))
    }

    fn load(registry: &Registry, key: &str, text: &str) {
        let (set, _) = parse(text).unwrap();
        registry.store(key, Some(Arc::new(set)));
    }

    #[test]
    fn parse_and_contains() {
        let text = "# 广东省 IP 列表
1.2.3.0/24
1.2.4.0/24 相邻网段，应与上一行合并
10.0.0.1
192.168.1.10-192.168.1.20 ; 范围
::ffff:8.8.8.0/120
2001:db8::/32
2001:db8:1::/48 // 被上一行覆盖
not-an-ip
300.1.1.1/24
";
        let (set, skipped) = parse(text).unwrap();
        assert_eq!(skipped, 2);
        assert_eq!(set.len(), 7);
        assert_eq!(set.v4.len(), 4);
        assert_eq!(set.v6.len(), 1);
        for value in [
            "1.2.3.0",
            "1.2.4.255",
            "10.0.0.1",
            "192.168.1.15",
            "192.168.1.20",
            "8.8.8.8",
            "::ffff:1.2.3.9",
            "2001:db8:ffff::1",
        ] {
            assert!(set.contains(addr(value)), "{value} 应在列表中");
        }
        for value in [
            "1.2.2.255",
            "1.2.5.0",
            "10.0.0.2",
            "192.168.1.21",
            "8.8.9.0",
            "2001:db9::",
            "::1",
            "0.0.0.0",
        ] {
            assert!(!set.contains(addr(value)), "{value} 不应在列表中");
        }
        assert!(!Set::default().contains(addr("1.2.3.4")));
        assert_eq!(Set::default().len(), 0);
    }

    #[test]
    fn parse_empty_rejects_error_page() {
        assert!(parse("# 只有注释\n\n<html>").is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn registry_store_and_get() {
        let registry = Registry::new();
        let (set, _) = parse("1.1.1.1").unwrap();
        registry.store("a", Some(Arc::new(set)));
        let loaded = registry.get("a").unwrap();
        assert!(loaded.contains(addr("1.1.1.1")));
        registry.store("a", None);
        assert!(registry.get("a").is_none());
    }

    #[test]
    fn access_normalize() {
        let mut access = Access {
            ip_mode: MODE_WHITELIST.to_string(),
            ip_list: vec![" 10.0.0.0/8 ".into(), "".into(), "192.0.2.1".into()],
            ip_sets: vec!["a".into(), " a ".into(), "".into()],
            ..Access::default()
        };
        access.normalize().unwrap();
        assert_eq!(access.ip_list, ["10.0.0.0/8", "192.0.2.1"]);
        assert_eq!(access.ip_sets, ["a"]);

        let bad = [
            Access {
                ip_mode: "allow".into(),
                ..Access::default()
            },
            Access {
                ip_mode: MODE_WHITELIST.into(),
                ..Access::default()
            },
            Access {
                ip_mode: MODE_BLACKLIST.into(),
                ip_list: vec!["10.0.0.0/33".into()],
                ..Access::default()
            },
            Access {
                ip_mode: MODE_BLACKLIST.into(),
                ip_list: vec!["not-an-ip".into()],
                ..Access::default()
            },
        ];
        for mut access in bad {
            assert!(access.normalize().is_err(), "{access:?}");
        }

        let mut off = Access {
            ip_list: vec!["10.0.0.1".into()],
            ..Access::default()
        };
        off.normalize().unwrap();
        assert!(off.compile().is_none());
    }

    #[test]
    fn filter_allows_and_refreshes_sets() {
        let registry = Arc::new(Registry::new());
        load(&registry, "t-rule", "198.51.100.0/24\n");
        let whitelist = Access {
            ip_mode: MODE_WHITELIST.into(),
            ip_list: vec!["203.0.113.5".into()],
            ip_sets: vec!["t-rule".into()],
            ..Access::default()
        }
        .compile_with(registry.clone(), None);
        let blacklist = Access {
            ip_mode: MODE_BLACKLIST.into(),
            ip_sets: vec!["t-rule".into(), "t-missing".into()],
            ..Access::default()
        }
        .compile_with(registry.clone(), None);
        let mapped = SocketAddr::new(addr("::ffff:198.51.100.9"), 1);
        let cases: Vec<(&str, Option<&Filter>, Option<SocketAddr>, bool)> = vec![
            ("off", None, peer("192.0.2.1:1"), true),
            (
                "白名单手填",
                whitelist.as_ref(),
                peer("203.0.113.5:1"),
                true,
            ),
            (
                "白名单订阅",
                whitelist.as_ref(),
                peer("198.51.100.9:1"),
                true,
            ),
            ("映射地址", whitelist.as_ref(), Some(mapped), true),
            ("白名单外", whitelist.as_ref(), peer("192.0.2.1:1"), false),
            ("未知地址", whitelist.as_ref(), None, false),
            (
                "黑名单命中",
                blacklist.as_ref(),
                peer("198.51.100.9:1"),
                false,
            ),
            ("黑名单外", blacklist.as_ref(), peer("192.0.2.1:1"), true),
            ("黑名单未知地址", blacklist.as_ref(), None, true),
        ];
        for (name, filter, address, want) in cases {
            assert_eq!(allows(filter, address), want, "{name}");
        }

        load(&registry, "t-rule", "192.0.2.0/24\n");
        assert!(allows(whitelist.as_ref(), peer("192.0.2.1:1")));
        assert!(!allows(whitelist.as_ref(), peer("198.51.100.9:1")));
        assert!(!allows(blacklist.as_ref(), peer("192.0.2.1:1")));
        assert!(allows(blacklist.as_ref(), peer("198.51.100.9:1")));
    }

    #[test]
    fn check_sets_and_publish_users() {
        let registry = Registry::new();
        registry.set_catalog(&[Info {
            key: "cn".into(),
            name: "中国".into(),
        }]);
        let whitelist = Access {
            ip_mode: MODE_WHITELIST.into(),
            ip_sets: vec!["cn".into()],
            ..Access::default()
        };
        assert!(whitelist.check_sets_with(&registry, None).is_ok());
        let missing = Access {
            ip_mode: MODE_BLACKLIST.into(),
            ip_sets: vec!["gone".into()],
            ..Access::default()
        };
        assert!(missing.check_sets_with(&registry, None).is_err());
        let off = Access {
            ip_sets: vec!["gone".into()],
            ..Access::default()
        };
        assert!(off.check_sets_with(&registry, None).is_ok());

        struct Rule {
            name: &'static str,
            access: Access,
        }
        let rules = [
            Rule {
                name: "a",
                access: whitelist.clone(),
            },
            Rule {
                name: "b",
                access: off.clone(),
            },
            Rule {
                name: "c",
                access: Access {
                    ip_mode: MODE_BLACKLIST.into(),
                    ip_sets: vec!["cn".into()],
                    ..Access::default()
                },
            },
        ];
        publish_users_with(
            "t-mod",
            &rules,
            |rule| (&rule.access, format!("t-mod / {}", rule.name)),
            &registry,
            None,
        );
        assert_eq!(registry.users("cn").join(","), "t-mod / a,t-mod / c");
    }

    #[test]
    fn users_excluding_owner() {
        let registry = Registry::new();
        let mut local = HashMap::new();
        local.insert("l".into(), vec!["webservice / a".into()]);
        registry.set_users("webservice", local);
        let mut remote = HashMap::new();
        remote.insert("l".into(), vec!["stun / nas".into()]);
        registry.set_users("stun", remote);

        assert_eq!(
            registry.users("l"),
            vec!["stun / nas".to_owned(), "webservice / a".to_owned()]
        );
        assert_eq!(
            registry.users_excluding("webservice", "l"),
            vec!["stun / nas"]
        );
    }

    #[test]
    fn parse_prefixes_unmap() {
        let prefixes = parse_prefixes(&[
            "::ffff:192.0.2.1".into(),
            "::ffff:198.51.100.0/120".into(),
            "2001:db8::/32".into(),
        ])
        .unwrap();
        let got: Vec<String> = prefixes.iter().map(ToString::to_string).collect();
        assert_eq!(got, ["192.0.2.1/32", "198.51.100.0/24", "2001:db8::/32"]);
    }

    #[test]
    fn deny_list_takes_priority() {
        let registry = Arc::new(Registry::new());
        load(&registry, "t-deny", "198.51.100.0/24\n");
        let whitelist = Access {
            ip_mode: MODE_WHITELIST.into(),
            ip_list: vec!["203.0.113.0/24".into(), "198.51.100.0/24".into()],
            ip_deny_list: vec!["203.0.113.9".into()],
            ip_deny_sets: vec!["t-deny".into()],
            ..Access::default()
        }
        .compile_with(registry.clone(), None)
        .unwrap();
        let off = Access {
            ip_deny_list: vec!["10.0.0.0/8".into()],
            ..Access::default()
        }
        .compile_with(registry.clone(), None)
        .unwrap();
        let blacklist = Access {
            ip_mode: MODE_BLACKLIST.into(),
            ip_list: vec!["192.0.2.1".into()],
            ip_deny_list: vec!["10.0.0.0/8".into()],
            ..Access::default()
        }
        .compile_with(registry.clone(), None)
        .unwrap();
        let cases: Vec<(&str, &Filter, IpAddr, bool)> = vec![
            ("白名单成员", &whitelist, addr("203.0.113.5"), true),
            (
                "白名单成员在拒绝名单",
                &whitelist,
                addr("203.0.113.9"),
                false,
            ),
            ("拒绝订阅命中", &whitelist, addr("198.51.100.7"), false),
            ("关闭模式拒绝", &off, addr("10.1.2.3"), false),
            ("关闭模式放行", &off, addr("8.8.8.8"), true),
            ("黑名单叠加拒绝", &blacklist, addr("10.9.9.9"), false),
            ("黑名单命中", &blacklist, addr("192.0.2.1"), false),
            ("黑名单未命中", &blacklist, addr("8.8.8.8"), true),
        ];
        for (name, filter, address, want) in cases {
            assert_eq!(filter.reason_ip(address).is_empty(), want, "{name}");
        }

        registry.store("t-deny", None);
        assert!(whitelist.reason_ip(addr("198.51.100.7")).is_empty());
        assert!(off.allows(None));

        let mut bad = Access {
            ip_deny_list: vec!["nope".into()],
            ..Access::default()
        };
        assert!(bad.normalize().is_err());
        let mut ok = Access {
            ip_deny_list: vec![" 1.2.3.4 ".into(), "".into()],
            ip_deny_sets: vec!["x".into(), " x ".into(), "".into()],
            ..Access::default()
        };
        ok.normalize().unwrap();
        assert_eq!(ok.ip_deny_list, ["1.2.3.4"]);
        assert_eq!(ok.ip_deny_sets, ["x"]);
    }

    #[test]
    fn deny_sets_are_referenced_without_mode() {
        let registry = Registry::new();
        registry.set_catalog(&[Info {
            key: "t-exists".into(),
            name: "存在".into(),
        }]);
        let access = Access {
            ip_deny_sets: vec!["t-exists".into()],
            ..Access::default()
        };
        let mut users = HashMap::new();
        access.add_users(&mut users, "r1");
        assert_eq!(users["t-exists"], ["r1"]);
        assert!(access.check_sets_with(&registry, None).is_ok());
        let missing = Access {
            ip_deny_sets: vec!["t-gone".into()],
            ..Access::default()
        };
        assert!(missing.check_sets_with(&registry, None).is_err());
        let both = Access {
            ip_mode: MODE_WHITELIST.into(),
            ip_sets: vec!["t-exists".into()],
            ip_deny_sets: vec!["t-exists".into()],
            ..Access::default()
        };
        let mut users = HashMap::new();
        both.add_users(&mut users, "r2");
        assert_eq!(users["t-exists"], ["r2"]);
    }

    #[derive(Default)]
    struct TestGate {
        rules: Mutex<Vec<String>>,
        grants: Mutex<Vec<IpAddr>>,
        users: Mutex<HashMap<String, Vec<String>>>,
    }

    impl KnockGate for TestGate {
        fn rule_exists(&self, key: &str) -> bool {
            self.rules.lock().unwrap().iter().any(|rule| rule == key)
        }

        fn allowed(&self, address: IpAddr, key: &str) -> bool {
            if !self.rule_exists(key) {
                return false;
            }
            let address = unmap(address);
            self.grants
                .lock()
                .unwrap()
                .iter()
                .any(|granted| unmap(*granted) == address)
        }

        fn set_users(&self, _owner: &str, users: HashMap<String, Vec<String>>) {
            *self.users.lock().unwrap() = users;
        }
    }

    #[test]
    fn filter_knock() {
        let registry = Arc::new(Registry::new());
        let gate = Arc::new(TestGate::default());
        gate.rules.lock().unwrap().push("k1".into());
        let inside = peer("203.0.113.5:1").unwrap();
        let outside = peer("198.51.100.5:1").unwrap();

        assert!(Access::default()
            .compile_with(registry.clone(), Some(gate.clone()))
            .is_none());
        let knock_only = Access {
            knock: "k1".into(),
            ..Access::default()
        }
        .compile_with(registry.clone(), Some(gate.clone()))
        .unwrap();
        assert_eq!(knock_only.reason(Some(inside)), DENY_KNOCK);
        gate.grants.lock().unwrap().push(addr("203.0.113.5"));
        assert!(knock_only.allows(Some(inside)));
        assert!(!knock_only.allows(Some(outside)));
        assert_eq!(knock_only.reason(None), DENY_KNOCK);

        let both = Access {
            ip_mode: MODE_WHITELIST.into(),
            ip_list: vec!["198.51.100.0/24".into()],
            knock: "k1".into(),
            ..Access::default()
        }
        .compile_with(registry.clone(), Some(gate.clone()))
        .unwrap();
        assert_eq!(both.reason(Some(inside)), DENY_LIST);
        assert_eq!(both.reason(Some(outside)), DENY_KNOCK);

        let mut access = Access {
            knock: " k1 ".into(),
            ..Access::default()
        };
        access.normalize().unwrap();
        assert_eq!(access.knock, "k1");
        assert!(access
            .check_sets_with(&registry, Some(gate.as_ref()))
            .is_ok());
        access.knock = "nope".into();
        assert!(access
            .check_sets_with(&registry, Some(gate.as_ref()))
            .is_err());
    }

    #[test]
    fn publish_knock_users() {
        struct Rule {
            name: &'static str,
            access: Access,
        }
        let rules = [
            Rule {
                name: "a",
                access: Access {
                    knock: "k1".into(),
                    ..Access::default()
                },
            },
            Rule {
                name: "b",
                access: Access::default(),
            },
            Rule {
                name: "c",
                access: Access {
                    knock: "k1".into(),
                    ..Access::default()
                },
            },
        ];
        let registry = Registry::new();
        let gate = Arc::new(TestGate::default());
        publish_users_with(
            "test",
            &rules,
            |rule| (&rule.access, format!("test / {}", rule.name)),
            &registry,
            Some(gate.as_ref()),
        );
        assert_eq!(
            gate.users.lock().unwrap()["k1"].join(","),
            "test / a,test / c"
        );
    }
}
