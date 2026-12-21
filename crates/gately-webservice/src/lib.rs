//! Go `internal/modules/webservice` 的 Rust 实现。
//!
//! 覆盖配置模型、站点/上游/用户/面板等 CRUD、路由契约、访问控制决策、负载均衡与健康检查、
//! Lucky/nginx 配置映射以及统计视图，并提供发往本实例后台/监听器时的签名访问路径注入。
//! 明文 HTTP/1.1 监听与字节级反向代理转发由 `data_plane` 提供；chunked/SSE、keep-alive、
//! location/user route 池、可信代理链、响应头变量、错误页与同端口热重绑已接入；
//! TLS 终止、h2c、HTTP3 与 WebSocket/101 因禁止新增第三方依赖仍为后续增量。
//! 非代理类站点接口继续以明确的 501 占位响应登记（见 `placeholder`）。

mod adminaddr;
mod config;
mod data_plane;
mod error_styles;
mod hop;
mod login_preview;
mod lucky;
mod nginx_import;
mod panel_preview;
mod panel_sunpanel;
mod proxy;
mod runtime;
mod sitefiles;
mod visitors_store;

pub use adminaddr::{
    hold_web_listen, is_admin_addr, is_web_listen_addr, set_admin_listen, Guard as AdminListenGuard,
};
pub use config::{
    keep_secret, mask, mask_auth_users, mask_users, AuthUser, CacheConfig, CacheRule, ECHKey,
    ECHSettings, ErrorPage, ErrorPageOptions, FileConfig, HealthCheck, IPList, IdentityHeader,
    Listener, Location, LoginPage, OAuthProvider, OIDCClient, OIDCSettings, Panel, PanelLink,
    PathRule, ReplaySettings, Settings, Site, UserRoute, VisitorSettings, SECRET_MASK,
};
pub use data_plane::{status_for, ProxyError, UpstreamResponse};
pub use hop::{
    mark_admin_hop, strip_admin_cookies, strip_admin_cookies_with, upstream_port, AdminDest,
    HopContext,
};
pub use lucky::{convert_lucky_document, LuckyOptions, LuckyReport};
pub use proxy::{plan_proxy, ProxyInput, ProxyPlan};
pub use runtime::{
    access_decision, apply_header_lines, apply_response_policy, match_domain, match_location,
    match_path_rule, match_user_route, parse_error_codes, parse_nginx_conf, parse_upstream,
    path_matches, pool_key, resolve_client, select_site, site_access, AccessDecision, ClientInfo,
    HealthState, ReplayRing, ReplaySummary, TrafficStats, UpstreamPool, UpstreamSpec,
    UpstreamStatus, REPLAY_STEP,
};

use gately_config::Store;
use gately_http::REMOTE_ADDR_HEADER;
use gately_iplist as iplist;
use gately_logbuf::{
    parse_keywords, parse_status, valid_level, FieldCond, Filter, IpMatcher, LogBuffer,
};
use gately_module::{
    Env, HasInstance, LogSourcer, Module as ModuleTrait, ModuleError, Request, Response, Route,
    Runtime, Summarizer,
};
use runtime::rate_metrics::{self, Rate, RatePoint, RATE_SERIES_SECONDS};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use visitors_store::{VisitorQuery, VisitorStore};

const ID: &str = "webservice";
const TITLE: &str = "Web 服务";
const LOCAL_SCOPE: &str = "webservice";

/// 对应 Go `authenticator.cookieName`：站点会话 Cookie 按 listener/site scope 隔离。
pub(crate) fn site_cookie_name(scope: &str) -> String {
    let digest = gately_core::crypto::sha256_hex(scope.as_bytes());
    format!("gately_site_{}", &digest[..12])
}

fn site_host_only(host: &str) -> String {
    let host = if let Some(inner) = host.strip_prefix('[') {
        inner.split_once(']').map_or(inner, |(value, _)| value)
    } else {
        host.split_once(':').map_or(host, |(value, _)| value)
    };
    host.trim().to_ascii_lowercase()
}

fn hmac_hex_prefix(secret: &str, payload: &str) -> String {
    let mac = gately_core::crypto::hmac_sha256(secret.as_bytes(), payload.as_bytes());
    mac.iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// 校验站点用户条目中的口令；明文条目走常量时间比较，bcrypt 条目复用 `gately-auth` 的校验实现。
pub(crate) fn verify_basic_password(password: &str, entry: &str) -> bool {
    if !entry.starts_with("$2") {
        return gately_core::crypto::constant_time_eq(password.as_bytes(), entry.as_bytes());
    }
    if !gately_auth::is_valid_bcrypt_hash(entry) {
        return false;
    }
    // `gately-auth` 只暴露账号级校验入口：用一次性本地账号装载该哈希再验证，避免在此重复实现 bcrypt。
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "gately-verify-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let Ok(store) = Store::open(&dir) else {
        return false;
    };
    let account = gately_auth::Account {
        username: "verify".to_owned(),
        password_hash: entry.to_owned(),
        ..gately_auth::Account::default()
    };
    let Ok(bytes) = serde_json::to_vec(&account) else {
        let _ = fs::remove_dir_all(&dir);
        return false;
    };
    if store
        .save_raw(gately_auth::ACCOUNT_STORE_NAME, &bytes)
        .is_err()
    {
        let _ = fs::remove_dir_all(&dir);
        return false;
    }
    let ok = gately_auth::AccountManager::open(store)
        .ok()
        .and_then(|mut manager| manager.login("127.0.0.1", "verify", password).ok())
        .is_some();
    let _ = fs::remove_dir_all(&dir);
    ok
}

/// 对应 Go `siteSession`：网页认证签名 Cookie 的载荷。
#[derive(Debug, Deserialize)]
struct SiteSessionBlob {
    #[serde(default, rename = "u")]
    user: String,
    #[serde(default, rename = "h")]
    host: String,
    #[serde(default, rename = "s")]
    scope: String,
    #[serde(default, rename = "c")]
    cred: String,
    #[serde(default, rename = "a")]
    aliases: Vec<String>,
    #[serde(default, rename = "sh")]
    shared: bool,
}

/// 校验站点网页认证 Cookie，对应 Go `thirdauth.Verify(secret, "session", ...)` 与 `cookieSession`。
pub(crate) fn verify_site_session(
    secret: &str,
    value: &str,
    scope: &str,
    host: &str,
    users: &[String],
    shared_users: &[crate::AuthUser],
    oauth_users: &[String],
) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some((payload, signature)) = value.split_once('.') else {
        return false;
    };
    let expected = gately_core::crypto::hmac_sha256(secret.as_bytes(), payload.as_bytes());
    let expected: String = expected.iter().map(|byte| format!("{byte:02x}")).collect();
    if !gately_core::crypto::constant_time_eq(signature.as_bytes(), expected.as_bytes()) {
        return false;
    }
    let Some(raw) = gately_core::crypto::base64url_decode(payload) else {
        return false;
    };
    let Ok(envelope) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return false;
    };
    if envelope.get("k").and_then(serde_json::Value::as_str) != Some("session") {
        return false;
    }
    let expires = envelope
        .get("e")
        .and_then(serde_json::Value::as_i64)
        .unwrap_or(0);
    if expires <= runtime::now_secs() {
        return false;
    }
    let Ok(session) = serde_json::from_value::<SiteSessionBlob>(
        envelope
            .get("v")
            .cloned()
            .unwrap_or(serde_json::Value::Null),
    ) else {
        return false;
    };
    let host = site_host_only(host);
    if session.shared {
        let Some(user) = shared_users.iter().find(|user| user.name == session.user) else {
            return false;
        };
        let cred = hmac_hex_prefix(
            secret,
            &format!(
                "shared|{}|{}|{}",
                user.name, user.password, user.totp_secret
            ),
        );
        return gately_core::crypto::constant_time_eq(cred.as_bytes(), session.cred.as_bytes())
            && (session.scope == "sso" || (session.scope == scope && session.host == host));
    }
    if session.host != host || session.scope != scope {
        return false;
    }
    for entry in users {
        let Some((name, _)) = entry.split_once(':') else {
            continue;
        };
        if name == session.user {
            let cred = hmac_hex_prefix(secret, &format!("cred|{entry}"));
            return gately_core::crypto::constant_time_eq(cred.as_bytes(), session.cred.as_bytes());
        }
    }
    // 第三方登录身份：会话不带凭据指纹，按配置中的允许列表即时复核。
    if session.cred.is_empty() {
        if let Some((provider, _)) = session.user.split_once(':') {
            let identities = std::iter::once(session.user.clone()).chain(
                session
                    .aliases
                    .iter()
                    .map(|alias| format!("{provider}:{alias}")),
            );
            return oauth_users.iter().any(|entry| {
                entry == provider
                    || entry.strip_suffix(":*") == Some(provider)
                    || identities.clone().any(|identity| entry == &identity)
            });
        }
    }
    false
}

#[derive(Clone, Default)]
struct CacheEntry {
    items: Vec<(String, u64)>,
}

impl CacheEntry {
    fn stats(&self) -> (u64, u64) {
        (
            self.items.len() as u64,
            self.items.iter().map(|(_, bytes)| bytes).sum(),
        )
    }

    fn purge(&mut self, pattern: &str) -> u64 {
        let before = self.items.len();
        self.items
            .retain(|(path, _)| !cache_path_match(pattern, path));
        (before - self.items.len()) as u64
    }
}

/// Go `cachePathMatch`：不含 `*` 时按路径段前缀匹配，含 `*` 时整条通配。
fn cache_path_match(pattern: &str, path: &str) -> bool {
    if !pattern.contains('*') {
        let prefix = pattern.trim_end_matches('/');
        return prefix == "/" || path == prefix || path.starts_with(&format!("{prefix}/"));
    }
    wildcard_match(pattern.as_bytes(), path.as_bytes())
}

/// Go `wildcardMatch`：只支持 `*`，采用线性回溯避免指数级退化。
fn wildcard_match(pattern: &[u8], value: &[u8]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star = None;
    let mut mark = 0usize;
    while si < value.len() {
        match (pattern.get(pi), value.get(si)) {
            (Some(b'*'), _) => {
                star = Some(pi);
                mark = si;
                pi += 1;
            }
            (Some(expected), Some(actual)) if expected == actual => {
                pi += 1;
                si += 1;
            }
            _ if star.is_some() => {
                pi = star.unwrap_or_default() + 1;
                mark += 1;
                si = mark;
            }
            _ => return false,
        }
    }
    while pattern.get(pi) == Some(&b'*') {
        pi += 1;
    }
    pi == pattern.len()
}

/// IP 列表的进程内运行状态，对应 Go `ipListState`，不持久化。
#[derive(Debug, Clone, Default)]
struct IpListRuntimeState {
    refreshing: bool,
    last_error: String,
    /// 失败后的最早重试时间（Unix 秒），0 表示无退避。
    next_retry: i64,
}

struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    errors: HashMap<String, String>,
    traffic: HashMap<String, Arc<TrafficStats>>,
    /// 站点级统计，键为 `listener/site`；与 Go 的 `siteHandler.metrics` 一一对应。
    site_traffic: HashMap<String, Arc<TrafficStats>>,
    actions: HashMap<String, Arc<runtime::ListenerActions>>,
    pools: HashMap<String, Arc<UpstreamPool>>,
    cache: HashMap<String, CacheEntry>,
    replay: ReplayRing,
    /// 访客审计的纯内存存储；与 State 一起被数据面短时借用。
    visitors: Arc<VisitorStore>,
    bans: Vec<Value>,
    geoip: Value,
    /// IP 列表订阅刷新的运行状态，键为列表 key。
    iplist_states: HashMap<String, IpListRuntimeState>,
    /// 分享链接已兑换次数，键为 `listener/site|linkKey`，重启后清零。
    share_uses: HashMap<String, i64>,
    started: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            store: None,
            logs: None,
            cfg: FileConfig::default(),
            errors: HashMap::new(),
            traffic: HashMap::new(),
            site_traffic: HashMap::new(),
            actions: HashMap::new(),
            pools: HashMap::new(),
            cache: HashMap::new(),
            replay: ReplayRing::new(1),
            visitors: Arc::new(VisitorStore::default()),
            bans: Vec::new(),
            geoip: json!({"loaded": false}),
            iplist_states: HashMap::new(),
            share_uses: HashMap::new(),
            started: false,
        }
    }
}

/// Web 服务模块。
#[derive(Clone)]
pub struct Module {
    state: Arc<Mutex<State>>,
    /// 运行中的明文监听器；与 `State` 分开持有，避免 handler 引用 State 造成环。
    runners: Arc<Mutex<data_plane::RunnerMap>>,
    key_counter: Arc<AtomicU64>,
    replay_stop: Arc<AtomicBool>,
    replay_thread: Arc<Mutex<Option<JoinHandle<()>>>>,
    /// IP 列表定时刷新线程；与 State 分开持有，避免 handler 引用 State 造成环。
    iplist_stop: Arc<AtomicBool>,
    iplist_thread: Arc<Mutex<Option<JoinHandle<()>>>>,
    /// WAF 实例存在性查询；未装配 WAF 模块时为 `None`，与 Go 的可选断言一致。
    waf_instances: Option<Arc<dyn HasInstance>>,
}

impl Default for Module {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            runners: Arc::new(Mutex::new(HashMap::new())),
            key_counter: Arc::new(AtomicU64::new(0)),
            replay_stop: Arc::new(AtomicBool::new(false)),
            replay_thread: Arc::new(Mutex::new(None)),
            iplist_stop: Arc::new(AtomicBool::new(false)),
            iplist_thread: Arc::new(Mutex::new(None)),
            waf_instances: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, serde::Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct BatchRef {
    listener: String,
    site: String,
}

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct MoveTarget {
    listener: String,
    group: Option<String>,
    before: String,
    after: String,
}

#[derive(Debug, Default, serde::Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
struct Batch {
    sites: Vec<BatchRef>,
    action: String,
    domains: Vec<String>,
    from: String,
    to: String,
    options: Option<Value>,
    #[serde(rename = "move")]
    move_: Option<MoveTarget>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SiteMoved {
    from: BatchRef,
    to: BatchRef,
}

static BATCH_KEY_SEQ: AtomicU64 = AtomicU64::new(0);

const MAX_BATCH: usize = 500;

fn new_batch_key() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let sequence = BATCH_KEY_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("m{nanos:x}{sequence:x}")
}

/// 与 Go `crud.BatchKeys` 一致：先限制原始数量，再忽略空 key、去重并保序。
fn batch_keys(keys: Vec<String>) -> Result<Vec<String>, String> {
    if keys.len() > MAX_BATCH * 2 {
        return Err(format!("一次最多操作 {MAX_BATCH} 个条目"));
    }
    let mut out = Vec::with_capacity(keys.len());
    let mut seen = HashSet::new();
    for key in keys {
        if !key.is_empty() && seen.insert(key.clone()) {
            out.push(key);
        }
    }
    if out.is_empty() {
        return Err("请选择要操作的条目".into());
    }
    if out.len() > MAX_BATCH {
        return Err(format!("一次最多操作 {MAX_BATCH} 个条目"));
    }
    Ok(out)
}

const MAX_BATCH_DOMAINS: usize = 100;

fn normalize_batch_domains(raw: &[String]) -> Result<Vec<String>, String> {
    if raw.len() > MAX_BATCH_DOMAINS * 2 {
        return Err(format!("一次最多处理 {MAX_BATCH_DOMAINS} 个域名"));
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in raw {
        let (domain, ok) = gately_hostname::normalize_pattern(item.trim());
        if !ok {
            return Err(format!("域名 {:?} 格式错误", item.trim()));
        }
        if !domain.is_empty() && seen.insert(domain.clone()) {
            out.push(domain);
        }
    }
    if out.is_empty() {
        return Err("请填写域名".into());
    }
    if out.len() > MAX_BATCH_DOMAINS {
        return Err(format!("一次最多处理 {MAX_BATCH_DOMAINS} 个域名"));
    }
    Ok(out)
}

fn normalize_replace_pair(from: &str, to: &str) -> Result<(String, String), String> {
    let (from, from_ok) = gately_hostname::normalize(from, false);
    let (to, to_ok) = gately_hostname::normalize(to, false);
    if !from_ok || !to_ok || from.is_empty() || to.is_empty() {
        return Err("请填写要替换的域名与新域名（不含通配符）".into());
    }
    if from.starts_with('*') || to.starts_with('*') {
        return Err("请填写要替换的域名与新域名（不含通配符）".into());
    }
    Ok((from, to))
}

fn replace_domain_suffix(domain: &str, from: &str, to: &str) -> String {
    if domain == from {
        return to.to_owned();
    }
    if let Some(prefix) = domain.strip_suffix(from) {
        if prefix.ends_with('.') {
            return format!("{prefix}{to}");
        }
    }
    domain.to_owned()
}

fn apply_domain_action(
    domains: &[String],
    action: &str,
    list: &[String],
    from: &str,
    to: &str,
) -> Vec<String> {
    let mut out = domains.to_vec();
    match action {
        "addDomains" => {
            for domain in list {
                if !out.contains(domain) {
                    out.push(domain.clone());
                }
            }
        }
        "removeDomains" => out.retain(|domain| !list.contains(domain)),
        "replaceDomain" => {
            let mut next = Vec::with_capacity(out.len());
            for domain in out
                .into_iter()
                .map(|item| replace_domain_suffix(&item, from, to))
            {
                if !next.contains(&domain) {
                    next.push(domain);
                }
            }
            out = next;
        }
        _ => {}
    }
    out
}

fn dedup_batch_refs(refs: &[BatchRef]) -> Result<Vec<BatchRef>, String> {
    if refs.len() > MAX_BATCH * 2 {
        return Err(format!("一次最多操作 {MAX_BATCH} 个站点"));
    }
    let mut unique = Vec::with_capacity(refs.len());
    let mut seen = HashSet::new();
    for reference in refs {
        if seen.insert((reference.listener.clone(), reference.site.clone())) {
            unique.push(reference.clone());
        }
    }
    if unique.is_empty() {
        return Err("请选择要操作的站点".into());
    }
    if unique.len() > MAX_BATCH {
        return Err(format!("一次最多操作 {MAX_BATCH} 个站点"));
    }
    Ok(unique)
}

fn ports_overlap(a: &Listener, b: &Listener) -> bool {
    if (a.network == "tcp4" && b.network == "tcp6") || (a.network == "tcp6" && b.network == "tcp4")
    {
        return false;
    }
    let wild = |ip: &str| ip.is_empty() || ip == "0.0.0.0" || ip == "::";
    a.listen_ip == b.listen_ip || wild(&a.listen_ip) || wild(&b.listen_ip)
}

fn check_http_port_conflict(listener: &Listener, others: &[Listener]) -> Result<(), String> {
    if !listener.enable {
        return Ok(());
    }
    for other in others {
        if other.key == listener.key || !other.enable || !ports_overlap(listener, other) {
            continue;
        }
        let label = if other.name.is_empty() {
            format!(":{}", other.port)
        } else {
            other.name.clone()
        };
        if listener.http_port > 0
            && (listener.http_port == other.port || listener.http_port == other.http_port)
        {
            return Err(format!(
                "HTTP 端口 {} 已被监听「{}」使用",
                listener.http_port, label
            ));
        }
        if other.http_port > 0 && other.http_port == listener.port {
            return Err(format!(
                "端口 {} 已被监听「{}」用作 HTTP 端口",
                listener.port, label
            ));
        }
    }
    Ok(())
}

fn last_index_of_group(sites: &[Site], group: &str) -> Option<usize> {
    sites.iter().rposition(|site| site.group == group)
}

fn check_domain_conflicts(listener: &Listener, added: &HashSet<String>) -> Result<(), String> {
    if added.is_empty() {
        return Ok(());
    }
    let mut owner: HashMap<String, String> = HashMap::new();
    for site in &listener.sites {
        for domain in &site.domains {
            if !added.contains(domain) {
                continue;
            }
            let label = format!("{}/{}", listener.key, site.label());
            if let Some(previous) = owner.get(domain) {
                return Err(format!(
                    "域名 {domain} 同时出现在站点 {previous} 与 {label} 中，同一监听器内只有第一个站点生效"
                ));
            }
            owner.insert(domain.clone(), label);
        }
    }
    Ok(())
}

fn place_moved_sites(
    listener: &mut Listener,
    moving: &[Site],
    target: &MoveTarget,
) -> Result<Vec<String>, String> {
    let mut used: HashSet<String> = listener.sites.iter().map(|site| site.key.clone()).collect();
    let mut keys = Vec::with_capacity(moving.len());
    let mut incoming = Vec::with_capacity(moving.len());
    for site in moving {
        let mut site = site.clone();
        while site.key.is_empty() || site.key == "default" || used.contains(&site.key) {
            site.key = new_batch_key();
        }
        used.insert(site.key.clone());
        keys.push(site.key.clone());
        incoming.push(site);
    }

    let mut at = listener.sites.len();
    let mut group = target.group.clone();
    let anchor = if !target.before.is_empty() {
        Some((target.before.as_str(), false))
    } else if !target.after.is_empty() {
        Some((target.after.as_str(), true))
    } else {
        None
    };
    if let Some((key, after)) = anchor {
        let index = listener
            .sites
            .iter()
            .position(|site| site.key == key)
            .ok_or_else(|| format!("目标监听中的站点 {key} 不存在"))?;
        at = if after { index + 1 } else { index };
        // 锚点分组覆盖显式 group，与 Go placeMovedSites 一致。
        group = Some(listener.sites[index].group.clone());
    } else if let Some(name) = &group {
        if let Some(index) = last_index_of_group(&listener.sites, name) {
            at = index + 1;
        } else if !name.is_empty() {
            if let Some(index) = listener.sites.iter().position(|site| site.group.is_empty()) {
                at = index;
            }
        }
    }
    if let Some(name) = &group {
        for site in &mut incoming {
            site.group = name.clone();
        }
    }
    for (offset, site) in incoming.into_iter().enumerate() {
        listener.sites.insert(at + offset, site);
    }
    Ok(keys)
}

impl Module {
    pub fn new() -> Self {
        Self::default()
    }

    /// 注入 WAF 实例查询能力；未注入时批量设置不校验 WAF 引用。
    pub fn with_waf_instances(mut self, instances: Arc<dyn HasInstance>) -> Self {
        self.waf_instances = Some(instances);
        self
    }

    fn lock(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn stop_runners(runners: &Mutex<data_plane::RunnerMap>) {
        runners
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
    }

    /// 已绑定监听器的实际地址，主要供端口 0 的集成测试与运维视图使用。
    pub fn listener_addr(&self, listener_key: &str) -> Option<std::net::SocketAddr> {
        let runners = self
            .runners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        runners
            .get(listener_key)
            .and_then(|runner| runner.local_addr().ok())
    }

    fn new_key(&self, prefix: &str) -> String {
        let counter = self.key_counter.fetch_add(1, Ordering::Relaxed);
        let nanos = runtime::now_ns();
        format!("{prefix}{nanos:x}{counter:x}")
    }

    fn save_locked(state: &State) -> Result<(), String> {
        let Some(store) = &state.store else {
            return Ok(());
        };
        let mut bytes = serde_json::to_vec_pretty(&state.cfg).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|error| error.0)
    }

    fn log_locked(state: &State, source: &str, message: impl Into<String>) {
        if let Some(logs) = &state.logs {
            logs.push("info", source, message.into());
        }
    }

    fn publish_locked(state: &State) {
        let mut refs = Vec::new();
        for listener in &state.cfg.listeners {
            let mut add = |site: &Site, label: String| {
                refs.push((runtime::site_access(site), label));
            };
            for site in &listener.sites {
                add(
                    site,
                    format!("{LOCAL_SCOPE} / {} / {}", listener.label(), site.label()),
                );
            }
            if listener.default.enable {
                add(
                    &listener.default,
                    format!("{LOCAL_SCOPE} / {} / 默认站点", listener.label()),
                );
            }
        }
        iplist::publish_users(ID, &refs, |item| (&item.0, item.1.clone()));
    }

    fn insert_pool_locked(
        pools: &mut HashMap<String, Arc<UpstreamPool>>,
        key: String,
        targets: &[String],
        policy: &str,
        scope: &str,
        match_: &str,
    ) {
        if targets.is_empty() {
            return;
        }
        if let Some(existing) = pools.get(&key) {
            if existing.matches(targets, policy) {
                return;
            }
        }
        if let Ok(pool) = UpstreamPool::new(targets, policy) {
            pools.insert(key, Arc::new(pool.with_scope(scope, match_)));
        }
    }

    fn rebuild_runtime_locked(state: &mut State) {
        let mut pools = std::mem::take(&mut state.pools);
        let mut traffic = std::mem::take(&mut state.traffic);
        let mut site_traffic = std::mem::take(&mut state.site_traffic);
        let mut actions = std::mem::take(&mut state.actions);
        if state.started && state.cfg.settings.enable {
            for listener in &state.cfg.listeners {
                if !listener.enable {
                    continue;
                }
                let action = actions
                    .remove(&listener.key)
                    .unwrap_or_else(|| Arc::new(runtime::ListenerActions::default()));
                actions.insert(listener.key.clone(), action);
                for site in listener
                    .sites
                    .iter()
                    .chain(std::iter::once(&listener.default))
                {
                    if !site.enable {
                        continue;
                    }
                    let site_key = format!("{}/{}", listener.key, site.key);
                    let site_stats = site_traffic
                        .remove(&site_key)
                        .unwrap_or_else(|| Arc::new(TrafficStats::default()));
                    site_traffic.insert(site_key, site_stats);
                    if site.targets.is_empty() {
                        continue;
                    }
                    let base_key = pool_key(&listener.key, &site.key, None, None);
                    Self::insert_pool_locked(
                        &mut pools,
                        base_key.clone(),
                        &site.targets,
                        &site.lb_policy,
                        "site",
                        &site.key,
                    );
                    for location in &site.locations {
                        let key = pool_key(
                            &listener.key,
                            &site.key,
                            None,
                            Some(location.prefix.as_str()),
                        );
                        if location.targets.is_empty() {
                            if let Some(pool) = pools.get(&base_key).cloned() {
                                pools.insert(key, pool);
                            }
                        } else {
                            Self::insert_pool_locked(
                                &mut pools,
                                key,
                                &location.targets,
                                &site.lb_policy,
                                "location",
                                &location.prefix,
                            );
                        }
                    }
                    for (index, route) in site.user_routes.iter().enumerate() {
                        if route.targets.is_empty() {
                            continue;
                        }
                        let route_key = pool_key(&listener.key, &site.key, Some(index), None);
                        let users = route.users.join(",");
                        Self::insert_pool_locked(
                            &mut pools,
                            route_key.clone(),
                            &route.targets,
                            &site.lb_policy,
                            "user",
                            &users,
                        );
                        for location in &site.locations {
                            let key = pool_key(
                                &listener.key,
                                &site.key,
                                Some(index),
                                Some(location.prefix.as_str()),
                            );
                            if location.targets.is_empty() {
                                if let Some(pool) = pools.get(&route_key).cloned() {
                                    pools.insert(key, pool);
                                }
                            } else {
                                Self::insert_pool_locked(
                                    &mut pools,
                                    key,
                                    &location.targets,
                                    &site.lb_policy,
                                    "location",
                                    &location.prefix,
                                );
                            }
                        }
                    }
                }
            }
        }
        let keys: Vec<String> = pools.keys().cloned().collect();
        state.traffic = keys
            .into_iter()
            .map(|key| {
                let stats = traffic
                    .remove(&key)
                    .unwrap_or_else(|| Arc::new(TrafficStats::default()));
                (key, stats)
            })
            .collect();
        state.site_traffic = site_traffic;
        state.actions = actions;
        state.pools = pools;
    }

    /// 配置变更后的同端口热重绑：socket 字段不变时只让处理器读取新快照；变化时才重建监听。
    fn sync_runners(&self) {
        let (listeners, started, enabled) = {
            let state = Self::lock(&self.state);
            (
                state.cfg.listeners.clone(),
                state.started,
                state.cfg.settings.enable,
            )
        };
        if !started || !enabled {
            return;
        }
        let mut runners = self
            .runners
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let stale: Vec<String> = runners
            .keys()
            .filter(|key| {
                !listeners
                    .iter()
                    .any(|listener| &listener.key == *key && listener.enable)
            })
            .cloned()
            .collect();
        for key in stale {
            runners.remove(&key);
        }
        let mut outcomes = Vec::new();
        for listener in listeners.iter().filter(|item| item.enable) {
            let needs_bind = runners
                .get(&listener.key)
                .is_none_or(|runner| !runner.same_socket(listener));
            if !needs_bind {
                continue;
            }
            runners.remove(&listener.key);
            let handler = Arc::new(data_plane::ProxyHandler::new(
                Arc::clone(&self.state),
                &listener.key,
            )) as Arc<dyn gately_http::Handler>;
            match data_plane::ListenerRunner::bind(listener, handler) {
                Ok(Some(runner)) => {
                    let addr = runner
                        .local_addr()
                        .map(|value| value.to_string())
                        .unwrap_or_default();
                    Self::log_locked(
                        &Self::lock(&self.state),
                        ID,
                        format!(
                            "监听器 {} 热重绑 {}",
                            listener_log_label(listener, &listeners),
                            addr
                        ),
                    );
                    runners.insert(listener.key.clone(), runner);
                    outcomes.push((listener.key.clone(), None));
                }
                Ok(None) => {}
                Err(error) => outcomes.push((
                    listener.key.clone(),
                    Some(format!(
                        "监听器 {} 绑定失败: {error}",
                        listener_log_label(listener, &listeners)
                    )),
                )),
            }
        }
        drop(runners);
        let mut state = Self::lock(&self.state);
        for (key, error) in outcomes {
            match error {
                Some(message) => {
                    state.errors.insert(key, message);
                }
                None => {
                    state.errors.remove(&key);
                }
            }
        }
    }

    fn handle_settings(&self, request: &Request) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let state = Self::lock(&self.state);
            return json_response(
                serde_json::to_value(state.cfg.settings.view()).unwrap_or(Value::Null),
            );
        }
        let raw: Value = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut submitted: Settings = match serde_json::from_value(raw.clone()) {
            Ok(value) => value,
            Err(error) => return json_error(400, format!("请求格式错误: {error}")),
        };
        let has = |key: &str| raw.get(key).is_some();
        let legacy_sso = raw
            .get("ssoDomain")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        submitted.normalize();
        {
            let state = Self::lock(&self.state);
            let old = &state.cfg.settings;
            if !has("authUsers") {
                submitted.auth_users = old.auth_users.clone();
            }
            if !has("selfServicePassword") {
                submitted.self_service_password = old.self_service_password;
            }
            if !has("passkeyLogin") {
                submitted.passkey_login = old.passkey_login;
            }
            if !has("oidc") {
                submitted.oidc = old.oidc.clone();
            }
            if !has("ssoDomains") && !has("ssoDomain") {
                submitted.sso_domains = old.sso_domains.clone();
            }
            if has("ssoDomain") && legacy_sso.is_empty() {
                submitted.sso_domains.clear();
            }
            submitted.sso_domain.clear();
            submitted.restore_secrets(old);
            submitted.auth_secret = old.auth_secret.clone();
        }
        if let Err(error) = submitted.validate() {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        let old = state.cfg.settings.clone();
        state.cfg.settings = submitted.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.settings = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        let replay_size = state.cfg.replay.effective().size_mb;
        state.replay.set_limit(replay_size);
        json_response(serde_json::to_value(submitted.view()).unwrap_or(Value::Null))
    }

    fn handle_secrets(&self, kind: &str) -> Response {
        let state = Self::lock(&self.state);
        let value = match kind {
            "marker" => json!({"authMarkerKey": state.cfg.settings.auth_marker_key}),
            "totp" => {
                let mut out = serde_json::Map::new();
                for user in &state.cfg.settings.auth_users {
                    out.insert(user.name.clone(), Value::String(user.totp_secret.clone()));
                }
                Value::Object(out)
            }
            "oauth" => {
                let mut out = serde_json::Map::new();
                for provider in &state.cfg.settings.oauth_providers {
                    out.insert(
                        provider.key.clone(),
                        Value::String(provider.client_secret.clone()),
                    );
                }
                Value::Object(out)
            }
            _ => return json_error(400, "未知的密钥类型"),
        };
        json_response(value)
    }

    fn handle_totp_secret(&self, request: &Request) -> Response {
        #[derive(serde::Deserialize, Default)]
        #[serde(default, rename_all = "camelCase")]
        struct Body {
            name: String,
        }
        let body: Body = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let secret = gately_auth::new_totp_secret();
        let url = gately_auth::totp_url(&secret, body.name.trim());
        json_response(json!({"secret": secret, "url": url}))
    }

    fn has_other_auth(site: &Site) -> bool {
        (site.basic_auth && !site.users.is_empty())
            || (site.web_auth && (!site.users.is_empty() || !site.oauth_users.is_empty()))
    }

    fn set_site_shared_users(site: &mut Site, on: bool, disable_auth: bool) -> Result<(), String> {
        if site.shared_users == on {
            return Ok(());
        }
        if on {
            if site.type_ == config::TYPE_CLOSE {
                return Err("断开连接的站点不经过认证".into());
            }
            if !site.forward_auth.url.is_empty() {
                return Err("站点使用转发认证，不能同时使用共享用户".into());
            }
            if !site.basic_auth && !site.web_auth {
                site.web_auth = true;
            }
            site.shared_users = true;
            return Ok(());
        }
        if (site.basic_auth || site.web_auth) && !Self::has_other_auth(site) {
            if !disable_auth {
                return Err(
                    "站点只通过共享用户认证，取消后将无需登录即可访问，需同时确认关闭认证（disableAuth）"
                        .into(),
                );
            }
            site.basic_auth = false;
            site.web_auth = false;
        }
        site.shared_users = false;
        Ok(())
    }

    fn users_view(state: &State) -> Value {
        let settings = &state.cfg.settings;
        let mut sites = Vec::new();
        for listener in &state.cfg.listeners {
            let mut add = |site: &Site, is_default: bool| {
                if site.type_ == config::TYPE_CLOSE || (is_default && !site.enable) {
                    return;
                }
                sites.push(json!({
                    "listener": listener.key,
                    "listenerName": listener.name,
                    "port": listener.port,
                    "tls": listener.tls,
                    "listenerEnable": listener.enable,
                    "site": site.key,
                    "name": site.name,
                    "domains": site.domains,
                    "group": site.group,
                    "enable": site.enable,
                    "default": is_default,
                    "type": site.type_,
                    "basicAuth": site.basic_auth,
                    "webAuth": site.web_auth,
                    "sharedUsers": site.shared_users,
                    "otherAuth": Self::has_other_auth(site),
                    "forwardAuth": !site.forward_auth.url.is_empty(),
                }));
            };
            for site in &listener.sites {
                add(site, false);
            }
            add(&listener.default, true);
        }
        json!({
            "authUsers": config::mask_auth_users(&settings.auth_users),
            "oidc": config::mask_oidc(&settings.oidc),
            "passkeyLogin": settings.passkey_login,
            "selfServicePassword": settings.self_service_password,
            "sites": sites,
            "ssoDomains": settings.sso_domains,
        })
    }

    fn handle_users(&self, request: &Request) -> Response {
        let state = Self::lock(&self.state);
        if request.method.eq_ignore_ascii_case("GET") {
            return json_response(Self::users_view(&state));
        }
        #[derive(Default, serde::Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct SiteSharedUsers {
            listener: String,
            site: String,
            shared_users: bool,
            disable_auth: bool,
        }
        #[derive(Default, serde::Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct UsersRequest {
            auth_users: Vec<AuthUser>,
            oidc: OIDCSettings,
            passkey_login: bool,
            self_service_password: bool,
            sites: Vec<SiteSharedUsers>,
            sso_domains: Vec<String>,
            sso_domain: String,
        }
        let mut submitted: UsersRequest = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = state;
        let old_settings = state.cfg.settings.clone();
        let old_listeners = state.cfg.listeners.clone();
        let mut settings = old_settings.clone();
        let mut listeners = old_listeners.clone();
        config::keep_auth_users(&old_settings.auth_users, &mut submitted.auth_users);
        config::keep_oidc(&old_settings.oidc, &mut submitted.oidc);
        settings.auth_users = submitted.auth_users;
        settings.oidc = submitted.oidc;
        settings.passkey_login = submitted.passkey_login;
        settings.self_service_password = submitted.self_service_password;
        if !submitted.sso_domain.is_empty()
            && !submitted.sso_domains.contains(&submitted.sso_domain)
        {
            settings.sso_domains.push(submitted.sso_domain);
        } else {
            settings.sso_domains = submitted.sso_domains;
        }
        let mut changed = std::collections::HashSet::new();
        for change in &submitted.sites {
            let Some(listener) = listeners
                .iter_mut()
                .find(|listener| listener.key == change.listener)
            else {
                return json_error(400, format!("监听器 {} 不存在", change.listener));
            };
            let label = if change.site == "default" {
                listener.default.label()
            } else if let Some(site) = listener.sites.iter().find(|site| site.key == change.site) {
                site.label()
            } else {
                return json_error(400, format!("站点 {} 不存在", change.site));
            };
            let result = if change.site == "default" {
                Self::set_site_shared_users(
                    &mut listener.default,
                    change.shared_users,
                    change.disable_auth,
                )
            } else {
                let site = listener
                    .sites
                    .iter_mut()
                    .find(|site| site.key == change.site)
                    .expect("站点已存在");
                Self::set_site_shared_users(site, change.shared_users, change.disable_auth)
            };
            if let Err(error) = result {
                return json_error(400, format!("站点 {label}: {error}"));
            }
            changed.insert(listener.key.clone());
        }
        for listener in &mut listeners {
            if !changed.contains(&listener.key) {
                continue;
            }
            if let Err(error) = listener.validate() {
                return json_error(400, error);
            }
        }
        state.cfg.settings = settings;
        state.cfg.listeners = listeners;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.settings = old_settings;
            state.cfg.listeners = old_listeners;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(Self::users_view(&state))
    }

    fn handle_delete_passkey(&self, user_id: &str, credential: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(user) = state
            .cfg
            .settings
            .auth_users
            .iter_mut()
            .find(|user| user.id == user_id)
        else {
            return json_error(404, "用户不存在");
        };
        let before = user.passkeys.len();
        user.passkeys.retain(|value| {
            value.get("id").and_then(Value::as_str) != Some(credential)
                && value.as_str() != Some(credential)
        });
        if user.passkeys.len() == before {
            return json_error(404, "Passkey 不存在");
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(Self::users_view(&state))
    }

    /// 与 Go `Module.findSiteLocked` 一致：只在运行中的监听器里查找启用站点。
    fn site_running(state: &State, listener: &str, site: &str) -> bool {
        let found = state
            .cfg
            .listeners
            .iter()
            .find(|item| item.key == listener && item.enable);
        state.started
            && state.cfg.settings.enable
            && found.is_some_and(|item| !state.errors.contains_key(&item.key))
            && found.is_some_and(|item| {
                if site == "default" {
                    item.default.enable
                } else {
                    item.sites
                        .iter()
                        .any(|entry| entry.key == site && entry.enable)
                }
            })
    }

    /// 与 Go `siteCache` 一致：只在运行中的监听器里查找站点。
    fn cache_site_info(state: &State, listener: &str, site: &str) -> Option<(bool, i64)> {
        let found = state
            .cfg
            .listeners
            .iter()
            .find(|item| item.key == listener && item.enable)?;
        let target = if site == "default" {
            &found.default
        } else {
            found.sites.iter().find(|item| item.key == site)?
        };
        Some((target.cache.enable, target.cache.max_mb))
    }

    /// 与 Go `cacheStats` 一致：启用状态来自配置，条目数来自当前缓存。
    fn cache_stats_value(
        state: &State,
        listener: &str,
        site: &str,
        enabled: bool,
        max_mb: i64,
    ) -> Value {
        if !enabled {
            return json!({"enabled": false, "entries": 0, "bytes": 0, "maxBytes": 0});
        }
        let (entries, bytes) = state
            .cache
            .get(&format!("{listener}/{site}"))
            .map(CacheEntry::stats)
            .unwrap_or((0, 0));
        let max_bytes = (max_mb.max(0) as u64).saturating_mul(1024 * 1024);
        json!({
            "enabled": true,
            "entries": entries,
            "bytes": bytes,
            "maxBytes": max_bytes,
        })
    }

    fn handle_cache(&self, request: &Request) -> Response {
        let mut state = Self::lock(&self.state);
        if request.method.eq_ignore_ascii_case("GET") {
            let listener = query_param(request, "listener").unwrap_or("");
            let site = query_param(request, "site").unwrap_or("");
            let Some((enabled, max_mb)) = Self::cache_site_info(&state, listener, site) else {
                return json_error(404, "站点不存在或所属监听未运行");
            };
            return json_response(Self::cache_stats_value(
                &state, listener, site, enabled, max_mb,
            ));
        }
        #[derive(serde::Deserialize, Default)]
        #[serde(default)]
        struct Purge {
            listener: String,
            site: String,
            path: String,
        }
        let purge: Purge = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let path = purge.path.trim().to_owned();
        if !path.is_empty() {
            if let Err(error) = config::validate_cache_path(&path) {
                return json_error(400, error);
            }
        }
        let Some((enabled, max_mb)) = Self::cache_site_info(&state, &purge.listener, &purge.site)
        else {
            return json_error(404, "站点不存在或所属监听未运行");
        };
        if !enabled {
            return json_error(400, "站点未启用响应缓存");
        }
        let key = format!("{}/{}", purge.listener, purge.site);
        let removed = state
            .cache
            .get_mut(&key)
            .map(|entry| entry.purge(&path))
            .unwrap_or(0);
        let mut value = Self::cache_stats_value(&state, &purge.listener, &purge.site, true, max_mb);
        if let Some(object) = value.as_object_mut() {
            object.insert("removed".into(), json!(removed));
        }
        json_response(value)
    }

    fn handle_stats(&self, request: &Request) -> Response {
        let state = Self::lock(&self.state);
        let listener = query_param(request, "listener").unwrap_or("");
        let site = query_param(request, "site").unwrap_or("");
        let minutes = query_param(request, "minutes")
            .and_then(|value| value.parse::<i64>().ok())
            .unwrap_or(0);
        let window = if (1..=1440).contains(&minutes) {
            minutes as usize
        } else {
            60
        };
        let found = state
            .cfg
            .listeners
            .iter()
            .find(|item| item.key == listener && item.enable);
        let site_exists = state.started
            && state.cfg.settings.enable
            && found.is_some_and(|item| !state.errors.contains_key(&item.key))
            && found.is_some_and(|item| {
                if site == "default" {
                    item.default.enable
                } else {
                    item.sites
                        .iter()
                        .any(|entry| entry.key == site && entry.enable)
                }
            });
        if !site_exists {
            return json_error(404, "站点不存在或所属监听未运行");
        }
        let key = format!("{listener}/{site}");
        let stats = state.site_traffic.get(&key);
        let current = runtime::now_minute();
        let view = stats
            .map(|stats| stats.view(window, current))
            .unwrap_or_else(|| TrafficStats::default().view(window, current));
        let mut value = serde_json::to_value(view).unwrap_or_else(|_| json!({}));
        let blocked = stats
            .map(|stats| stats.blocked_value())
            .unwrap_or_else(|| TrafficStats::default().blocked_value());
        let prefix = format!("{key}/");
        let upstreams: Vec<_> = state
            .pools
            .iter()
            .filter(|(pool_key, _)| pool_key.starts_with(&prefix))
            .flat_map(|(_, pool)| pool.status())
            .collect();
        if let Some(object) = value.as_object_mut() {
            object.insert("blocked".into(), blocked);
            object.insert("upstreams".into(), json!(upstreams));
        }
        json_response(value)
    }

    fn handle_metrics(&self) -> Response {
        let state = Self::lock(&self.state);
        let mut samples = Vec::new();
        if state.started && state.cfg.settings.enable {
            let mut rows: Vec<(String, String, String, Arc<TrafficStats>)> = Vec::new();
            for listener in &state.cfg.listeners {
                if !listener.enable {
                    continue;
                }
                let listener_label = format!("{}#{}", listener.name, listener.key);
                for site in listener
                    .sites
                    .iter()
                    .chain(std::iter::once(&listener.default))
                    .filter(|site| site.enable)
                {
                    let key = format!("{}/{}", listener.key, site.key);
                    if let Some(stats) = state.site_traffic.get(&key) {
                        rows.push((listener_label.clone(), site.label(), key, Arc::clone(stats)));
                    }
                }
            }
            rows.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));

            for (listener_label, site_label, _, stats) in &rows {
                let snapshot = stats.snapshot();
                let base = metric_base_labels(listener_label, site_label);
                add_metric(
                    &mut samples,
                    "gately_site_requests_total",
                    "gately_site_requests_total",
                    "Total requests handled by the site",
                    "counter",
                    base.clone(),
                    snapshot["requests"].as_u64().unwrap_or(0) as f64,
                );
                add_metric(
                    &mut samples,
                    "gately_site_errors_total",
                    "gately_site_errors_total",
                    "Backend errors of the site",
                    "counter",
                    base.clone(),
                    snapshot["errors"].as_u64().unwrap_or(0) as f64,
                );
                add_metric(
                    &mut samples,
                    "gately_site_active_requests",
                    "gately_site_active_requests",
                    "Requests currently in flight for the site",
                    "gauge",
                    base.clone(),
                    snapshot["active"].as_u64().unwrap_or(0) as f64,
                );
                add_metric(
                    &mut samples,
                    "gately_site_response_bytes_total",
                    "gately_site_response_bytes_total",
                    "Total response bytes of the site",
                    "counter",
                    base.clone(),
                    snapshot["bytesOut"].as_u64().unwrap_or(0) as f64,
                );
                let status = stats.status_counts();
                for (index, class) in ["2xx", "3xx", "4xx", "5xx"].iter().enumerate() {
                    let mut labels = base.clone();
                    labels.insert("class".to_owned(), (*class).to_owned());
                    add_metric(
                        &mut samples,
                        "gately_site_responses_total",
                        "gately_site_responses_total",
                        "Responses of the site by status class",
                        "counter",
                        labels,
                        status[index + 2] as f64,
                    );
                }
                let blocked = stats.blocked_value();
                for reason in ["ban", "ip", "country", "rateLimit", "waf"] {
                    let mut labels = base.clone();
                    labels.insert("reason".to_owned(), reason.to_owned());
                    add_metric(
                        &mut samples,
                        "gately_site_blocked_total",
                        "gately_site_blocked_total",
                        "Requests blocked by the site by reason",
                        "counter",
                        labels,
                        blocked[reason].as_u64().unwrap_or(0) as f64,
                    );
                }
                let (counts, sums) = stats.latency_totals();
                let total: u64 = counts.iter().sum();
                let sum_ms: f64 = sums.iter().sum();
                let mut next = 0usize;
                let mut cumulative = 0u64;
                for bound_ms in runtime::LATENCY_EXPORT_BOUNDS {
                    while next + 1 < runtime::LATENCY_BUCKETS
                        && runtime::latency_bound(next) <= bound_ms
                    {
                        cumulative += counts[next];
                        next += 1;
                    }
                    let mut labels = base.clone();
                    labels.insert("le".to_owned(), format_metric_value(bound_ms / 1000.0));
                    add_metric(
                        &mut samples,
                        "gately_site_request_duration_seconds_bucket",
                        "gately_site_request_duration_seconds",
                        "Time to first response byte of the site in seconds (excludes upgraded and aborted requests)",
                        "histogram",
                        labels,
                        cumulative as f64,
                    );
                }
                let mut labels = base.clone();
                labels.insert("le".to_owned(), "+Inf".to_owned());
                add_metric(
                    &mut samples,
                    "gately_site_request_duration_seconds_bucket",
                    "gately_site_request_duration_seconds",
                    "Time to first response byte of the site in seconds (excludes upgraded and aborted requests)",
                    "histogram",
                    labels,
                    total as f64,
                );
                // Go 的 _sum / _count 采样点未设置 Family，写入时按各自名称独立成族。
                add_metric(
                    &mut samples,
                    "gately_site_request_duration_seconds_sum",
                    "gately_site_request_duration_seconds_sum",
                    "",
                    "gauge",
                    base.clone(),
                    sum_ms / 1000.0,
                );
                add_metric(
                    &mut samples,
                    "gately_site_request_duration_seconds_count",
                    "gately_site_request_duration_seconds_count",
                    "",
                    "gauge",
                    base.clone(),
                    total as f64,
                );
            }

            for (listener_label, site_label, key, _) in &rows {
                let prefix = format!("{key}/");
                let mut upstreams: Vec<_> = state
                    .pools
                    .iter()
                    .filter(|(pool_key, _)| pool_key.starts_with(&prefix))
                    .flat_map(|(_, pool)| pool.status())
                    .collect();
                upstreams.sort_by(|left, right| {
                    left.url
                        .cmp(&right.url)
                        .then_with(|| left.scope.cmp(&right.scope))
                        .then_with(|| left.match_.cmp(&right.match_))
                });
                for upstream in upstreams {
                    let mut labels = metric_base_labels(listener_label, site_label);
                    labels.insert("upstream".to_owned(), upstream.url.clone());
                    match upstream.scope.as_str() {
                        "location" => {
                            labels.insert("route".to_owned(), upstream.match_.clone());
                        }
                        "user" => {
                            labels.insert("route".to_owned(), format!("@{}", upstream.match_));
                        }
                        _ => {}
                    }
                    add_metric(
                        &mut samples,
                        "gately_upstream_up",
                        "gately_upstream_up",
                        "Whether the upstream is healthy (1) or down (0)",
                        "gauge",
                        labels.clone(),
                        if upstream.healthy { 1.0 } else { 0.0 },
                    );
                    add_metric(
                        &mut samples,
                        "gately_upstream_requests_total",
                        "gately_upstream_requests_total",
                        "Requests forwarded to the upstream",
                        "counter",
                        labels.clone(),
                        upstream.requests as f64,
                    );
                    add_metric(
                        &mut samples,
                        "gately_upstream_response_bytes_total",
                        "gately_upstream_response_bytes_total",
                        "Response body bytes received from the upstream",
                        "counter",
                        labels,
                        upstream.bytes as f64,
                    );
                }
            }

            let mut actions: Vec<(String, (u64, u64))> = state
                .cfg
                .listeners
                .iter()
                .filter(|listener| listener.enable)
                .map(|listener| {
                    let label = format!("{}#{}", listener.name, listener.key);
                    let counts = state
                        .actions
                        .get(&listener.key)
                        .map(|counts| counts.counts())
                        .unwrap_or_default();
                    (label, counts)
                })
                .collect();
            actions.sort_by(|left, right| left.0.cmp(&right.0));
            for (listener_label, (redirect, not_found)) in actions {
                for (action, value) in [("https_redirect", redirect), ("not_found", not_found)] {
                    let mut labels = BTreeMap::new();
                    labels.insert("listener".to_owned(), listener_label.clone());
                    labels.insert("action".to_owned(), action.to_owned());
                    add_metric(
                        &mut samples,
                        "gately_listener_requests_total",
                        "gately_listener_requests_total",
                        "Requests handled by the listener itself without a site",
                        "counter",
                        labels,
                        value as f64,
                    );
                }
            }
        }
        let mut response = Response::text(200, write_metric_samples(&samples));
        response.headers.retain(|(name, _)| name != "content-type");
        response.headers.push((
            "content-type".to_owned(),
            "text/plain; version=0.0.4; charset=utf-8".to_owned(),
        ));
        response
    }

    #[allow(clippy::too_many_arguments)]
    fn topology_runtime_upstreams(
        state: &State,
        listener: &Listener,
        site: &Site,
        site_key: &str,
        site_id: &str,
        now: i64,
        window: usize,
        focus: &str,
        want_ip: Option<IpAddr>,
        agg: &mut TopoAgg,
    ) -> Vec<Value> {
        let mut keys = vec![pool_key(&listener.key, site_key, None, None)];
        for location in &site.locations {
            if !location.targets.is_empty() {
                keys.push(pool_key(
                    &listener.key,
                    site_key,
                    None,
                    Some(&location.prefix),
                ));
            }
        }
        for (index, route) in site.user_routes.iter().enumerate() {
            if !route.targets.is_empty() {
                keys.push(pool_key(&listener.key, site_key, Some(index), None));
            }
        }
        let base = site_id.strip_prefix("s:").unwrap_or(site_id);
        let mut out = Vec::new();
        for key in keys {
            let Some(pool) = state.pools.get(&key) else {
                continue;
            };
            for (index, upstream) in pool.status().into_iter().enumerate() {
                let id = format!("u:{base}/{}", out.len());
                let rate = pool.rate(index, now, window);
                if focus == id {
                    rate_metrics::add_series(
                        &mut agg.series,
                        pool.series(index, now, RATE_SERIES_SECONDS),
                    );
                }
                if pool.each_recent(index, now, |ip, last| {
                    agg.add_ip(ip, last, &id, want_ip, false);
                }) {
                    agg.ip_truncated = true;
                }
                let mut value = json!({
                    "id": id,
                    "url": upstream.url,
                    "weight": upstream.weight,
                    "conns": upstream.conns,
                    "requests": upstream.requests,
                    "bytes": upstream.bytes,
                    "healthy": upstream.healthy,
                    "rate": topo_rate_value(rate),
                });
                if !upstream.scope.is_empty() {
                    value["scope"] = json!(upstream.scope);
                }
                if !upstream.match_.is_empty() {
                    value["match"] = json!(upstream.match_);
                }
                if upstream.backup {
                    value["backup"] = json!(true);
                }
                out.push(value);
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn topology_site_snapshot(
        state: &State,
        listener: &Listener,
        site: &Site,
        is_default: bool,
        listener_running: bool,
        now: i64,
        window: usize,
        focus: &str,
        want_ip: Option<IpAddr>,
        agg: &mut TopoAgg,
    ) -> (Value, Rate) {
        let key = if is_default { "default" } else { &site.key };
        let id = format!("s:{}/{}", listener.key, key);
        let site_running = listener_running && site.enable;
        let stats = if site_running {
            state.site_traffic.get(&format!("{}/{}", listener.key, key))
        } else {
            None
        };
        let zero_status = json!({"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0});
        let zero_blocked = json!({"ban": 0, "ip": 0, "country": 0, "rateLimit": 0, "waf": 0});
        let (requests, active, errors, status, blocked) = if let Some(stats) = stats {
            let snapshot = stats.snapshot();
            let counts = stats.status_counts();
            (
                snapshot["requests"].as_u64().unwrap_or(0),
                snapshot["active"].as_u64().unwrap_or(0),
                snapshot["errors"].as_u64().unwrap_or(0),
                json!({
                    "2xx": counts[2], "3xx": counts[3], "4xx": counts[4], "5xx": counts[5],
                }),
                stats.blocked_value(),
            )
        } else {
            (0, 0, 0, zero_status, zero_blocked)
        };
        let rate = stats
            .map(|stats| stats.rate(now, window))
            .unwrap_or_default();
        if let Some(stats) = stats {
            agg.add_focus(
                focus,
                &id,
                &listener.key,
                stats.series(now, RATE_SERIES_SECONDS),
            );
            if stats.each_recent(now, |ip, last| {
                agg.add_ip(ip, last, &id, want_ip, true);
            }) {
                agg.ip_truncated = true;
            }
            for (ip, start, upstream) in stats.active_requests() {
                agg.add_active(ip, start, &id, upstream.as_deref(), want_ip);
            }
        }
        let upstreams = if site_running {
            Self::topology_runtime_upstreams(
                state, listener, site, key, &id, now, window, focus, want_ip, agg,
            )
        } else {
            topology_config_upstreams(site, &id)
        };
        let mut value = json!({
            "id": id,
            "key": key,
            "name": site.label(),
            "type": site.type_,
            "domains": site.domains,
            "enable": site.enable,
            "running": site_running,
            "accessLog": site.access_log,
            "requests": requests,
            "active": active,
            "errors": errors,
            "closed": 0,
            "rate": topo_rate_value(rate),
            "status": status,
            "blocked": blocked,
            "guards": topology_site_guards(site),
            "upstreams": upstreams,
        });
        {
            let object = value.as_object_mut().unwrap();
            if !site.group.is_empty() {
                object.insert("group".into(), json!(site.group));
            }
            if is_default {
                object.insert("default".into(), json!(true));
            }
            let target = topology_site_target(site);
            if !target.is_empty() {
                object.insert("target".into(), json!(target));
            }
        }
        (value, rate)
    }

    fn topology_snapshot_locked(
        state: &State,
        now: i64,
        focus: String,
        window: usize,
        want_ip: Option<IpAddr>,
    ) -> Value {
        let mut agg = TopoAgg::default();
        let mut total_requests = 0u64;
        let mut total_active = 0u64;
        let mut total_rate = Rate::default();
        let mut listeners = Vec::new();
        for listener in &state.cfg.listeners {
            let error = state.errors.get(&listener.key).cloned().unwrap_or_default();
            let running = state.started && listener.enable && error.is_empty();
            let mut listener_requests = 0u64;
            let mut listener_active = 0u64;
            let mut listener_rate = Rate::default();
            let mut sites = Vec::new();
            for site in &listener.sites {
                let (value, rate) = Self::topology_site_snapshot(
                    state, listener, site, false, running, now, window, &focus, want_ip, &mut agg,
                );
                listener_rate.add_rate(rate);
                listener_requests =
                    listener_requests.saturating_add(value["requests"].as_u64().unwrap_or(0));
                listener_active =
                    listener_active.saturating_add(value["active"].as_u64().unwrap_or(0));
                sites.push(value);
            }
            if listener.default.enable {
                let (value, rate) = Self::topology_site_snapshot(
                    state,
                    listener,
                    &listener.default,
                    true,
                    running,
                    now,
                    window,
                    &focus,
                    want_ip,
                    &mut agg,
                );
                listener_rate.add_rate(rate);
                listener_requests =
                    listener_requests.saturating_add(value["requests"].as_u64().unwrap_or(0));
                listener_active =
                    listener_active.saturating_add(value["active"].as_u64().unwrap_or(0));
                sites.push(value);
            }

            let action_state = state.actions.get(&listener.key);
            let (redirect, not_found) = action_state
                .map(|actions| actions.counts())
                .unwrap_or_default();
            let mut actions = Vec::new();
            if running
                && listener.tls
                && (listener.plain_http == "redirect"
                    || (listener.http_port > 0 && listener.http_port_mode == "redirect"))
            {
                let id = format!("a:{}/redirect", listener.key);
                let rate = action_state
                    .map(|actions| actions.rate(true, now, window))
                    .unwrap_or_default();
                if let Some(actions) = action_state {
                    agg.add_focus(
                        &focus,
                        &id,
                        &listener.key,
                        actions.series(true, now, RATE_SERIES_SECONDS),
                    );
                    if actions.each_recent(true, now, |ip, last| {
                        agg.add_ip(ip, last, &id, want_ip, true);
                    }) {
                        agg.ip_truncated = true;
                    }
                }
                listener_rate.add_rate(rate);
                actions.push(json!({
                    "id": id,
                    "kind": "redirect",
                    "requests": redirect,
                    "rate": topo_rate_value(rate),
                }));
            }
            if running && !listener.default.enable {
                let id = format!("a:{}/notfound", listener.key);
                let rate = action_state
                    .map(|actions| actions.rate(false, now, window))
                    .unwrap_or_default();
                if let Some(actions) = action_state {
                    agg.add_focus(
                        &focus,
                        &id,
                        &listener.key,
                        actions.series(false, now, RATE_SERIES_SECONDS),
                    );
                    if actions.each_recent(false, now, |ip, last| {
                        agg.add_ip(ip, last, &id, want_ip, true);
                    }) {
                        agg.ip_truncated = true;
                    }
                }
                listener_rate.add_rate(rate);
                actions.push(json!({
                    "id": id,
                    "kind": "notFound",
                    "requests": not_found,
                    "rate": topo_rate_value(rate),
                }));
            }
            for action in &actions {
                listener_requests =
                    listener_requests.saturating_add(action["requests"].as_u64().unwrap_or(0));
            }
            total_requests = total_requests.saturating_add(listener_requests);
            total_active = total_active.saturating_add(listener_active);
            total_rate.add_rate(listener_rate);

            let mut value = json!({
                "id": format!("l:{}", listener.key),
                "key": listener.key,
                "name": listener.name,
                "enable": listener.enable,
                "running": running,
                "error": error,
                "network": listener.network,
                "listenIp": listener.listen_ip,
                "port": listener.port,
                "tls": listener.tls,
                "http3": listener.http3,
                "plainHttp": listener.plain_http,
                "httpPort": listener.http_port,
                "httpPortMode": listener.http_port_mode,
                "proxyProtocol": listener.accept_proxy_protocol,
                "requests": listener_requests,
                "active": listener_active,
                "rate": topo_rate_value(listener_rate),
                "sites": sites,
                "actions": actions,
            });
            {
                let object = value.as_object_mut().unwrap();
                if error.is_empty() {
                    object.remove("error");
                }
                if listener.http_port == 0 {
                    object.remove("httpPort");
                }
                if listener.http_port_mode.is_empty() {
                    object.remove("httpPortMode");
                }
            }
            listeners.push(value);
        }

        let (ips, ip_total) = agg.finish_ips(want_ip);
        let mut value = json!({
            "time": now,
            "window": window,
            "enabled": state.cfg.settings.enable,
            "requests": total_requests,
            "active": total_active,
            "rate": topo_rate_value(total_rate),
            "listeners": listeners,
            "ips": ips,
            "ipTotal": ip_total,
            "ipTruncated": agg.ip_truncated,
        });
        if !focus.is_empty() {
            value["focus"] = json!(focus);
            if let Some(series) = agg.series.take().filter(|series| !series.is_empty()) {
                value["series"] = json!(series);
            }
        }
        value
    }

    fn stop_replay_sampler(&self) {
        self.replay_stop.store(true, Ordering::Relaxed);
        let handle = self
            .replay_thread
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }

    fn sync_replay_sampler(&self) {
        self.stop_replay_sampler();
        let (enabled, size_mb) = {
            let state = Self::lock(&self.state);
            let settings = state.cfg.replay.effective();
            (state.started && settings.enable, settings.size_mb)
        };
        if !enabled {
            Self::lock(&self.state).replay.clear();
            return;
        }
        Self::lock(&self.state).replay.set_limit(size_mb);
        self.replay_stop.store(false, Ordering::Relaxed);
        let module = self.clone();
        let stop = Arc::clone(&self.replay_stop);
        let handle = std::thread::spawn(move || loop {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_millis() as i64)
                .unwrap_or(0);
            let mut remaining = (now_ms / 1000 / REPLAY_STEP + 1) * REPLAY_STEP * 1000 - now_ms;
            while remaining > 0 {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let chunk = remaining.min(100);
                std::thread::sleep(Duration::from_millis(chunk as u64));
                remaining -= chunk;
            }
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let sample = {
                let state = Module::lock(&module.state);
                if !state.started
                    || !state.cfg.settings.enable
                    || !state.cfg.replay.enable
                    || !state.cfg.listeners.iter().any(|listener| listener.enable)
                {
                    None
                } else {
                    let seconds = runtime::now_ns() / 1_000_000_000;
                    let stamp = (seconds + REPLAY_STEP / 2) / REPLAY_STEP * REPLAY_STEP;
                    let snapshot = Module::topology_snapshot_locked(
                        &state,
                        seconds,
                        String::new(),
                        rate_metrics::RATE_AVG_WINDOW,
                        None,
                    );
                    let summary = ReplaySummary::from_topology(&snapshot);
                    Some((snapshot, summary, stamp))
                }
            };
            if let Some((snapshot, summary, stamp)) = sample {
                Module::lock(&module.state)
                    .replay
                    .push_summary(stamp, snapshot, summary);
            }
        });
        *self
            .replay_thread
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(handle);
    }

    fn stop_iplist_refresher(&self) {
        self.iplist_stop.store(true, Ordering::Relaxed);
        let handle = self
            .iplist_thread
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        if let Some(handle) = handle {
            let _ = handle.join();
        }
    }

    /// 10 分钟轮询到期的订阅列表；模块启动后立即跑一轮，失败列表在退避期内跳过。
    fn sync_iplist_refresher(&self) {
        self.stop_iplist_refresher();
        let enabled = {
            let state = Self::lock(&self.state);
            state.started && state.cfg.settings.enable
        };
        if !enabled {
            return;
        }
        self.iplist_stop.store(false, Ordering::Relaxed);
        let module = self.clone();
        let stop = Arc::clone(&self.iplist_stop);
        let handle = std::thread::spawn(move || {
            module.refresh_due_iplists();
            let mut elapsed_ms = 0u64;
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(500));
                elapsed_ms += 500;
                if elapsed_ms >= 10 * 60 * 1000 {
                    elapsed_ms = 0;
                    module.refresh_due_iplists();
                }
            }
        });
        *self
            .iplist_thread
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(handle);
    }

    fn refresh_due_iplists(&self) {
        let now = runtime::now_secs();
        let due: Vec<String> = {
            let state = Self::lock(&self.state);
            state
                .cfg
                .ip_lists
                .iter()
                .filter(|item| {
                    let runtime_state = state
                        .iplist_states
                        .get(&item.key)
                        .cloned()
                        .unwrap_or_default();
                    if !item.enable || runtime_state.refreshing || runtime_state.next_retry > now {
                        return false;
                    }
                    let loaded = iplist::default_registry().get(&item.key).is_some();
                    if !loaded || item.updated_at.is_empty() {
                        return true;
                    }
                    let updated = runtime::parse_rfc3339_secs(&item.updated_at).unwrap_or(0);
                    now.saturating_sub(updated) >= item.refresh_hours.max(1) * 3600
                })
                .map(|item| item.key.clone())
                .collect()
        };
        for key in due {
            let _ = self.refresh_iplist(&key, false);
        }
    }

    /// 下载单个列表并把结果写入注册表与缓存文件；成功后 ACL 立即生效。
    fn refresh_iplist(&self, key: &str, force: bool) -> Result<Value, String> {
        let now = runtime::now_secs();
        let snapshot = {
            let mut state = Self::lock(&self.state);
            let Some(item) = state
                .cfg
                .ip_lists
                .iter()
                .find(|item| item.key == key)
                .cloned()
            else {
                return Err("IP 列表不存在".into());
            };
            let runtime_state = state.iplist_states.entry(key.to_owned()).or_default();
            if runtime_state.refreshing {
                return Err("正在刷新，请稍候".into());
            }
            if !force && runtime_state.next_retry > now {
                return Err("失败退避中".into());
            }
            runtime_state.refreshing = true;
            item
        };
        let downloaded = Self::download_iplist(&snapshot);
        let mut state = Self::lock(&self.state);
        let Some(current) = state
            .cfg
            .ip_lists
            .iter()
            .find(|item| item.key == key)
            .cloned()
        else {
            return Err("IP 列表已被删除".into());
        };
        state
            .iplist_states
            .entry(key.to_owned())
            .or_default()
            .refreshing = false;
        let (set, count, text) = match downloaded {
            Ok(value) => value,
            Err(error) => {
                let runtime_state = state.iplist_states.entry(key.to_owned()).or_default();
                runtime_state.last_error = error.clone();
                runtime_state.next_retry = now + 3600;
                Self::log_locked(
                    &state,
                    ID,
                    format!("刷新 IP 列表 {} 失败: {}", snapshot.name, error),
                );
                return Err(error);
            }
        };
        if current.url != snapshot.url {
            return Err("下载期间地址已变化".into());
        }
        let cache_path = IpLists::cache_path(&state, key);
        if let Some(path) = cache_path {
            if let Err(error) = config::write_protected_cache(&path, text.as_bytes()) {
                let runtime_state = state.iplist_states.entry(key.to_owned()).or_default();
                runtime_state.last_error = error.clone();
                runtime_state.next_retry = now + 3600;
                return Err(error);
            }
        }
        if current.enable {
            iplist::default_registry().store(key, Some(Arc::new(set)));
        } else {
            iplist::default_registry().store(key, None);
        }
        {
            let runtime_state = state.iplist_states.entry(key.to_owned()).or_default();
            runtime_state.last_error.clear();
            runtime_state.next_retry = 0;
        }
        if let Some(item) = state.cfg.ip_lists.iter_mut().find(|item| item.key == key) {
            item.updated_at = runtime::format_rfc3339_secs(now);
            item.count = count as i64;
        }
        if let Err(error) = Self::save_locked(&state) {
            Self::log_locked(&state, ID, format!("保存 IP 列表状态失败: {error}"));
        }
        Self::log_locked(
            &state,
            ID,
            format!("IP 列表 {} 已更新，共 {count} 条", snapshot.name),
        );
        let view_item = state
            .cfg
            .ip_lists
            .iter()
            .find(|item| item.key == key)
            .cloned()
            .unwrap_or(current);
        Ok(IpLists::view(&state, &view_item))
    }

    fn handle_iplist_refresh(&self, key: &str) -> Response {
        match self.refresh_iplist(key, true) {
            Ok(view) => json_response(view),
            Err(error) if error.contains("不存在") => json_error(404, error),
            Err(error) if error.contains("正在刷新") => json_error(409, error),
            Err(error) => json_error(502, error),
        }
    }

    /// 对应 Go `downloadIPList`：带超时与大小上限下载、解析成功后返回原文供缓存写入。
    fn download_iplist(list: &IPList) -> Result<(iplist::Set, usize, String), String> {
        const MAX_BYTES: u64 = 32 << 20;
        let proxy = list.proxy.trim();
        let mut builder = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(120))
            .timeout_connect(Duration::from_secs(15));
        if proxy.eq_ignore_ascii_case("direct") {
            builder = builder.try_proxy_from_env(false);
        } else if proxy.is_empty() || proxy.eq_ignore_ascii_case("update") {
            builder = builder.try_proxy_from_env(true);
        } else {
            let normalized = proxy
                .replacen("socks5h://", "socks5://", 1)
                .replacen("https://", "http://", 1);
            let parsed = ureq::Proxy::new(&normalized).map_err(|error| error.to_string())?;
            builder = builder.proxy(parsed).try_proxy_from_env(false);
        }
        let response = builder
            .build()
            .get(&list.url)
            .call()
            .map_err(|error| format!("{error}"))?;
        if response.status() != 200 {
            return Err(format!("下载失败: HTTP {}", response.status()));
        }
        let mut data = Vec::new();
        response
            .into_reader()
            .take(MAX_BYTES + 1)
            .read_to_end(&mut data)
            .map_err(|error| error.to_string())?;
        if data.len() as u64 > MAX_BYTES {
            return Err(format!("列表超过 {} MB 上限", MAX_BYTES >> 20));
        }
        let text = String::from_utf8(data).map_err(|error| error.to_string())?;
        let (set, _) = iplist::parse(&text).map_err(|error| error.0)?;
        let count = set.len();
        Ok((set, count, text))
    }

    fn handle_topology(&self, request: &Request) -> Response {
        let focus = topo_clip(
            &query_param_decoded(request, "focus").unwrap_or_default(),
            512,
        );
        let want_ip = match query_param_decoded(request, "ip") {
            Some(ip) if !ip.trim().is_empty() => match ip.parse::<IpAddr>() {
                Ok(ip) => Some(unmap_ip(ip)),
                Err(_) => return json_error(400, "IP 地址无效"),
            },
            _ => None,
        };
        let window = match query_param_decoded(request, "window") {
            Some(value) if !value.trim().is_empty() => match value.parse::<i64>() {
                Ok(value) if (1..=60).contains(&value) => value as usize,
                _ => return json_error(400, "统计时间段无效"),
            },
            _ => 10,
        };
        let now = runtime::now_ns() / 1_000_000_000;
        let state = Self::lock(&self.state);
        json_response(Self::topology_snapshot_locked(
            &state, now, focus, window, want_ip,
        ))
    }

    fn handle_replay(&self, request: &Request, action: &str) -> Response {
        match action {
            "index" => {
                let from = match query_nonneg_i64(request, "from") {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let to = match query_nonneg_i64(request, "to") {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let last = match query_nonneg_i64(request, "last") {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let points = match query_nonneg_i64(request, "points") {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let state = Self::lock(&self.state);
                let settings = state.cfg.replay.effective();
                let mut view = state
                    .replay
                    .index(from, to, last, points.min(1000) as usize);
                view["settings"] = serde_json::to_value(&settings).unwrap_or(Value::Null);
                json_response(view)
            }
            "frame" => {
                let timestamp = match query_nonneg_i64(request, "t") {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let focus = query_param_decoded(request, "focus").unwrap_or_default();
                if !replay_focus_ok(&focus) {
                    return json_error(400, "参数无效");
                }
                let Some(value) = Self::lock(&self.state).replay.frame(timestamp, &focus) else {
                    return json_error(404, "暂无回放数据");
                };
                json_response(value)
            }
            "settings" => {
                let mut submitted: ReplaySettings = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                if let Err(error) = submitted.normalize() {
                    return json_error(400, error);
                }
                {
                    let mut state = Self::lock(&self.state);
                    let old = state.cfg.replay.clone();
                    state.cfg.replay = submitted.clone();
                    state.replay.set_limit(submitted.size_mb);
                    if let Err(error) = Self::save_locked(&state) {
                        state.cfg.replay = old.clone();
                        state.replay.set_limit(old.size_mb);
                        return json_error(500, format!("保存失败: {error}"));
                    }
                }
                self.sync_replay_sampler();
                let state = Self::lock(&self.state);
                let mut view = state.replay.index(0, 0, 0, 0);
                view["settings"] = serde_json::to_value(&submitted).unwrap_or(Value::Null);
                json_response(view)
            }
            _ => json_error(400, "参数无效"),
        }
    }

    fn visitor_settings_info(state: &State) -> Value {
        serde_json::to_value(state.visitors.info()).unwrap_or(Value::Null)
    }

    fn handle_visitors(&self, request: &Request, action: &str) -> Response {
        let mut state = Self::lock(&self.state);
        match action {
            "list" => {
                let int_param = |name: &str| -> i64 {
                    query_param_decoded(request, name)
                        .and_then(|value| value.trim().parse().ok())
                        .unwrap_or(0)
                };
                let query = VisitorQuery {
                    days: int_param("days"),
                    q: topo_clip(&query_param_decoded(request, "q").unwrap_or_default(), 128),
                    filter: query_param_decoded(request, "filter").unwrap_or_default(),
                    site: topo_clip(
                        &query_param_decoded(request, "site").unwrap_or_default(),
                        256,
                    ),
                    sort: query_param_decoded(request, "sort").unwrap_or_default(),
                    offset: int_param("offset").max(0) as usize,
                    limit: int_param("limit").max(0) as usize,
                };
                let result = state
                    .visitors
                    .query(query, &|addr| visitor_banned(&state.bans, addr));
                let mut value = serde_json::to_value(result).unwrap_or(Value::Null);
                value["info"] = Self::visitor_settings_info(&state);
                value["listeners"] =
                    serde_json::to_value(visitor_listener_names(&state)).unwrap_or(Value::Null);
                json_response(value)
            }
            "detail" => {
                let raw = query_param_decoded(request, "ip").unwrap_or_default();
                let Ok(addr) = raw.trim().parse::<IpAddr>() else {
                    return json_error(400, "IP 地址无效");
                };
                let addr = unmap_ip(addr);
                let Some(detail) = state
                    .visitors
                    .detail(addr, &|addr| visitor_banned(&state.bans, addr))
                else {
                    return json_error(404, "没有这个访客的记录");
                };
                let mut value = serde_json::to_value(detail).unwrap_or(Value::Null);
                value["listeners"] =
                    serde_json::to_value(visitor_listener_names(&state)).unwrap_or(Value::Null);
                json_response(value)
            }
            "delete" => {
                #[derive(serde::Deserialize, Default)]
                #[serde(default, rename_all = "camelCase")]
                struct DeleteRequest {
                    ips: Vec<String>,
                    all: bool,
                }
                let body: DeleteRequest = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let deleted = if body.all {
                    state.visitors.clear()
                } else {
                    if body.ips.is_empty() || body.ips.len() > 1000 {
                        return json_error(400, "请选择要删除的访客（一次最多 1000 个）");
                    }
                    let mut addrs = Vec::with_capacity(body.ips.len());
                    for text in &body.ips {
                        match text.trim().parse::<IpAddr>() {
                            Ok(addr) => addrs.push(unmap_ip(addr)),
                            Err(_) => return json_error(400, "IP 地址无效"),
                        }
                    }
                    state.visitors.delete(&addrs)
                };
                json_response(json!({"deleted": deleted}))
            }
            "settings" if request.method.eq_ignore_ascii_case("GET") => {
                json_response(Self::visitor_settings_info(&state))
            }
            "settings" => {
                let mut submitted: VisitorSettings = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                if let Err(error) = submitted.normalize() {
                    return json_error(400, error);
                }
                let old = state.cfg.visitors.clone();
                state.cfg.visitors = submitted.clone();
                if let Err(error) = Self::save_locked(&state) {
                    state.cfg.visitors = old;
                    return json_error(500, format!("保存失败: {error}"));
                }
                state.visitors.apply(submitted);
                json_response(Self::visitor_settings_info(&state))
            }
            _ => placeholder("visitors"),
        }
    }

    fn handle_login_page(&self, request: &Request, preview: bool) -> Response {
        if preview {
            return login_preview::handle(request);
        }
        let mut state = Self::lock(&self.state);
        if request.method.eq_ignore_ascii_case("GET") {
            return json_response(Self::login_page_view(&state));
        }
        let mut submitted: LoginPage = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        if let Err(error) = submitted.validate() {
            return json_error(400, error);
        }
        let old = state.cfg.login_page.clone();
        state.cfg.login_page = submitted;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.login_page = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(Self::login_page_view(&state))
    }

    /// 与 Go `loginPageViewLocked` 一致：返回内置样式与按样式统计的站点数。
    fn login_page_view(state: &State) -> Value {
        let mut site_styles = serde_json::Map::new();
        for listener in &state.cfg.listeners {
            for site in listener
                .sites
                .iter()
                .chain(std::iter::once(&listener.default))
            {
                if !site.login_style.is_empty() {
                    let entry = site_styles
                        .entry(site.login_style.clone())
                        .or_insert(json!(0));
                    *entry = json!(entry.as_u64().unwrap_or(0) + 1);
                }
            }
        }
        json!({
            "loginPage": state.cfg.login_page,
            "styles": config::LOGIN_STYLE_IDS,
            "siteStyles": Value::Object(site_styles),
        })
    }

    fn handle_bans(&self, request: &Request) -> Response {
        let mut state = Self::lock(&self.state);
        match request.method.to_ascii_uppercase().as_str() {
            "GET" => {
                state.bans.sort_by_key(ban_sort_key);
                json_response(Value::Array(state.bans.clone()))
            }
            "POST" => {
                #[derive(serde::Deserialize, Default)]
                #[serde(default)]
                struct Ban {
                    key: String,
                    seconds: i64,
                }
                let ban: Ban = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let addr: IpAddr = match ban.key.trim().parse() {
                    Ok(addr) => unmap_ip(addr),
                    Err(_) => return json_error(400, "IP 地址无效"),
                };
                if ban.seconds < -1 || ban.seconds > MAX_BAN_SECONDS {
                    return json_error(400, "封禁时长不能超过 30 天（-1 表示永久）");
                }
                let key = ban_limit_key(addr);
                if ban_limit_key(request_client_ip(request, &state.cfg.settings)) == key {
                    return json_error(400, "不能封禁你当前使用的地址");
                }
                if let Some(reason) = unbannable_reason(addr, &state.cfg.settings) {
                    return json_error(400, reason);
                }
                let permanent = ban.seconds == -1;
                let mut entry = json!({
                    "key": key,
                    "manual": true,
                    "reason": "手动封禁",
                    "source": "manual",
                });
                if permanent {
                    entry["permanent"] = json!(true);
                } else {
                    let seconds = if ban.seconds == 0 { 86400 } else { ban.seconds };
                    entry["until"] = json!(ban_until(seconds));
                }
                state
                    .bans
                    .retain(|item| item["key"].as_str() != Some(key.as_str()));
                state.bans.push(entry);
                json_response(json!({"key": key}))
            }
            _ => {
                #[derive(serde::Deserialize, Default)]
                #[serde(default)]
                struct Body {
                    key: String,
                }
                let body: Body = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let key = body.key.trim();
                let key = key
                    .parse::<IpAddr>()
                    .map(ban_limit_key)
                    .unwrap_or_else(|_| key.to_owned());
                state
                    .bans
                    .retain(|item| item["key"].as_str() != Some(key.as_str()));
                json_response(json!({"ok": true}))
            }
        }
    }

    fn handle_connections(&self, request: &Request, close: bool) -> Response {
        #[derive(serde::Deserialize, Default)]
        #[serde(default, rename_all = "camelCase")]
        struct CloseConn {
            listener: String,
            site: String,
            id: String,
            ban_seconds: i64,
        }

        let mut state = Self::lock(&self.state);
        if !close {
            let listener = query_param(request, "listener").unwrap_or("");
            let site = query_param(request, "site").unwrap_or("");
            if !Self::site_running(&state, listener, site) {
                return json_error(404, "站点不存在或所属监听未运行");
            }
            let query = query_param(request, "q").unwrap_or("");
            let view = state
                .site_traffic
                .get(&format!("{listener}/{site}"))
                .map(|stats| stats.connections_snapshot(query))
                .unwrap_or_default();
            return json_response(serde_json::to_value(view).unwrap_or_else(|_| json!({})));
        }

        let body: CloseConn = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let id = match body.id.trim().parse::<u64>() {
            Ok(id) => id,
            Err(_) => return json_error(400, "连接编号无效"),
        };
        if body.ban_seconds < -1 || body.ban_seconds > MAX_BAN_SECONDS {
            return json_error(400, "封禁时长不能超过 30 天（-1 表示永久）");
        }
        if !Self::site_running(&state, &body.listener, &body.site) {
            return json_error(404, "站点不存在或所属监听未运行");
        }
        let key = format!("{}/{}", body.listener, body.site);
        let Some(stats) = state.site_traffic.get(&key).cloned() else {
            return json_error(404, "连接已结束");
        };
        let Some((_, addr)) = stats.find_conn(id) else {
            return json_error(404, "连接已结束");
        };
        if body.ban_seconds == 0 {
            let closed = usize::from(stats.close_request(id));
            return json_response(json!({"closed": closed}));
        }
        if ban_limit_key(request_client_ip(request, &state.cfg.settings)) == ban_limit_key(addr) {
            return json_error(400, "不能封禁你当前使用的地址");
        }
        if let Some(reason) = unbannable_reason(addr, &state.cfg.settings) {
            return json_error(400, reason);
        }
        let ban_key = ban_limit_key(addr);
        let mut entry = json!({
            "key": ban_key,
            "manual": true,
            "reason": "从实时连接封禁",
            "source": "manual",
        });
        if body.ban_seconds == -1 {
            entry["permanent"] = json!(true);
        } else {
            entry["until"] = json!(ban_until(body.ban_seconds));
        }
        state
            .bans
            .retain(|item| item["key"].as_str() != Some(ban_key.as_str()));
        state.bans.push(entry);
        let closed: usize = state
            .site_traffic
            .values()
            .map(|stats| stats.close_by_key(&ban_key))
            .sum();
        json_response(json!({"closed": closed, "banKey": ban_key}))
    }

    fn handle_geoip(&self, _request: &Request, action: &str) -> Response {
        let mut state = Self::lock(&self.state);
        match action {
            "info" => json_response(state.geoip.clone()),
            "delete" => {
                if let Some(store) = &state.store {
                    let _ = fs::remove_file(store.dir().join("geoip").join("country.mmdb"));
                }
                state.geoip = json!({"loaded": false});
                json_response(state.geoip.clone())
            }
            "upload" | "download" => placeholder(&format!("geoip/{action}")),
            _ => placeholder("geoip"),
        }
    }

    fn handle_import_nginx(&self, request: &Request) -> Response {
        #[derive(serde::Deserialize, Default)]
        #[serde(default)]
        struct Body {
            text: String,
            config: String,
            apply: bool,
            enable: bool,
        }
        let body: Body = parse_body(request).unwrap_or_default();
        let text = if body.text.is_empty() {
            body.config
        } else {
            body.text
        };
        if text.trim().is_empty() {
            return json_error(400, "请粘贴 nginx 配置");
        }
        let mut state = Self::lock(&self.state);
        let mut report = match nginx_import::import_nginx(&text, &state.cfg.listeners) {
            Ok(report) => report,
            Err(error) => return json_error(400, error),
        };
        if body.apply {
            if report.sites == 0 {
                return json_error(400, "没有可导入的站点");
            }
            for plan in &mut report.plans {
                if let Some(listener) = plan.listener.as_mut() {
                    if listener.key.is_empty() {
                        listener.key = self.new_key("ng");
                    }
                }
                for draft in &mut plan.drafts {
                    if draft.site.key.is_empty() {
                        draft.site.key = self.new_key("s");
                    }
                }
            }
            let original = state.cfg.listeners.clone();
            if let Err(error) = nginx_import::apply_report(&mut state, &mut report, body.enable) {
                state.cfg.listeners = original;
                return json_error(500, error);
            }
            if let Err(error) = Self::save_locked(&state) {
                state.cfg.listeners = original;
                return json_error(500, format!("保存失败: {error}"));
            }
            Self::publish_locked(&state);
            Self::rebuild_runtime_locked(&mut state);
            report.applied = true;
        }
        json_response(serde_json::to_value(report).unwrap_or_default())
    }

    fn handle_sites_move(&self, refs: &[BatchRef], target: Option<MoveTarget>) -> Response {
        let Some(mut target) = target else {
            return json_error(400, "请选择目标监听");
        };
        if target.listener.is_empty() {
            return json_error(400, "请选择目标监听");
        }
        if !target.before.is_empty() && !target.after.is_empty() {
            return json_error(400, "插入位置只能指定一个");
        }
        if let Some(group) = target.group.as_mut() {
            *group = group.trim().to_owned();
            if group.chars().count() > 64 {
                return json_error(400, "分组名称不能超过 64 个字符");
            }
        }
        if refs.len() > 1000 {
            return json_error(400, "一次最多操作 500 个站点");
        }
        let mut unique: Vec<BatchRef> = Vec::new();
        let mut seen = HashSet::new();
        for reference in refs {
            if seen.insert((reference.listener.clone(), reference.site.clone())) {
                unique.push(reference.clone());
            }
        }
        if unique.is_empty() {
            return json_error(400, "请选择要操作的站点");
        }
        if unique.len() > 500 {
            return json_error(400, "一次最多操作 500 个站点");
        }

        let mut state = Self::lock(&self.state);
        let old_listeners = state.cfg.listeners.clone();
        let mut listeners = old_listeners.clone();
        let Some(target_index) = listeners
            .iter()
            .position(|listener| listener.key == target.listener)
        else {
            return json_error(404, format!("目标监听 {} 不存在", target.listener));
        };

        let mut touched = HashSet::new();
        let mut drop: HashMap<String, HashSet<String>> = HashMap::new();
        let mut moving: Vec<Site> = Vec::new();
        let mut moved_from: Vec<String> = Vec::new();
        let mut changed = 0usize;
        let mut unchanged = 0usize;
        for reference in &unique {
            let Some(source_index) = listeners
                .iter()
                .position(|listener| listener.key == reference.listener)
            else {
                return json_error(404, format!("监听器 {} 不存在", reference.listener));
            };
            if reference.site == "default" {
                return json_error(400, "默认站点属于所在监听，不能移到其他监听");
            }
            let Some(site) = listeners[source_index]
                .sites
                .iter()
                .find(|site| site.key == reference.site)
                .cloned()
            else {
                return json_error(404, format!("站点 {} 不存在", reference.site));
            };
            if source_index == target_index {
                unchanged += 1;
                continue;
            }
            drop.entry(reference.listener.clone())
                .or_default()
                .insert(site.key.clone());
            moving.push(site);
            moved_from.push(reference.listener.clone());
            touched.insert(reference.listener.clone());
            changed += 1;
        }
        if moving.is_empty() {
            return json_response(json!({"changed": changed, "unchanged": unchanged, "moved": []}));
        }

        let target_key = listeners[target_index].key.clone();
        let keys = match place_moved_sites(&mut listeners[target_index], &moving, &target) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, error),
        };
        touched.insert(target_key.clone());
        let introduced: HashSet<String> = moving
            .iter()
            .flat_map(|site| site.domains.iter().cloned())
            .collect();

        for listener in &mut listeners {
            if let Some(keys) = drop.get(&listener.key) {
                listener.sites.retain(|site| !keys.contains(&site.key));
            }
        }
        let empty_domains = HashSet::new();
        for listener in &mut listeners {
            if !touched.contains(&listener.key) {
                continue;
            }
            if let Err(error) = listener.validate() {
                return json_error(400, error);
            }
            let added = if listener.key == target_key {
                &introduced
            } else {
                &empty_domains
            };
            if let Err(error) = check_domain_conflicts(listener, added) {
                return json_error(400, error);
            }
        }

        let moved: Vec<SiteMoved> = keys
            .into_iter()
            .enumerate()
            .map(|(index, key)| SiteMoved {
                from: BatchRef {
                    listener: moved_from[index].clone(),
                    site: moving[index].key.clone(),
                },
                to: BatchRef {
                    listener: target_key.clone(),
                    site: key,
                },
            })
            .collect();
        state.cfg.listeners = listeners;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.listeners = old_listeners;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_locked(&state);
        json_response(json!({"changed": changed, "unchanged": unchanged, "moved": moved}))
    }

    fn handle_sites_batch(&self, request: &Request) -> Response {
        let batch: Batch = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        if batch.action == "move" {
            return self.handle_sites_move(&batch.sites, batch.move_);
        }
        let (domains, from, to) = match batch.action.as_str() {
            "addDomains" | "removeDomains" => match normalize_batch_domains(&batch.domains) {
                Ok(domains) => (domains, String::new(), String::new()),
                Err(error) => return json_error(400, error),
            },
            "replaceDomain" => match normalize_replace_pair(&batch.from, &batch.to) {
                Ok((from, to)) => (Vec::new(), from, to),
                Err(error) => return json_error(400, error),
            },
            _ => (Vec::new(), String::new(), String::new()),
        };
        let mut normalized_error_page = None;
        if batch.action == "set" {
            let Some(options) = batch.options.as_ref() else {
                return json_error(400, "请选择要修改的选项");
            };
            let Some(map) = options.as_object() else {
                return json_error(400, "请求格式错误: 选项必须是对象");
            };
            let allowed = [
                "compress",
                "accessLog",
                "cors",
                "forwardedHeaders",
                "denyClose",
                "waf",
                "errorPage",
            ];
            let mut present = false;
            for (key, value) in map {
                if !allowed.contains(&key.as_str()) {
                    return json_error(400, format!("请求格式错误: 未知字段 {key:?}"));
                }
                if value.is_null() {
                    continue;
                }
                present = true;
                match key.as_str() {
                    "compress" | "accessLog" | "cors" | "forwardedHeaders" | "denyClose" => {
                        if !value.is_boolean() {
                            return json_error(400, format!("请求格式错误: 字段 {key:?} 类型错误"));
                        }
                    }
                    "waf" => {
                        let Some(waf) = value.as_str() else {
                            return json_error(400, "请求格式错误: 字段 \"waf\" 类型错误");
                        };
                        let key = waf.trim();
                        if key.chars().count() > 64 {
                            return json_error(400, "WAF 实例标识过长");
                        }
                        // Go 版在 WAF 模块不可用时跳过校验；装配了 WAF 后，非空引用必须存在。
                        if !key.is_empty() {
                            if let Some(instances) = &self.waf_instances {
                                if !instances.has_instance(key) {
                                    return json_error(400, "引用的 WAF 实例不存在");
                                }
                            }
                        }
                    }
                    "errorPage" => {
                        let Some(page) = value.as_object() else {
                            return json_error(400, "错误页设置无效");
                        };
                        for page_key in page.keys() {
                            if page_key != "style" && page_key != "page" {
                                return json_error(
                                    400,
                                    format!("请求格式错误: 错误页未知字段 {page_key:?}"),
                                );
                            }
                        }
                        let mut option = ErrorPageOptions {
                            style: page
                                .get("style")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned(),
                            page: page
                                .get("page")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned(),
                            ..ErrorPageOptions::default()
                        };
                        if let Err(error) = option.validate() {
                            return json_error(400, error);
                        }
                        normalized_error_page = Some((option.style, option.page));
                    }
                    _ => {}
                }
            }
            if !present {
                return json_error(400, "请选择要修改的选项");
            }
        }
        let refs = match dedup_batch_refs(&batch.sites) {
            Ok(refs) => refs,
            Err(error) => return json_error(400, error),
        };
        let mut state = Self::lock(&self.state);
        let old_listeners = state.cfg.listeners.clone();
        let mut listeners = old_listeners.clone();
        for reference in &refs {
            let Some(listener) = listeners
                .iter()
                .find(|listener| listener.key == reference.listener)
            else {
                return json_error(404, format!("监听器 {} 不存在", reference.listener));
            };
            if reference.site != "default"
                && !listener.sites.iter().any(|site| site.key == reference.site)
            {
                return json_error(404, format!("站点 {} 不存在", reference.site));
            }
        }
        let mut touched: BTreeSet<String> = BTreeSet::new();
        let mut introduced: HashMap<String, HashSet<String>> = HashMap::new();
        let mut changed = 0usize;
        let mut unchanged = 0usize;
        let mut to_delete: Vec<(String, String)> = Vec::new();
        for reference in &refs {
            let Some(listener) = listeners
                .iter_mut()
                .find(|item| item.key == reference.listener)
            else {
                continue;
            };
            let listener_key = listener.key.clone();
            let is_default = reference.site == "default";
            let target = if is_default {
                Some(&mut listener.default)
            } else {
                listener
                    .sites
                    .iter_mut()
                    .find(|site| site.key == reference.site)
            };
            let Some(site) = target else {
                continue;
            };
            let before = site.clone();
            match batch.action.as_str() {
                "enable" => site.enable = true,
                "disable" => site.enable = false,
                "delete" if !is_default => {
                    to_delete.push((reference.listener.clone(), reference.site.clone()));
                    touched.insert(listener_key.clone());
                    changed += 1;
                    continue;
                }
                "delete" => return json_error(400, "默认站点无法删除，只能停用或恢复默认"),
                "addDomains" | "removeDomains" | "replaceDomain" => {
                    if is_default {
                        return json_error(400, "默认站点没有域名，不能批量修改域名");
                    }
                    let next = apply_domain_action(
                        &site.domains,
                        batch.action.as_str(),
                        &domains,
                        &from,
                        &to,
                    );
                    if next.is_empty() {
                        return json_error(400, "至少填写一个域名");
                    }
                    if next != site.domains {
                        for domain in &next {
                            if !site.domains.contains(domain) {
                                introduced
                                    .entry(listener_key.clone())
                                    .or_default()
                                    .insert(domain.clone());
                            }
                        }
                        site.domains = next;
                    }
                }
                "set" => {
                    if let Some(options) = &batch.options {
                        if let Some(value) = options.get("accessLog").and_then(Value::as_bool) {
                            site.access_log = value;
                        }
                        if let Some(value) = options.get("compress").and_then(Value::as_bool) {
                            site.compress = value;
                        }
                        if let Some(value) = options.get("cors").and_then(Value::as_bool) {
                            site.cors = value;
                        }
                        if let Some(value) = options.get("denyClose").and_then(Value::as_bool) {
                            site.deny_close = value;
                        }
                        if let Some(value) =
                            options.get("forwardedHeaders").and_then(Value::as_bool)
                        {
                            site.forwarded_headers = value;
                        }
                        if let Some(value) = options.get("waf").and_then(Value::as_str) {
                            site.waf = value.trim().to_owned();
                        }
                        if let Some((style, page)) = &normalized_error_page {
                            if reference.site == "default" || site.type_ != config::TYPE_CLOSE {
                                site.error_page.style = style.clone();
                                site.error_page.page = page.clone();
                            }
                        }
                    }
                }
                other => return json_error(400, format!("未知的批量操作 {other:?}")),
            }
            if *site == before {
                unchanged += 1;
            } else {
                changed += 1;
                touched.insert(listener_key.clone());
            }
        }
        if changed == 0 {
            return json_response(json!({"changed": 0, "unchanged": unchanged, "moved": []}));
        }
        for listener in &mut listeners {
            listener.sites.retain(|site| {
                !to_delete
                    .iter()
                    .any(|(l, s)| l == &listener.key && s == &site.key)
            });
        }
        let error_pages = state.cfg.error_pages.clone();
        let empty_domains = HashSet::new();
        for listener in &mut listeners {
            if !touched.contains(&listener.key) {
                continue;
            }
            if let Err(error) = listener.validate() {
                return json_error(400, error);
            }
            if let Err(error) = check_error_page_refs(listener, &error_pages) {
                return json_error(400, error);
            }
            let added = introduced.get(&listener.key).unwrap_or(&empty_domains);
            if let Err(error) = check_domain_conflicts(listener, added) {
                return json_error(400, error);
            }
        }
        state.cfg.listeners = listeners;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.listeners = old_listeners;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_locked(&state);
        json_response(json!({"changed": changed, "unchanged": unchanged, "moved": []}))
    }

    const MAX_ERROR_PAGES: usize = 32;

    fn localize_error_page_report(
        mut report: runtime::CustomPageReport,
        accept_language: &str,
    ) -> runtime::CustomPageReport {
        let lang = gately_i18n::request_lang(accept_language);
        for item in &mut report.removed {
            *item = gately_i18n::tr(lang, item);
        }
        for item in &mut report.warnings {
            *item = gately_i18n::tr(lang, item);
        }
        report
    }

    /// Go `ErrorPage` 的 JSON 视图：`html`、`file` 与零值 `updatedAt` 均省略。
    fn error_page_full_view(item: &ErrorPage) -> Value {
        let mut value = json!({
            "key": item.key.clone(),
            "name": item.name.clone(),
            "source": item.source.clone(),
            "remark": item.remark.clone(),
        });
        if let Some(object) = value.as_object_mut() {
            if !item.html.is_empty() {
                object.insert("html".into(), Value::String(item.html.clone()));
            }
            if !item.file.is_empty() {
                object.insert("file".into(), Value::String(item.file.clone()));
            }
            if !item.updated_at.is_empty() {
                object.insert("updatedAt".into(), Value::String(item.updated_at.clone()));
            }
        }
        value
    }

    fn handle_get_errorpage(&self, key: &str) -> Response {
        let page = Self::lock(&self.state)
            .cfg
            .error_pages
            .iter()
            .find(|item| item.key == key)
            .cloned();
        match page {
            Some(page) => json_response(Self::error_page_full_view(&page)),
            None => json_error(404, "自定义错误页面不存在"),
        }
    }

    fn handle_errorpage_save(&self, request: &Request, key: Option<&str>) -> Response {
        let mut page: ErrorPage = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let report = match page.validate_with_report() {
            Ok(report) => report,
            Err(error) => return json_error(400, error),
        };
        let mut state = Self::lock(&self.state);
        let (position, page_key) = match key {
            Some(key) => {
                let Some(position) = state
                    .cfg
                    .error_pages
                    .iter()
                    .position(|item| item.key == key)
                else {
                    return json_error(404, "自定义错误页面不存在");
                };
                page.key = key.to_owned();
                (Some(position), page.key.clone())
            }
            None => {
                if state.cfg.error_pages.len() >= Self::MAX_ERROR_PAGES {
                    return json_error(
                        400,
                        format!("自定义错误页面最多 {} 个", Self::MAX_ERROR_PAGES),
                    );
                }
                let page_key = self.new_key("errorpages");
                page.key = page_key.clone();
                (None, page_key)
            }
        };
        if state
            .cfg
            .error_pages
            .iter()
            .any(|item| item.key != page_key && item.name == page.name)
        {
            return json_error(400, "已有同名的自定义错误页面");
        }
        page.updated_at = gately_banlist::format_rfc3339(SystemTime::now()).unwrap_or_default();
        let old = match position {
            Some(position) => {
                let old = state.cfg.error_pages[position].clone();
                state.cfg.error_pages[position] = page.clone();
                old
            }
            None => {
                state.cfg.error_pages.push(page.clone());
                ErrorPage::default()
            }
        };
        if let Err(error) = Self::save_locked(&state) {
            match position {
                Some(position) => state.cfg.error_pages[position] = old,
                None => {
                    state.cfg.error_pages.pop();
                }
            }
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = ErrorPages::view(&state, &page);
        ErrorPages::on_change(&mut state, &page_key);
        let accept_language = request.header("accept-language").unwrap_or("").to_owned();
        let report = Self::localize_error_page_report(report, &accept_language);
        json_response(json!({
            "page": view,
            "report": serde_json::to_value(report).unwrap_or(Value::Null),
        }))
    }

    fn handle_errorpages_check(&self, request: &Request) -> Response {
        #[derive(serde::Deserialize, Default)]
        #[serde(default, rename_all = "camelCase")]
        struct Body {
            source: String,
            html: String,
            file: String,
            code: i64,
        }
        let body: Body = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut submitted = ErrorPage {
            source: body.source,
            html: body.html,
            file: body.file,
            name: "-".to_owned(),
            ..ErrorPage::default()
        };
        let report = match submitted.validate_with_report() {
            Ok(report) => report,
            Err(error) => return json_error(400, error),
        };
        let page = if submitted.source == "file" {
            match runtime::read_custom_page_file(&submitted.file) {
                Ok(value) => value.0,
                Err(error) => return json_error(400, error),
            }
        } else {
            submitted.html
        };
        let code = if (400..=599).contains(&body.code) {
            body.code as u16
        } else {
            502
        };
        let accept_language = request.header("accept-language").unwrap_or("").to_owned();
        let preview = runtime::render_error_preview(&page, code, &accept_language);
        let report = Self::localize_error_page_report(report, &accept_language);
        json_response(json!({
            "report": serde_json::to_value(report).unwrap_or(Value::Null),
            "preview": preview,
        }))
    }

    fn handle_errorpages_preview(&self, request: &Request, key: &str) -> Response {
        let page = {
            let state = Self::lock(&self.state);
            state
                .cfg
                .error_pages
                .iter()
                .find(|item| item.key == key)
                .cloned()
        };
        let Some(page) = page else {
            return json_error(404, "自定义错误页面不存在");
        };
        let cleaned = match page.source.as_str() {
            "inline" => match runtime::sanitize_custom_page(page.html.as_bytes()) {
                Ok(value) => value.0,
                Err(error) => return json_error(400, error),
            },
            "file" => match runtime::read_custom_page_file(&page.file) {
                Ok(value) => value.0,
                Err(error) => return json_error(400, error),
            },
            other => return json_error(400, format!("未知的页面来源 {other:?}")),
        };
        let code = query_param(request, "code")
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|value| (400..=599).contains(value))
            .unwrap_or(502) as u16;
        let accept_language = request.header("accept-language").unwrap_or("").to_owned();
        let html = runtime::render_error_preview(&cleaned, code, &accept_language);
        json_response(json!({"id": key, "html": html}))
    }

    fn handle_logs(&self, request: &Request, action: &str) -> Response {
        let state = Self::lock(&self.state);
        let Some(logs) = &state.logs else {
            return json_response(json!({"lines": [], "sources": []}));
        };
        match action {
            "list" => {
                let since = match parse_log_seq(request, "since") {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let before = match parse_log_seq(request, "before") {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let limit = match parse_log_limit(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let filter = match parse_log_filter(request, &state) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let lines = match filter {
                    Some(filter) => logs.query(since, before, limit, |entry| filter.matches(entry)),
                    None => logs.query(since, before, limit, |_| true),
                };
                json_response(serde_json::to_value(lines).unwrap_or(Value::Null))
            }
            "sources" => json_response(serde_json::to_value(logs.sources()).unwrap_or(Value::Null)),
            "delete" => {
                logs.clear();
                json_response(json!({"ok": true}))
            }
            "export" => {
                let format = query_param_decoded(request, "format")
                    .unwrap_or_else(|| "jsonl".to_owned())
                    .trim()
                    .to_ascii_lowercase();
                if !matches!(format.as_str(), "jsonl" | "csv") {
                    return json_error(400, "format 参数无效，可选 jsonl 或 csv");
                }
                let filter = match parse_log_filter(request, &state) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                let lines = match filter {
                    Some(filter) => logs.query(0, 0, 0, |entry| filter.matches(entry)),
                    None => logs.query(0, 0, 0, |_| true),
                };
                let body = if format == "csv" {
                    let mut text = "seq,time,level,source,message\n".to_owned();
                    for line in lines {
                        text.push_str(&format!(
                            "{},{},{},{},{}\n",
                            line.seq,
                            line.time,
                            line.level,
                            line.source,
                            line.message.replace('"', "\"\"")
                        ));
                    }
                    text
                } else {
                    lines
                        .iter()
                        .map(|line| serde_json::to_string(line).unwrap_or_default())
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Response::text(200, body)
            }
            _ => json_error(400, "参数无效"),
        }
    }

    fn crud_handle<C: Collection>(&self, request: &Request, segments: &[&str]) -> Option<Response> {
        let method = request.method.to_ascii_uppercase();
        let batch_delete = format!("{}-delete", C::prefix());
        let batch_enable = format!("{}-enable", C::prefix());
        let batch_order = format!("{}-order", C::prefix());
        let batch_group = format!("{}-group", C::prefix());
        if segments.is_empty() {
            return match method.as_str() {
                "GET" => Some(self.crud_list::<C>()),
                "POST" => Some(self.crud_create::<C>(request)),
                _ => None,
            };
        }
        if segments.len() == 1 {
            let head = segments[0];
            if head == batch_delete && method == "POST" {
                return Some(self.crud_batch_delete::<C>(request));
            }
            if head == batch_enable && method == "PUT" {
                return Some(self.crud_batch_enable::<C>(request));
            }
            if head == batch_order && method == "PUT" {
                return Some(self.crud_order::<C>(request));
            }
            if head == batch_group && method == "PUT" {
                return Some(self.crud_group::<C>(request));
            }
            return match method.as_str() {
                "PUT" => Some(self.crud_update::<C>(request, head)),
                "DELETE" => Some(self.crud_delete::<C>(head)),
                _ => Some(placeholder(C::prefix())),
            };
        }
        if segments.len() == 2 {
            let (key, action) = (segments[0], segments[1]);
            if action == "copy" && method == "POST" {
                return Some(self.crud_copy::<C>(request, key));
            }
            if action == "enable" && method == "PUT" {
                return Some(self.crud_enable::<C>(request, key));
            }
            if action == "refresh" && method == "POST" {
                return C::refresh(self, key);
            }
        }
        if segments.len() == 3
            && segments[1] == "ech"
            && segments[2] == "rotate"
            && method == "POST"
        {
            let mut state = Self::lock(&self.state);
            if let Some(listener) = state
                .cfg
                .listeners
                .iter_mut()
                .find(|item| item.key == segments[0])
            {
                let ech = listener.ech.get_or_insert_with(ECHSettings::default);
                ech.keys.push(ECHKey {
                    id: runtime::now_ns(),
                    public_name: ech.public_name.clone(),
                    config: format!(" ech-config-{}", ech.keys.len().saturating_add(1)),
                    ..ECHKey::default()
                });
                let view = listener.view("");
                if let Err(error) = Self::save_locked(&state) {
                    return Some(json_error(500, format!("保存失败: {error}")));
                }
                return Some(json_response(view));
            }
            return Some(json_error(404, "监听器不存在"));
        }
        None
    }

    fn crud_list<C: Collection>(&self) -> Response {
        let state = Self::lock(&self.state);
        let values: Vec<Value> = C::items(&state)
            .iter()
            .map(|item| C::view(&state, item))
            .collect();
        json_response(Value::Array(values))
    }

    fn crud_create<C: Collection>(&self, request: &Request) -> Response {
        let mut item: C::Item = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        C::set_key(&mut item, String::new());
        let mut state = Self::lock(&self.state);
        if let Err(error) = C::validate(&mut item, &state) {
            return json_error(400, error);
        }
        let key = self.new_key(C::prefix());
        C::set_key(&mut item, key.clone());
        C::items_mut(&mut state).push(item);
        if let Err(error) = Self::save_locked(&state) {
            C::items_mut(&mut state).pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = C::items(&state)
            .iter()
            .find(|item| C::key(item) == key)
            .map(|item| C::view(&state, item))
            .unwrap_or(Value::Null);
        C::on_change(&mut state, &key);
        drop(state);
        C::after_change(self, &key);
        json_response(view)
    }

    fn crud_update<C: Collection>(&self, request: &Request, key: &str) -> Response {
        let mut submitted: C::Item = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = C::items(&state).iter().position(|item| C::key(item) == key) else {
            return json_error(404, "条目不存在");
        };
        let old = C::items(&state)[position].clone();
        C::merge(&old, &mut submitted);
        C::set_key(&mut submitted, key.to_owned());
        if let Err(error) = C::validate(&mut submitted, &state) {
            return json_error(400, error);
        }
        C::items_mut(&mut state)[position] = submitted;
        if let Err(error) = Self::save_locked(&state) {
            C::items_mut(&mut state)[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = C::view(&state, &C::items(&state)[position]);
        C::on_change(&mut state, key);
        drop(state);
        C::after_change(self, key);
        json_response(view)
    }

    fn crud_copy<C: Collection>(&self, request: &Request, source_key: &str) -> Response {
        let mut submitted: C::Item = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(source) = C::items(&state)
            .iter()
            .find(|item| C::key(item) == source_key)
            .cloned()
        else {
            return json_error(404, "条目不存在");
        };
        C::merge(&source, &mut submitted);
        C::set_key(&mut submitted, String::new());
        if let Err(error) = C::validate(&mut submitted, &state) {
            return json_error(400, error);
        }
        let key = self.new_key(C::prefix());
        C::set_key(&mut submitted, key.clone());
        let source_position = C::items(&state)
            .iter()
            .position(|item| C::key(item) == source_key)
            .unwrap_or(0);
        C::items_mut(&mut state).insert(source_position + 1, submitted);
        if let Err(error) = Self::save_locked(&state) {
            C::items_mut(&mut state).remove(source_position + 1);
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = C::items(&state)
            .iter()
            .find(|item| C::key(item) == key)
            .map(|item| C::view(&state, item))
            .unwrap_or(Value::Null);
        C::on_change(&mut state, &key);
        json_response(view)
    }

    fn crud_delete<C: Collection>(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = C::items(&state).iter().position(|item| C::key(item) == key) else {
            return json_error(404, "条目不存在");
        };
        if let Err(error) = C::before_remove(&state, key) {
            return json_error(409, error);
        }
        let old = C::items_mut(&mut state).remove(position);
        if let Err(error) = Self::save_locked(&state) {
            C::items_mut(&mut state).insert(position, old);
            return json_error(500, format!("保存失败: {error}"));
        }
        C::on_remove(&mut state, key);
        json_response(json!({"ok": true}))
    }

    fn crud_enable<C: Collection>(&self, request: &Request, key: &str) -> Response {
        #[derive(serde::Deserialize)]
        struct Body {
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let prev = {
            let Some(item) = C::items_mut(&mut state)
                .iter_mut()
                .find(|item| C::key(item) == key)
            else {
                return json_error(404, "条目不存在");
            };
            let prev = C::enabled(item);
            C::set_enabled(item, body.enable);
            prev
        };
        let restore = |state: &mut State| {
            if let Some(item) = C::items_mut(state)
                .iter_mut()
                .find(|item| C::key(item) == key)
            {
                C::set_enabled(item, prev);
            }
        };
        if body.enable {
            if let Err(error) = C::check_enable(&state, key) {
                restore(&mut state);
                return json_error(400, error);
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            restore(&mut state);
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = C::items(&state)
            .iter()
            .find(|item| C::key(item) == key)
            .map(|item| C::view(&state, item))
            .unwrap_or(Value::Null);
        C::on_change(&mut state, key);
        json_response(view)
    }

    fn crud_batch_delete<C: Collection>(&self, request: &Request) -> Response {
        #[derive(serde::Deserialize, Default)]
        #[serde(default)]
        struct Body {
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let keys = match batch_keys(body.keys) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, error),
        };
        let mut state = Self::lock(&self.state);
        for key in &keys {
            if !C::items(&state).iter().any(|item| C::key(item) == key) {
                return json_error(404, format!("条目 {key} 不存在"));
            }
            if let Err(error) = C::before_remove(&state, key) {
                return json_error(409, error);
            }
        }
        let old = C::items(&state).clone();
        C::items_mut(&mut state).retain(|item| !keys.iter().any(|key| key == C::key(item)));
        if let Err(error) = Self::save_locked(&state) {
            *C::items_mut(&mut state) = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        for key in &keys {
            C::on_remove(&mut state, key);
        }
        json_response(json!({"deleted": keys.len()}))
    }

    fn crud_batch_enable<C: Collection>(&self, request: &Request) -> Response {
        #[derive(serde::Deserialize, Default)]
        #[serde(default)]
        struct Body {
            keys: Vec<String>,
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let keys = match batch_keys(body.keys) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, error),
        };
        let mut state = Self::lock(&self.state);
        for key in &keys {
            if !C::items(&state).iter().any(|item| C::key(item) == key) {
                return json_error(404, format!("条目 {key} 不存在"));
            }
        }
        let mut changed = Vec::new();
        let mut previous = Vec::new();
        {
            let items = C::items_mut(&mut state);
            for key in &keys {
                if let Some(item) = items.iter_mut().find(|item| C::key(item) == key) {
                    let before = C::enabled(item);
                    if before != body.enable {
                        C::set_enabled(item, body.enable);
                        changed.push(key.clone());
                        previous.push(before);
                    }
                }
            }
        }
        let restore = |state: &mut State| {
            for (key, value) in changed.iter().zip(previous.iter()) {
                if let Some(item) = C::items_mut(state)
                    .iter_mut()
                    .find(|item| C::key(item) == key)
                {
                    C::set_enabled(item, *value);
                }
            }
        };
        if body.enable {
            for key in &changed {
                if let Err(error) = C::check_enable(&state, key) {
                    restore(&mut state);
                    return json_error(400, error);
                }
            }
        }
        if !changed.is_empty() {
            if let Err(error) = Self::save_locked(&state) {
                restore(&mut state);
                return json_error(500, format!("保存失败: {error}"));
            }
            for key in &changed {
                C::on_change(&mut state, key);
            }
        }
        json_response(json!({"changed": changed.len()}))
    }

    fn crud_order<C: Collection>(&self, request: &Request) -> Response {
        #[derive(serde::Deserialize, Default)]
        #[serde(default)]
        struct Body {
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let old = C::items(&state).clone();
        if body.keys.len() != old.len() {
            return json_error(400, "排序列表与条目数量不一致");
        }
        let mut ordered = Vec::with_capacity(old.len());
        let mut seen = HashSet::new();
        for key in &body.keys {
            if !seen.insert(key.clone()) {
                return json_error(400, format!("排序列表包含未知或重复条目 {key}"));
            }
            let Some(item) = old.iter().find(|item| C::key(item) == key) else {
                return json_error(400, format!("排序列表包含未知或重复条目 {key}"));
            };
            ordered.push(item.clone());
        }
        *C::items_mut(&mut state) = ordered;
        if let Err(error) = Self::save_locked(&state) {
            *C::items_mut(&mut state) = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn crud_group<C: Collection>(&self, request: &Request) -> Response {
        #[derive(serde::Deserialize, Default)]
        #[serde(default)]
        struct Body {
            keys: Vec<String>,
            group: String,
        }
        let body: Body = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let keys = match batch_keys(body.keys) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, error),
        };
        let group = body.group.trim().to_owned();
        if group.chars().count() > 64 {
            return json_error(400, "分组名称不能超过 64 个字符");
        }
        let mut state = Self::lock(&self.state);
        for key in &keys {
            if !C::items(&state).iter().any(|item| C::key(item) == key) {
                return json_error(404, format!("条目 {key} 不存在"));
            }
        }
        let old = C::items(&state).clone();
        for key in &keys {
            if let Some(item) = C::items_mut(&mut state)
                .iter_mut()
                .find(|item| C::key(item) == key)
            {
                C::set_group(item, group.clone());
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            *C::items_mut(&mut state) = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }
}

trait Collection {
    type Item: Clone + Serialize + DeserializeOwned;
    fn prefix() -> &'static str;
    fn items(state: &State) -> &Vec<Self::Item>;
    fn items_mut(state: &mut State) -> &mut Vec<Self::Item>;
    fn key(item: &Self::Item) -> &str;
    fn set_key(item: &mut Self::Item, key: String);
    fn enabled(item: &Self::Item) -> bool;
    fn set_enabled(item: &mut Self::Item, value: bool);
    fn check_enable(_state: &State, _key: &str) -> Result<(), String> {
        Ok(())
    }
    fn set_group(item: &mut Self::Item, group: String);
    fn validate(item: &mut Self::Item, state: &State) -> Result<(), String>;
    fn merge(_old: &Self::Item, _updated: &mut Self::Item) {}
    fn view(state: &State, item: &Self::Item) -> Value;
    fn refresh(_module: &Module, _key: &str) -> Option<Response> {
        None
    }
    fn after_change(_module: &Module, _key: &str) {}
    fn on_change(_state: &mut State, _key: &str) {}
    fn on_remove(_state: &mut State, _key: &str) {}
    fn before_remove(_state: &State, _key: &str) -> Result<(), String> {
        Ok(())
    }
}

struct Listeners;
impl Collection for Listeners {
    type Item = Listener;
    fn prefix() -> &'static str {
        "listeners"
    }
    fn items(state: &State) -> &Vec<Self::Item> {
        &state.cfg.listeners
    }
    fn items_mut(state: &mut State) -> &mut Vec<Self::Item> {
        &mut state.cfg.listeners
    }
    fn key(item: &Self::Item) -> &str {
        &item.key
    }
    fn set_key(item: &mut Self::Item, key: String) {
        item.key = key;
    }
    fn enabled(item: &Self::Item) -> bool {
        item.enable
    }
    fn set_enabled(item: &mut Self::Item, value: bool) {
        item.enable = value;
    }
    fn check_enable(state: &State, key: &str) -> Result<(), String> {
        let Some(listener) = state.cfg.listeners.iter().find(|item| item.key == key) else {
            return Ok(());
        };
        check_http_port_conflict(listener, &state.cfg.listeners)
    }
    fn set_group(item: &mut Self::Item, group: String) {
        item.remark = group;
    }
    fn validate(item: &mut Self::Item, state: &State) -> Result<(), String> {
        item.validate()?;
        check_ip_set_refs(item, &state.cfg.ip_lists)?;
        check_error_page_refs(item, &state.cfg.error_pages)?;
        check_knock_refs(item)?;
        check_panel_refs(item, &state.cfg.panels)
    }
    fn merge(old: &Self::Item, updated: &mut Self::Item) {
        for site in &mut updated.sites {
            if let Some(previous) = old.sites.iter().find(|item| item.key == site.key) {
                site.restore_secrets(previous);
            }
        }
        updated.default.restore_secrets(&old.default);
    }
    fn view(state: &State, item: &Self::Item) -> Value {
        item.view(state.errors.get(&item.key).map_or("", String::as_str))
    }
    fn on_change(state: &mut State, key: &str) {
        if let Some(listener) = state
            .cfg
            .listeners
            .iter()
            .find(|item| item.key == key)
            .cloned()
        {
            if listener.enable {
                state.errors.remove(key);
            }
        } else {
            state.errors.remove(key);
            state
                .pools
                .retain(|name, _| !name.starts_with(&format!("{key}/")));
        }
        Self::publish(state);
        Module::rebuild_runtime_locked(state);
    }
    fn on_remove(state: &mut State, key: &str) {
        state.errors.remove(key);
        state
            .pools
            .retain(|name, _| !name.starts_with(&format!("{key}/")));
        Self::publish(state);
        Module::rebuild_runtime_locked(state);
    }
}

impl Listeners {
    fn publish(state: &State) {
        let mut refs = Vec::new();
        for listener in &state.cfg.listeners {
            for site in listener
                .sites
                .iter()
                .chain(std::iter::once(&listener.default))
            {
                refs.push((
                    runtime::site_access(site),
                    format!("{} / {}", listener.name, site.label()),
                ));
            }
        }
        iplist::publish_users(ID, &refs, |item| (&item.0, item.1.clone()));
    }
}

struct IpLists;
impl Collection for IpLists {
    type Item = IPList;
    fn prefix() -> &'static str {
        "iplists"
    }
    fn items(state: &State) -> &Vec<Self::Item> {
        &state.cfg.ip_lists
    }
    fn items_mut(state: &mut State) -> &mut Vec<Self::Item> {
        &mut state.cfg.ip_lists
    }
    fn key(item: &Self::Item) -> &str {
        &item.key
    }
    fn set_key(item: &mut Self::Item, key: String) {
        item.key = key;
    }
    fn enabled(item: &Self::Item) -> bool {
        item.enable
    }
    fn set_enabled(item: &mut Self::Item, value: bool) {
        item.enable = value;
    }
    fn set_group(item: &mut Self::Item, group: String) {
        item.remark = group;
    }
    fn validate(item: &mut Self::Item, _state: &State) -> Result<(), String> {
        item.validate()
    }
    fn merge(old: &Self::Item, updated: &mut Self::Item) {
        if old.url == updated.url {
            updated.updated_at = old.updated_at.clone();
            updated.count = old.count;
        } else {
            updated.updated_at.clear();
            updated.count = 0;
        }
    }
    fn view(state: &State, item: &Self::Item) -> Value {
        let mut value = serde_json::to_value(item).unwrap_or(Value::Null);
        if let Some(object) = value.as_object_mut() {
            let runtime = state
                .iplist_states
                .get(&item.key)
                .cloned()
                .unwrap_or_default();
            object.insert(
                "loaded".into(),
                json!(iplist::default_registry().get(&item.key).is_some()),
            );
            object.insert("refreshing".into(), json!(runtime.refreshing));
            if !runtime.last_error.is_empty() {
                object.insert("lastError".into(), json!(runtime.last_error));
            } else {
                object.remove("lastError");
            }
            let next_retry = runtime::format_rfc3339_secs(runtime.next_retry);
            if !next_retry.is_empty() {
                object.insert("nextRetry".into(), json!(next_retry));
            } else {
                object.remove("nextRetry");
            }
            let used = ip_list_users(state, &item.key);
            if used.is_empty() {
                object.remove("usedBy");
            } else {
                object.insert(
                    "usedBy".into(),
                    Value::Array(used.into_iter().map(Value::String).collect()),
                );
            }
        }
        value
    }
    fn refresh(module: &Module, key: &str) -> Option<Response> {
        Some(module.handle_iplist_refresh(key))
    }
    fn after_change(module: &Module, key: &str) {
        // 与 Go `refreshInBackgroundLocked` 一致：模块运行中且列表尚无下载记录时立即后台下载。
        let should_refresh = {
            let state = Module::lock(&module.state);
            state.started
                && state
                    .cfg
                    .ip_lists
                    .iter()
                    .find(|item| item.key == key)
                    .is_some_and(|item| item.enable && item.updated_at.is_empty())
        };
        if !should_refresh {
            return;
        }
        let module = module.clone();
        let key = key.to_owned();
        std::thread::spawn(move || {
            let _ = module.refresh_iplist(&key, false);
        });
    }
    fn on_change(state: &mut State, key: &str) {
        Self::publish_catalog(state);
        let Some(item) = state
            .cfg
            .ip_lists
            .iter()
            .find(|item| item.key == key)
            .cloned()
        else {
            return;
        };
        let runtime = state.iplist_states.entry(key.to_owned()).or_default();
        runtime.next_retry = 0;
        runtime.last_error.clear();
        if item.updated_at.is_empty() {
            iplist::default_registry().store(key, None);
            if let Some(path) = Self::cache_path(state, key) {
                let _ = fs::remove_file(path);
            }
        } else {
            Self::load_locked(state, &item);
        }
    }
    fn on_remove(state: &mut State, key: &str) {
        Self::publish_catalog(state);
        iplist::default_registry().store(key, None);
        state.iplist_states.remove(key);
        if let Some(path) = Self::cache_path(state, key) {
            let _ = fs::remove_file(path);
        }
    }
    fn before_remove(state: &State, key: &str) -> Result<(), String> {
        let used = ip_list_users(state, key);
        if used.is_empty() {
            return Ok(());
        }
        Err(format!(
            "IP 列表仍被 {} 引用，请先移除引用",
            used.join("、")
        ))
    }
}

impl IpLists {
    /// key 由系统生成或配置导入，写入缓存目录前必须确认没有路径穿越。
    fn valid_key(key: &str) -> bool {
        !key.is_empty()
            && key.len() <= 128
            && key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    }

    fn publish_catalog(state: &State) {
        let catalog: Vec<iplist::Info> = state
            .cfg
            .ip_lists
            .iter()
            .map(|item| iplist::Info {
                key: item.key.clone(),
                name: item.name.clone(),
            })
            .collect();
        iplist::default_registry().set_catalog(&catalog);
    }

    fn cache_path(state: &State, key: &str) -> Option<PathBuf> {
        if !Self::valid_key(key) {
            return None;
        }
        state
            .store
            .as_ref()
            .map(|store| store.dir().join("iplists").join(format!("{key}.txt")))
    }

    /// 从缓存文件载入单个列表；停用或缓存缺失时按空列表处理。
    fn load_locked(state: &State, item: &IPList) {
        if !item.enable {
            iplist::default_registry().store(&item.key, None);
            return;
        }
        let Some(path) = Self::cache_path(state, &item.key) else {
            return;
        };
        let Ok(text) = fs::read_to_string(&path) else {
            iplist::default_registry().store(&item.key, None);
            return;
        };
        match iplist::parse(&text) {
            Ok((set, _)) => iplist::default_registry().store(&item.key, Some(Arc::new(set))),
            Err(_) => iplist::default_registry().store(&item.key, None),
        }
    }

    /// 启动时载入所有列表缓存并发布目录。
    fn load_all_locked(state: &State) {
        for item in &state.cfg.ip_lists {
            Self::load_locked(state, item);
        }
        Self::publish_catalog(state);
    }
}

struct ErrorPages;
impl Collection for ErrorPages {
    type Item = ErrorPage;
    fn prefix() -> &'static str {
        "errorpages"
    }
    fn items(state: &State) -> &Vec<Self::Item> {
        &state.cfg.error_pages
    }
    fn items_mut(state: &mut State) -> &mut Vec<Self::Item> {
        &mut state.cfg.error_pages
    }
    fn key(item: &Self::Item) -> &str {
        &item.key
    }
    fn set_key(item: &mut Self::Item, key: String) {
        item.key = key;
    }
    fn enabled(item: &Self::Item) -> bool {
        !item.html.is_empty() || !item.file.is_empty()
    }
    fn set_enabled(item: &mut Self::Item, value: bool) {
        if !value {
            item.html.clear();
            item.file.clear();
        }
    }
    fn set_group(item: &mut Self::Item, group: String) {
        item.remark = group;
    }
    fn validate(item: &mut Self::Item, _state: &State) -> Result<(), String> {
        item.validate()
    }
    fn view(state: &State, item: &Self::Item) -> Value {
        let mut size = item.html.len();
        let mut error = String::new();
        if item.source == "file" {
            match runtime::read_custom_page_file(&item.file) {
                Ok((page, _)) => size = page.len(),
                Err(reason) => error = reason,
            }
        }
        let mut value = serde_json::to_value(item).unwrap_or(Value::Null);
        if let Some(object) = value.as_object_mut() {
            // 列表视图不返回页面正文，与 Go ErrorPageView 保持一致。
            object.remove("html");
            object.insert("size".into(), Value::from(size as u64));
            let used = custom_error_page_users(state, &item.key);
            if used.is_empty() {
                object.remove("usedBy");
            } else {
                object.insert(
                    "usedBy".into(),
                    Value::Array(used.into_iter().map(Value::String).collect()),
                );
            }
            if error.is_empty() {
                object.remove("error");
            } else {
                object.insert("error".into(), Value::String(error));
            }
        }
        value
    }
    fn before_remove(state: &State, key: &str) -> Result<(), String> {
        let used = custom_error_page_users(state, key);
        if used.is_empty() {
            return Ok(());
        }
        let labels = used
            .iter()
            .map(|label| label.replace("@default", "默认站点"))
            .collect::<Vec<_>>()
            .join("、");
        Err(format!(
            "自定义错误页面仍被 {labels} 引用，请先修改这些站点的错误页设置"
        ))
    }
}

/// 与 Go `listenerSiteLabel` 一致：监听名存在时加“监听名 / 站点名”前缀。
fn error_page_site_label(listener: &Listener, site: &Site) -> String {
    let label = site.label();
    if listener.name.is_empty() {
        label
    } else {
        format!("{} / {}", listener.name, label)
    }
}

/// 与 Go `defaultSiteLabel` 一致：默认站点始终带监听标识。
fn error_page_default_label(listener: &Listener, name: &str) -> String {
    let prefix = if listener.name.is_empty() {
        format!(":{}", listener.port)
    } else {
        listener.name.clone()
    };
    format!("{prefix} / {name}")
}

/// 与 Go `errorPageUsersLocked` 一致：按监听器顺序返回引用页面的站点标签。
fn custom_error_page_users(state: &State, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for listener in &state.cfg.listeners {
        for site in &listener.sites {
            if site.error_page.style == "custom" && site.error_page.page == key {
                out.push(error_page_site_label(listener, site));
            }
        }
        let default = &listener.default;
        if default.error_page.style == "custom" && default.error_page.page == key {
            out.push(error_page_default_label(listener, "@default"));
        }
    }
    out
}

/// 与 Go `checkErrorPageRefsLocked` 一致：监听器引用的自定义页面必须存在。
fn check_error_page_refs(listener: &Listener, pages: &[ErrorPage]) -> Result<(), String> {
    let check = |site: &Site, label: String| -> Result<(), String> {
        if site.error_page.style == "custom"
            && !pages.iter().any(|page| page.key == site.error_page.page)
        {
            return Err(format!("站点 {label} 引用的自定义错误页面不存在"));
        }
        Ok(())
    };
    for site in &listener.sites {
        check(site, error_page_site_label(listener, site))?;
    }
    check(
        &listener.default,
        error_page_default_label(listener, "默认站点"),
    )
}

/// 与 Go `siteIPSetRefs` 一致：白名单、优先拒绝名单和路径规则中的 IP 列表。
fn site_ip_set_refs(site: &Site) -> Vec<&str> {
    site.ip_sets
        .iter()
        .map(String::as_str)
        .chain(site.ip_deny_sets.iter().map(String::as_str))
        .chain(
            site.rules
                .iter()
                .flat_map(|rule| rule.ip_sets.iter().map(String::as_str)),
        )
        .collect()
}

/// 与 Go `ipListUsersLocked` 一致：本地监听器按 Go 标签格式统计，其他模块取注册表登记。
fn ip_list_users(state: &State, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    for listener in &state.cfg.listeners {
        for site in &listener.sites {
            if site_ip_set_refs(site).contains(&key) {
                out.push(error_page_site_label(listener, site));
            }
        }
        if site_ip_set_refs(&listener.default).contains(&key) {
            out.push(error_page_default_label(listener, "默认站点"));
        }
    }
    out.extend(iplist::users_excluding(ID, key));
    out
}

/// 与 Go `checkIPSetsLocked` 一致：站点与默认站点引用的 IP 列表都必须存在。
fn check_ip_set_refs(listener: &Listener, lists: &[IPList]) -> Result<(), String> {
    let known: HashSet<&str> = lists.iter().map(|list| list.key.as_str()).collect();
    let check = |site: &Site, label: String| -> Result<(), String> {
        for key in site_ip_set_refs(site) {
            if !known.contains(key) {
                return Err(format!("站点 {label} 引用的 IP 列表 {key:?} 不存在"));
            }
        }
        Ok(())
    };
    for site in &listener.sites {
        check(site, error_page_site_label(listener, site))?;
    }
    check(
        &listener.default,
        error_page_default_label(listener, "默认站点"),
    )
}

/// 与 Go `checkKnockRefsLocked` 一致：默认站点与所有站点引用的敲门规则都必须存在。
fn check_knock_refs(listener: &Listener) -> Result<(), String> {
    let gate = iplist::knock_gate();
    let check = |site: &Site| -> Result<(), String> {
        for key in [site.knock.as_str(), site.knock_grant.rule.as_str()] {
            if key.is_empty() {
                continue;
            }
            if !gate.as_ref().is_some_and(|gate| gate.rule_exists(key)) {
                return Err(format!(
                    "站点 {} 引用的敲门规则 {key:?} 不存在（敲门模块未启用或规则已删除）",
                    site.label()
                ));
            }
        }
        Ok(())
    };
    check(&listener.default)?;
    for site in &listener.sites {
        check(site)?;
    }
    Ok(())
}

/// 与 Go `checkPanelRefsLocked` 一致：面板站点引用的导航面板必须存在。
fn check_panel_refs(listener: &Listener, panels: &[Panel]) -> Result<(), String> {
    let check = |site: &Site, label: String| -> Result<(), String> {
        if site.type_ == config::TYPE_PANEL && !panels.iter().any(|panel| panel.key == site.panel) {
            return Err(format!("站点 {label} 引用的导航面板不存在"));
        }
        Ok(())
    };
    for site in &listener.sites {
        check(site, error_page_site_label(listener, site))?;
    }
    let default = &listener.default;
    if default.enable {
        check(default, error_page_default_label(listener, "默认站点"))?;
    }
    Ok(())
}

struct Panels;
impl Collection for Panels {
    type Item = Panel;
    fn prefix() -> &'static str {
        "panels"
    }
    fn items(state: &State) -> &Vec<Self::Item> {
        &state.cfg.panels
    }
    fn items_mut(state: &mut State) -> &mut Vec<Self::Item> {
        &mut state.cfg.panels
    }
    fn key(item: &Self::Item) -> &str {
        &item.key
    }
    fn set_key(item: &mut Self::Item, key: String) {
        item.key = key;
    }
    fn enabled(item: &Self::Item) -> bool {
        item.enable
    }
    fn set_enabled(item: &mut Self::Item, value: bool) {
        item.enable = value;
    }
    fn set_group(item: &mut Self::Item, group: String) {
        item.group = group;
    }
    fn validate(item: &mut Self::Item, state: &State) -> Result<(), String> {
        item.validate()?;
        if state
            .cfg
            .panels
            .iter()
            .any(|other| other.key != item.key && other.name == item.name)
        {
            return Err(format!("已有名为 {} 的导航面板", item.name));
        }
        Ok(())
    }
    fn view(state: &State, item: &Self::Item) -> Value {
        let used: Vec<Value> = state
            .cfg
            .listeners
            .iter()
            .flat_map(|listener| {
                listener
                    .sites
                    .iter()
                    .chain(std::iter::once(&listener.default))
            })
            .filter(|site| site.type_ == config::TYPE_PANEL && site.panel == item.key)
            .map(|site| json!({"listener": listener_key(state, site), "site": site.key}))
            .collect();
        let mut value = serde_json::to_value(item).unwrap_or(Value::Null);
        if let Some(object) = value.as_object_mut() {
            object.insert("usedBy".into(), Value::Array(used));
        }
        value
    }
    fn before_remove(state: &State, key: &str) -> Result<(), String> {
        let used = state
            .cfg
            .listeners
            .iter()
            .flat_map(|listener| {
                listener
                    .sites
                    .iter()
                    .chain(std::iter::once(&listener.default))
            })
            .any(|site| site.type_ == config::TYPE_PANEL && site.panel == key);
        if used {
            return Err("导航面板仍被站点引用，请先修改这些站点".into());
        }
        Ok(())
    }
}

fn listener_key<'a>(state: &'a State, site: &Site) -> &'a str {
    state
        .cfg
        .listeners
        .iter()
        .find(|listener| listener.sites.iter().any(|item| std::ptr::eq(item, site)))
        .map_or("", |listener| listener.key.as_str())
}

fn parse_body<T: DeserializeOwned>(request: &Request) -> Result<T, Response> {
    serde_json::from_slice(&request.body)
        .map_err(|error| json_error(400, format!("请求格式错误: {error}")))
}

const MAX_BAN_SECONDS: i64 = 30 * 24 * 3600;
const LOOPBACK_BAN_REASON: &str = "不能封禁回环地址：经本机转发（如 frp、未带 PROXY 协议的端口转发）进来的请求都显示为该地址，封禁会拦截全部这类访客";
const TRUSTED_PROXY_BAN_REASON: &str =
    "该地址属于可信代理，封禁会拦截经它访问的全部访客；请检查真实 IP 请求头设置是否取到了访客地址";

fn unmap_ip(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(value) => value
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(value)),
        addr => addr,
    }
}

/// 与 Go `limitKey` 一致：IPv4 返回地址本身，IPv6 按 /64 聚合。
fn ban_limit_key(addr: IpAddr) -> String {
    let addr = unmap_ip(addr);
    match addr {
        IpAddr::V6(_) => iplist::Prefix::from_parts(addr, 64).masked().to_string(),
        addr => addr.to_string(),
    }
}

fn prefixes_overlap(left: &iplist::Prefix, right: &iplist::Prefix) -> bool {
    left.addr().is_ipv4() == right.addr().is_ipv4()
        && (left.contains(right.addr()) || right.contains(left.addr()))
}

fn request_client_ip(request: &Request, settings: &Settings) -> IpAddr {
    let peer = request
        .header(REMOTE_ADDR_HEADER)
        .and_then(|value| value.trim().parse::<SocketAddr>().ok())
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    unmap_ip(resolve_client(peer, &request.headers, settings).addr)
}

/// 与 Go `unbannableReason` 一致：拒绝回环/未指定地址以及与可信代理网段重叠的手动封禁。
fn unbannable_reason(addr: IpAddr, settings: &Settings) -> Option<&'static str> {
    let addr = unmap_ip(addr);
    if addr.is_loopback() || addr.is_unspecified() {
        return Some(LOOPBACK_BAN_REASON);
    }
    let bits = if addr.is_ipv6() { 64 } else { 32 };
    let banned = iplist::Prefix::from_parts(addr, bits).masked();
    let trusted = iplist::parse_prefixes(&settings.real_ip_from).unwrap_or_default();
    if trusted
        .iter()
        .any(|prefix| prefixes_overlap(prefix, &banned))
    {
        return Some(TRUSTED_PROXY_BAN_REASON);
    }
    None
}

fn ban_until(seconds: i64) -> String {
    let now = SystemTime::now();
    let until = now
        .checked_add(Duration::from_secs(seconds as u64))
        .unwrap_or(now);
    gately_banlist::format_rfc3339(until).unwrap_or_default()
}

fn ban_sort_key(entry: &Value) -> (bool, SystemTime) {
    if entry["permanent"].as_bool().unwrap_or(false) {
        (true, UNIX_EPOCH)
    } else {
        (
            false,
            entry["until"]
                .as_str()
                .and_then(|value| gately_banlist::parse_rfc3339(value).ok())
                .unwrap_or(UNIX_EPOCH),
        )
    }
}

fn query_param<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request.query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        if key == name {
            Some(value)
        } else {
            None
        }
    })
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let high = (bytes[index + 1] as char).to_digit(16);
                let low = (bytes[index + 2] as char).to_digit(16);
                if let (Some(high), Some(low)) = (high, low) {
                    out.push((high * 16 + low) as u8);
                    index += 3;
                } else {
                    out.push(b'%');
                    index += 1;
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param_decoded(request: &Request, name: &str) -> Option<String> {
    request.query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(key) == name {
            Some(percent_decode(value))
        } else {
            None
        }
    })
}

fn parse_log_seq(request: &Request, name: &str) -> Result<u64, Response> {
    let raw = query_param_decoded(request, name).unwrap_or_default();
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(0);
    }
    raw.parse::<u64>()
        .map_err(|_| json_error(400, format!("{name} 参数无效")))
}

fn parse_log_limit(request: &Request) -> Result<usize, Response> {
    let raw = query_param_decoded(request, "limit").unwrap_or_default();
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(0);
    }
    match raw.parse::<i64>() {
        Ok(value) if value >= 0 => Ok(usize::try_from(value).unwrap_or(usize::MAX)),
        _ => Err(json_error(400, "limit 参数无效")),
    }
}

fn log_bool_param(value: &str) -> bool {
    let value = value.trim();
    value == "1" || value.eq_ignore_ascii_case("true")
}

fn system_time_millis(value: SystemTime) -> i64 {
    value
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

fn parse_log_time_ms(value: &str) -> Result<Option<i64>, ()> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    if let Ok(millis) = value.parse::<i64>() {
        if value.trim_start_matches(['+', '-']).len() < 12 {
            return Err(());
        }
        return Ok(Some(millis));
    }
    gately_banlist::parse_rfc3339(value)
        .map(|time| Some(system_time_millis(time)))
        .map_err(|_| ())
}

fn parse_log_ip(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    if let Ok(addr) = value.parse::<IpAddr>() {
        return Some(unmap_ip(addr));
    }
    value
        .parse::<SocketAddr>()
        .ok()
        .map(|addr| unmap_ip(addr.ip()))
}

fn active_ban_prefixes(state: &State) -> Vec<iplist::Prefix> {
    let now = SystemTime::now();
    state
        .bans
        .iter()
        .filter_map(|entry| {
            if let Some(until) = entry["until"].as_str() {
                let expires = gately_banlist::parse_rfc3339(until).ok()?;
                if expires <= now {
                    return None;
                }
            }
            let key = entry["key"].as_str()?;
            let prefix = if key.contains('/') {
                iplist::Prefix::parse(key).ok()?
            } else {
                iplist::Prefix::from_addr(key.parse::<IpAddr>().ok()?)
            };
            Some(prefix.masked())
        })
        .collect()
}

fn parse_log_filter(request: &Request, state: &State) -> Result<Option<Filter>, Response> {
    let mut filter = Filter::default();
    let value = query_param_decoded(request, "level").unwrap_or_default();
    let level = value.trim();
    if !level.is_empty() && level != "all" {
        if !valid_level(level) {
            return Err(json_error(400, "level 参数无效"));
        }
        filter.min_level = level.to_owned();
    }
    filter.source = query_param_decoded(request, "source")
        .unwrap_or_default()
        .trim()
        .to_owned();
    filter.host = query_param_decoded(request, "host")
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    filter.site = query_param_decoded(request, "site")
        .unwrap_or_default()
        .trim()
        .to_owned();
    filter.listener = query_param_decoded(request, "listener")
        .unwrap_or_default()
        .trim()
        .to_owned();
    filter.ip = IpMatcher::parse(&query_param_decoded(request, "ip").unwrap_or_default());

    let (terms, excludes) = parse_keywords(&query_param_decoded(request, "q").unwrap_or_default());
    filter.terms = terms;
    filter.excludes = excludes;
    let (exclude_terms, exclude_keywords) =
        parse_keywords(&query_param_decoded(request, "exclude").unwrap_or_default());
    filter.excludes.extend(exclude_terms);
    filter.excludes.extend(exclude_keywords);

    if log_bool_param(&query_param_decoded(request, "hideBanned").unwrap_or_default()) {
        filter.hide.push(FieldCond::new("deny", "ban"));
        let prefixes = active_ban_prefixes(state);
        filter.hide_ip = Some(Arc::new(move |ip| {
            let Some(addr) = parse_log_ip(ip) else {
                return false;
            };
            prefixes.iter().any(|prefix| prefix.contains(addr))
        }));
    }
    if log_bool_param(&query_param_decoded(request, "hideAdmin").unwrap_or_default()) {
        filter.hide.push(FieldCond::new("admin", ""));
    }

    let status = query_param_decoded(request, "status").unwrap_or_default();
    let status = status.trim();
    if !status.is_empty() {
        filter.status = parse_status(status)
            .ok_or_else(|| json_error(400, "状态码格式无效，可填写 404、4xx 或 500-599"))?;
    }
    filter.from = parse_log_time_ms(&query_param_decoded(request, "from").unwrap_or_default())
        .map_err(|_| json_error(400, "from 参数无效"))?;
    filter.to = parse_log_time_ms(&query_param_decoded(request, "to").unwrap_or_default())
        .map_err(|_| json_error(400, "to 参数无效"))?;
    if let (Some(from), Some(to)) = (filter.from, filter.to) {
        if from > to {
            return Err(json_error(400, "from 不能晚于 to"));
        }
    }
    Ok((!filter.is_empty()).then_some(filter))
}

fn query_nonneg_i64(request: &Request, name: &str) -> Result<i64, Response> {
    let raw = query_param_decoded(request, name).unwrap_or_default();
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(0);
    }
    match raw.parse::<i64>() {
        Ok(value) if value >= 0 => Ok(value),
        _ => Err(json_error(400, "参数无效")),
    }
}

fn replay_focus_ok(value: &str) -> bool {
    let clipped = if value.len() <= 512 {
        value
    } else {
        let mut cut = 512;
        while cut > 0 && !value.is_char_boundary(cut) {
            cut -= 1;
        }
        &value[..cut]
    };
    !clipped
        .chars()
        .any(|character| character < '\u{20}' || character == '\u{7f}')
}

#[derive(Clone)]
struct MetricSample {
    name: &'static str,
    family: &'static str,
    help: &'static str,
    metric_type: &'static str,
    labels: BTreeMap<String, String>,
    value: f64,
}

fn add_metric(
    samples: &mut Vec<MetricSample>,
    name: &'static str,
    family: &'static str,
    help: &'static str,
    metric_type: &'static str,
    labels: BTreeMap<String, String>,
    value: f64,
) {
    samples.push(MetricSample {
        name,
        family,
        help,
        metric_type,
        labels,
        value,
    });
}

fn metric_base_labels(listener: &str, site: &str) -> BTreeMap<String, String> {
    let mut labels = BTreeMap::new();
    labels.insert("listener".to_owned(), listener.to_owned());
    labels.insert("site".to_owned(), site.to_owned());
    labels
}

fn format_metric_value(value: f64) -> String {
    if value.is_nan() {
        "NaN".to_owned()
    } else if value.is_infinite() {
        if value.is_sign_positive() {
            "+Inf".to_owned()
        } else {
            "-Inf".to_owned()
        }
    } else {
        value.to_string()
    }
}

fn format_metric_labels(labels: &BTreeMap<String, String>) -> String {
    if labels.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = labels
        .iter()
        .map(|(name, value)| format!("{}=\"{}\"", name, escape_label(value)))
        .collect();
    format!("{{{}}}", parts.join(","))
}

fn write_metric_samples(samples: &[MetricSample]) -> String {
    let mut order = Vec::new();
    let mut groups: HashMap<String, Vec<&MetricSample>> = HashMap::new();
    for sample in samples {
        if !groups.contains_key(sample.family) {
            order.push(sample.family.to_owned());
        }
        groups
            .entry(sample.family.to_owned())
            .or_default()
            .push(sample);
    }
    let mut lines = Vec::new();
    for family in order {
        let group = &groups[&family];
        if !group[0].help.is_empty() {
            lines.push(format!("# HELP {} {}", family, group[0].help));
        }
        lines.push(format!("# TYPE {} {}", family, group[0].metric_type));
        for sample in group {
            lines.push(format!(
                "{}{} {}",
                sample.name,
                format_metric_labels(&sample.labels),
                format_metric_value(sample.value)
            ));
        }
    }
    let mut body = lines.join("\n");
    if !lines.is_empty() {
        body.push('\n');
    }
    body
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

fn json_error(status: u16, message: impl Into<String>) -> Response {
    Response::json(status, json!({"error": message.into()}).to_string())
}

fn topo_clip(value: &str, limit: usize) -> String {
    value.chars().take(limit).collect()
}

const TOPO_MAX_IPS: usize = 500;
const TOPO_MAX_AGG_IPS: usize = 5000;

fn topo_rate_value(rate: Rate) -> Value {
    json!({
        "qps": rate.qps,
        "bps": rate.bps,
        "upBps": rate.up_bps,
        "qps60": rate.qps60,
    })
}

fn topo_rate() -> Value {
    topo_rate_value(Rate::default())
}

#[derive(Default)]
struct TopoIpAgg {
    nodes: BTreeSet<String>,
    active: i32,
    active_at: BTreeMap<String, i32>,
    last: i64,
}

#[derive(Default)]
struct TopoAgg {
    series: Option<Vec<RatePoint>>,
    ips: HashMap<IpAddr, TopoIpAgg>,
    ip_truncated: bool,
}

impl TopoAgg {
    /// Go `addFocus`：focus 为本节点、实例整体或所属监听器时累加曲线；后端曲线只在精确命中时加入。
    fn add_focus(&mut self, focus: &str, id: &str, listener_key: &str, points: Vec<RatePoint>) {
        if focus.is_empty() || points.is_empty() {
            return;
        }
        let listener_match = focus
            .strip_prefix("l:")
            .is_some_and(|key| key == listener_key);
        if focus == id || focus == "internet" || focus == "gately" || listener_match {
            rate_metrics::add_series(&mut self.series, points);
        }
    }

    fn add_ip(
        &mut self,
        ip: IpAddr,
        last: i64,
        node: &str,
        want_ip: Option<IpAddr>,
        move_last: bool,
    ) {
        if !self.ips.contains_key(&ip) && self.ips.len() >= TOPO_MAX_AGG_IPS && Some(ip) != want_ip
        {
            self.ip_truncated = true;
            return;
        }
        let entry = self.ips.entry(ip).or_default();
        entry.nodes.insert(node.to_owned());
        if move_last && last > entry.last {
            entry.last = last;
        }
    }

    /// Go topology 的进行中请求：即使汇总地址已满也必须收录，并按站点与后端分别计数。
    fn add_active(
        &mut self,
        ip: IpAddr,
        start: i64,
        site_id: &str,
        upstream: Option<&str>,
        want_ip: Option<IpAddr>,
    ) {
        if !self.ips.contains_key(&ip) && self.ips.len() >= TOPO_MAX_AGG_IPS && Some(ip) != want_ip
        {
            self.ip_truncated = true;
            return;
        }
        let entry = self.ips.entry(ip).or_default();
        entry.nodes.insert(site_id.to_owned());
        entry.active += 1;
        *entry.active_at.entry(site_id.to_owned()).or_default() += 1;
        if let Some(upstream) = upstream {
            entry.nodes.insert(upstream.to_owned());
            *entry.active_at.entry(upstream.to_owned()).or_default() += 1;
        }
        if start > entry.last {
            entry.last = start;
        }
    }

    fn finish_ips(&mut self, want_ip: Option<IpAddr>) -> (Vec<Value>, usize) {
        let mut list: Vec<Value> = self
            .ips
            .iter()
            .map(|(ip, item)| {
                let mut nodes: Vec<String> = item.nodes.iter().cloned().collect();
                nodes.sort();
                let mut value = json!({
                    "ip": ip.to_string(),
                    "nodes": nodes,
                    "active": item.active,
                    "last": item.last,
                });
                if !item.active_at.is_empty() {
                    value["activeAt"] = json!(item.active_at);
                }
                value
            })
            .collect();
        list.sort_by(|left, right| {
            let left_active = left["active"].as_i64().unwrap_or(0);
            let right_active = right["active"].as_i64().unwrap_or(0);
            let left_last = left["last"].as_i64().unwrap_or(0);
            let right_last = right["last"].as_i64().unwrap_or(0);
            right_active.cmp(&left_active).then_with(|| {
                right_last.cmp(&left_last).then_with(|| {
                    left["ip"]
                        .as_str()
                        .unwrap_or("")
                        .cmp(right["ip"].as_str().unwrap_or(""))
                })
            })
        });
        let total = list.len();
        if total <= TOPO_MAX_IPS {
            return (list, total);
        }
        self.ip_truncated = true;
        let mut keep: Vec<Value> = list.iter().take(TOPO_MAX_IPS).cloned().collect();
        if let Some(want) = want_ip {
            let want = want.to_string();
            if !keep
                .iter()
                .any(|item| item["ip"].as_str() == Some(want.as_str()))
            {
                if let Some(item) = list
                    .iter()
                    .skip(TOPO_MAX_IPS)
                    .find(|item| item["ip"].as_str() == Some(want.as_str()))
                    .cloned()
                {
                    keep.push(item);
                }
            }
        }
        (keep, total)
    }
}

fn topology_site_guards(site: &Site) -> Vec<String> {
    let mut guards = Vec::new();
    if site.type_ == config::TYPE_CLOSE {
        return guards;
    }
    if site.basic_auth || site.web_auth || !site.forward_auth.url.is_empty() {
        guards.push("auth".to_owned());
    }
    if !site.waf.is_empty() {
        guards.push("waf".to_owned());
    }
    if !site.ip_mode.is_empty() || !site.ip_deny_list.is_empty() || !site.ip_deny_sets.is_empty() {
        guards.push("ip".to_owned());
    }
    if !site.country_mode.is_empty() && !site.countries.is_empty() {
        guards.push("country".to_owned());
    }
    if site.rate_limit.enable {
        guards.push("rateLimit".to_owned());
    }
    if site.deny_close {
        guards.push("denyClose".to_owned());
    }
    guards
}

fn topology_site_target(site: &Site) -> String {
    match site.type_.as_str() {
        config::TYPE_REDIRECT => topo_clip(&site.redirect_to, 256),
        config::TYPE_STATIC => topo_clip(&site.root, 256),
        config::TYPE_TEXT => site.status_code.to_string(),
        _ => String::new(),
    }
}

fn topology_config_upstreams(site: &Site, site_id: &str) -> Vec<Value> {
    if site.type_ == config::TYPE_CLOSE
        || (site.type_ != config::TYPE_PROXY && site.user_routes.is_empty())
    {
        return Vec::new();
    }
    let mut targets: Vec<(&str, &str, String)> = Vec::new();
    if site.type_ == config::TYPE_PROXY {
        targets.extend(
            site.targets
                .iter()
                .map(|target| (target.as_str(), "", String::new())),
        );
    }
    for location in &site.locations {
        if !location.targets.is_empty() {
            targets.extend(
                location
                    .targets
                    .iter()
                    .map(|target| (target.as_str(), "location", location.prefix.clone())),
            );
        }
    }
    for route in &site.user_routes {
        if !route.targets.is_empty() {
            let matched = route.users.join(",");
            targets.extend(
                route
                    .targets
                    .iter()
                    .map(|target| (target.as_str(), "user", matched.clone())),
            );
        }
    }
    let base = site_id.strip_prefix("s:").unwrap_or(site_id);
    let mut out = Vec::new();
    for (target, scope, matched) in targets {
        let Ok(spec) = runtime::parse_upstream(target) else {
            continue;
        };
        let mut value = json!({
            "id": format!("u:{base}/{}", out.len()),
            "url": spec.display_url,
            "weight": spec.weight,
            "conns": 0,
            "requests": 0,
            "bytes": 0,
            "rate": topo_rate(),
        });
        if !scope.is_empty() {
            value["scope"] = json!(scope);
        }
        if !matched.is_empty() {
            value["match"] = json!(matched);
        }
        if spec.backup {
            value["backup"] = json!(true);
        }
        out.push(value);
    }
    out
}

#[derive(serde::Deserialize)]
struct BuiltinIcon {
    id: String,
    name: String,
    cat: String,
    color: String,
    kind: String,
    body: String,
}

fn standard_base64(data: &[u8]) -> String {
    let mut value = gately_core::crypto::base64url_encode(data)
        .replace('-', "+")
        .replace('_', "/");
    match value.len() % 4 {
        2 => value.push_str("=="),
        3 => value.push('='),
        _ => {}
    }
    value
}

fn builtin_icon_svg(icon: &BuiltinIcon, dark: bool) -> String {
    let foreground = if dark { "#1f2937" } else { "#ffffff" };
    if icon.kind == "line" {
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\" color=\"{foreground}\" fill=\"none\" stroke=\"{foreground}\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\">{}</svg>",
            icon.body
        )
    } else {
        format!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 24 24\" color=\"{foreground}\" fill=\"{foreground}\">{}</svg>",
            icon.body
        )
    }
}

fn panel_icons_response() -> Response {
    static BODY: OnceLock<Vec<u8>> = OnceLock::new();
    let body = BODY.get_or_init(|| {
        let icons: Vec<BuiltinIcon> = serde_json::from_str(include_str!("panelicons.json"))
            .unwrap_or_default();
        let icons = icons
            .iter()
            .map(|icon| {
                let svg = builtin_icon_svg(icon, false);
                let svg_dark = builtin_icon_svg(icon, true);
                json!({
                    "id": icon.id,
                    "name": icon.name,
                    "cat": icon.cat,
                    "color": icon.color,
                    "src": format!("data:image/svg+xml;base64,{}", standard_base64(svg.as_bytes())),
                    "srcDark": format!("data:image/svg+xml;base64,{}", standard_base64(svg_dark.as_bytes())),
                })
            })
            .collect::<Vec<_>>();
        serde_json::to_vec(&icons).unwrap_or_default()
    });
    let mut response = Response::new(200, body.clone());
    response.headers.push((
        "content-type".to_owned(),
        "application/json; charset=utf-8".to_owned(),
    ));
    response.headers.push((
        "cache-control".to_owned(),
        "private, max-age=3600".to_owned(),
    ));
    response
}

/// 未实现网络运行时行为的接口返回明确的 501 占位响应，而不是 404。
pub fn placeholder(feature: &str) -> Response {
    Response::json(
        501,
        json!({
            "placeholder": true,
            "feature": feature,
            "error": format!("{feature} 的运行时行为在 Rust 重写中尚未实现，仅登记路由契约"),
        })
        .to_string(),
    )
}

impl ModuleTrait for Module {
    fn id(&self) -> &'static str {
        ID
    }

    fn title(&self) -> &'static str {
        TITLE
    }

    fn init(&mut self, env: &Env) -> Result<(), ModuleError> {
        crate::config::fsperm::protect(&env.config_dir.to_string_lossy());
        let store = Store::open(&env.config_dir).map_err(|error| ModuleError(error.0))?;
        let bytes = store
            .load_or_empty(ID)
            .map_err(|error| ModuleError(error.0))?;
        let mut cfg: FileConfig = serde_json::from_slice(&bytes).unwrap_or_default();
        if cfg.settings.auth_secret.is_empty() {
            cfg.settings.auth_secret = format!(
                "{:016x}{:016x}",
                runtime::now_ns().unsigned_abs(),
                std::process::id()
            );
        }
        for listener in &mut cfg.listeners {
            listener.fill_defaults();
        }
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        state.replay = ReplayRing::new(state.cfg.replay.effective().size_mb);
        state.visitors = Arc::new(VisitorStore::new(state.cfg.visitors.clone()));
        Self::publish_locked(&state);
        IpLists::load_all_locked(&state);
        drop(state);
        let state = Self::lock(&self.state);
        Self::save_locked(&state).map_err(ModuleError)?;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Ok(());
        }
        // 首次 start 按快照绑定；后续配置变更由 handle 末尾的 sync_runners 按 sameSocket 决定热重绑。
        let (listeners, disabled) = {
            let mut state = Self::lock(&self.state);
            state.started = true;
            if !state.cfg.settings.enable {
                Self::log_locked(&state, ID, "Web 服务模块已禁用");
                (Vec::new(), true)
            } else {
                Self::rebuild_runtime_locked(&mut state);
                (state.cfg.listeners.clone(), false)
            }
        };
        if disabled {
            self.sync_replay_sampler();
            self.sync_iplist_refresher();
            return Ok(());
        }
        Self::stop_runners(&self.runners);

        let enabled = listeners.iter().filter(|item| item.enable).count();
        let mut errors = Vec::new();
        for listener in listeners.iter().filter(|item| item.enable) {
            let handler = Arc::new(data_plane::ProxyHandler::new(
                Arc::clone(&self.state),
                &listener.key,
            )) as Arc<dyn gately_http::Handler>;
            match data_plane::ListenerRunner::bind(listener, handler) {
                Ok(Some(runner)) => {
                    let addr = runner
                        .local_addr()
                        .map(|value| value.to_string())
                        .unwrap_or_default();
                    let mut state = Self::lock(&self.state);
                    state.errors.remove(&listener.key);
                    Self::log_locked(
                        &state,
                        ID,
                        format!(
                            "监听器 {} 已绑定 {}",
                            listener_log_label(listener, &listeners),
                            addr
                        ),
                    );
                    drop(state);
                    self.runners
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .insert(listener.key.clone(), runner);
                }
                Ok(None) => {}
                Err(error) => {
                    let message = format!(
                        "监听器 {} 绑定失败: {error}",
                        listener_log_label(listener, &listeners)
                    );
                    Self::lock(&self.state)
                        .errors
                        .insert(listener.key.clone(), message.clone());
                    errors.push(message);
                }
            }
        }
        {
            let state = Self::lock(&self.state);
            Self::log_locked(&state, ID, format!("已加载 {enabled} 个监听器的配置与状态"));
        }
        self.sync_replay_sampler();
        self.sync_iplist_refresher();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ModuleError(errors.join("; ")))
        }
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        Self::stop_runners(&self.runners);
        self.stop_replay_sampler();
        self.stop_iplist_refresher();
        let mut state = Self::lock(&self.state);
        state.started = false;
        state.pools.clear();
        Ok(())
    }

    fn as_summarizer(&self) -> Option<&dyn Summarizer> {
        Some(self)
    }

    fn routes(&self) -> Vec<Route> {
        let read = |path: &str| Route::new("GET", path).scoped("webservice:read");
        let write =
            |method: &'static str, path: &str| Route::new(method, path).scoped("webservice:write");
        vec![
            read("bans"),
            write("POST", "bans"),
            write("DELETE", "bans"),
            read("cache"),
            write("POST", "cache/purge"),
            read("connections"),
            write("POST", "connections/close"),
            read("errorpages"),
            write("POST", "errorpages"),
            read("errorpages/{key}"),
            write("PUT", "errorpages/{key}"),
            write("DELETE", "errorpages/{key}"),
            read("errorpages/{key}/preview"),
            write("POST", "errorpages/check"),
            read("errorpages/styles"),
            read("geoip"),
            write("DELETE", "geoip"),
            write("POST", "geoip/download"),
            write("POST", "geoip/upload"),
            write("POST", "import/nginx"),
            read("iplists"),
            write("POST", "iplists"),
            write("PUT", "iplists/{key}"),
            write("DELETE", "iplists/{key}"),
            write("POST", "iplists/{key}/copy"),
            write("PUT", "iplists/{key}/enable"),
            write("POST", "iplists/{key}/refresh"),
            write("POST", "iplists-delete"),
            write("PUT", "iplists-enable"),
            write("PUT", "iplists-order"),
            read("listeners"),
            write("POST", "listeners"),
            write("PUT", "listeners/{key}"),
            write("DELETE", "listeners/{key}"),
            write("POST", "listeners/{key}/copy"),
            write("PUT", "listeners/{key}/enable"),
            write("POST", "listeners/{key}/ech/rotate"),
            write("POST", "listeners-delete"),
            write("PUT", "listeners-enable"),
            write("PUT", "listeners-order"),
            read("loginpage"),
            write("PUT", "loginpage"),
            write("POST", "loginpage/preview"),
            read("logs"),
            write("DELETE", "logs"),
            read("logs/export"),
            read("logs/sources"),
            read("metrics"),
            read("panels"),
            write("POST", "panels"),
            write("PUT", "panels/{key}"),
            write("DELETE", "panels/{key}"),
            write("POST", "panels/{key}/copy"),
            write("PUT", "panels/{key}/enable"),
            write("POST", "panels/favicon"),
            read("panels/icons"),
            write("POST", "panels/preview"),
            write("POST", "panels/sunpanel"),
            write("POST", "panels-delete"),
            write("PUT", "panels-enable"),
            write("PUT", "panels-group"),
            write("PUT", "panels-order"),
            read("settings"),
            write("PUT", "settings"),
            read("settings/secrets/marker"),
            read("settings/secrets/oauth"),
            read("settings/secrets/totp"),
            write("POST", "sites/batch"),
            read("stats"),
            read("topology"),
            read("topology/replay"),
            read("topology/replay/frame"),
            write("PUT", "topology/replay/settings"),
            write("POST", "totp-secret"),
            read("users"),
            write("PUT", "users"),
            write("DELETE", "users/{id}/passkeys/{cred}"),
            read("visitors"),
            write("POST", "visitors/delete"),
            read("visitors/detail"),
            read("visitors/settings"),
            write("PUT", "visitors/settings"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/webservice")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        let response = match (method.as_str(), segments.as_slice()) {
            ("GET", ["bans"]) | ("POST", ["bans"]) | ("DELETE", ["bans"]) => {
                Some(self.handle_bans(request))
            }
            ("GET", ["cache"]) | ("POST", ["cache", "purge"]) => Some(self.handle_cache(request)),
            ("GET", ["connections"]) => Some(self.handle_connections(request, false)),
            ("POST", ["connections", "close"]) => Some(self.handle_connections(request, true)),
            ("GET", ["settings"]) | ("PUT", ["settings"]) => Some(self.handle_settings(request)),
            ("GET", ["settings", "secrets", kind]) => Some(self.handle_secrets(kind)),
            ("POST", ["totp-secret"]) => Some(self.handle_totp_secret(request)),
            ("GET" | "PUT", ["users"]) => Some(self.handle_users(request)),
            ("DELETE", ["users", id, "passkeys", cred]) => {
                Some(self.handle_delete_passkey(id, cred))
            }
            ("GET", ["stats"]) => Some(self.handle_stats(request)),
            ("GET", ["metrics"]) => Some(self.handle_metrics()),
            ("GET", ["topology"]) => Some(self.handle_topology(request)),
            ("GET", ["topology", "replay"]) => Some(self.handle_replay(request, "index")),
            ("GET", ["topology", "replay", "frame"]) => Some(self.handle_replay(request, "frame")),
            ("PUT", ["topology", "replay", "settings"]) => {
                Some(self.handle_replay(request, "settings"))
            }
            ("GET", ["visitors"]) => Some(self.handle_visitors(request, "list")),
            ("GET", ["visitors", "detail"]) => Some(self.handle_visitors(request, "detail")),
            ("POST", ["visitors", "delete"]) => Some(self.handle_visitors(request, "delete")),
            ("GET" | "PUT", ["visitors", "settings"]) => {
                Some(self.handle_visitors(request, "settings"))
            }
            ("GET", ["loginpage"]) => Some(self.handle_login_page(request, false)),
            ("PUT", ["loginpage"]) => Some(self.handle_login_page(request, false)),
            ("POST", ["loginpage", "preview"]) => Some(self.handle_login_page(request, true)),
            ("POST", ["import", "nginx"]) => Some(self.handle_import_nginx(request)),
            ("POST", ["sites", "batch"]) => Some(self.handle_sites_batch(request)),
            ("GET", ["geoip"]) => Some(self.handle_geoip(request, "info")),
            ("DELETE", ["geoip"]) => Some(self.handle_geoip(request, "delete")),
            ("POST", ["geoip", "upload"]) => Some(self.handle_geoip(request, "upload")),
            ("POST", ["geoip", "download"]) => Some(self.handle_geoip(request, "download")),
            ("GET", ["logs"]) => Some(self.handle_logs(request, "list")),
            ("DELETE", ["logs"]) => Some(self.handle_logs(request, "delete")),
            ("GET", ["logs", "sources"]) => Some(self.handle_logs(request, "sources")),
            ("GET", ["logs", "export"]) => Some(self.handle_logs(request, "export")),
            ("GET", ["panels", "icons"]) => Some(panel_icons_response()),
            ("POST", ["panels", "preview"]) => Some(panel_preview::handle(request)),
            ("POST", ["panels", "favicon"]) => Some(placeholder("panels/favicon")),
            ("POST", ["panels", "sunpanel"]) => {
                Some(panel_sunpanel::handle_panel_sunpanel(request))
            }
            ("POST", ["errorpages", "check"]) => Some(self.handle_errorpages_check(request)),
            ("GET", ["errorpages", "styles"]) => Some(error_styles::handle_error_styles(request)),
            ("GET", ["errorpages", key, "preview"]) => {
                Some(self.handle_errorpages_preview(request, key))
            }
            ("POST", ["errorpages"]) => Some(self.handle_errorpage_save(request, None)),
            ("GET", ["errorpages", key]) => Some(self.handle_get_errorpage(key)),
            ("PUT", ["errorpages", key]) => Some(self.handle_errorpage_save(request, Some(key))),
            ("POST", ["listeners-delete"]) => Some(self.crud_batch_delete::<Listeners>(request)),
            ("PUT", ["listeners-enable"]) => Some(self.crud_batch_enable::<Listeners>(request)),
            ("PUT", ["listeners-order"]) => Some(self.crud_order::<Listeners>(request)),
            ("POST", ["iplists-delete"]) => Some(self.crud_batch_delete::<IpLists>(request)),
            ("PUT", ["iplists-enable"]) => Some(self.crud_batch_enable::<IpLists>(request)),
            ("PUT", ["iplists-order"]) => Some(self.crud_order::<IpLists>(request)),
            ("POST", ["panels-delete"]) => Some(self.crud_batch_delete::<Panels>(request)),
            ("PUT", ["panels-enable"]) => Some(self.crud_batch_enable::<Panels>(request)),
            ("PUT", ["panels-order"]) => Some(self.crud_order::<Panels>(request)),
            ("PUT", ["panels-group"]) => Some(self.crud_group::<Panels>(request)),
            (_, prefixes) if prefixes.first().is_some_and(|value| *value == "listeners") => {
                self.crud_handle::<Listeners>(request, &prefixes[1..])
            }
            (_, prefixes) if prefixes.first().is_some_and(|value| *value == "iplists") => {
                self.crud_handle::<IpLists>(request, &prefixes[1..])
            }
            (_, prefixes) if prefixes.first().is_some_and(|value| *value == "errorpages") => {
                self.crud_handle::<ErrorPages>(request, &prefixes[1..])
            }
            (_, prefixes) if prefixes.first().is_some_and(|value| *value == "panels") => {
                self.crud_handle::<Panels>(request, &prefixes[1..])
            }
            _ => None,
        };
        self.sync_runners();
        response
    }

    fn as_log_sourcer(&self) -> Option<&dyn LogSourcer> {
        Some(self)
    }

    fn is_access_logger(&self) -> bool {
        true
    }
}

impl LogSourcer for Module {
    fn log_sources(&self) -> Vec<String> {
        let state = Self::lock(&self.state);
        let mut out = Vec::new();
        for listener in &state.cfg.listeners {
            out.push(listener_log_label(listener, &state.cfg.listeners));
        }
        for list in &state.cfg.ip_lists {
            if !list.name.is_empty() && !out.contains(&list.name) {
                out.push(list.name.clone());
            }
        }
        out
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = Self::lock(&self.state);
        let enabled = state
            .cfg
            .listeners
            .iter()
            .filter(|item| item.enable)
            .count();
        let sites: usize = state
            .cfg
            .listeners
            .iter()
            .map(|listener| listener.sites.len())
            .sum();
        let requests: u64 = state
            .traffic
            .values()
            .map(|stats| stats.snapshot()["requests"].as_u64().unwrap_or(0))
            .sum();
        if state.errors.is_empty() {
            format!(
                "运行中: {} / {}；站点: {sites}；请求数: {requests}",
                state.pools.len(),
                enabled
            )
        } else {
            format!(
                "运行中: {} / {}；站点: {sites}；请求数: {requests}（{} 个错误）",
                state.pools.len(),
                enabled,
                state.errors.len()
            )
        }
    }
}

impl Listener {
    fn label(&self) -> String {
        if self.name.is_empty() {
            format!(":{}", self.port)
        } else {
            self.name.clone()
        }
    }
}

/// Go `listenerLogLabel`：同名监听器才在来源标签后附地址，避免日志里无法区分。
fn listener_log_label(listener: &Listener, all: &[Listener]) -> String {
    let label = listener.label();
    if all
        .iter()
        .any(|other| other.key != listener.key && other.label() == label)
    {
        format!("{label} ({})", listener_addr_label(listener))
    } else {
        label
    }
}

/// Go `listenerAddrLabel`：未指定地址时按网络类型区分 IPv4、IPv6 与双栈。
fn listener_addr_label(listener: &Listener) -> String {
    let host = if listener.listen_ip.is_empty() {
        match listener.network.as_str() {
            "tcp4" => "0.0.0.0",
            "tcp6" => "::",
            _ => "",
        }
    } else {
        listener.listen_ip.as_str()
    };
    if host.is_empty() {
        return format!("*:{}", listener.port);
    }
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{}", listener.port)
    } else {
        format!("{host}:{}", listener.port)
    }
}

/// 从现有封禁表读取访客是否被封禁；无法解析的条目按未封禁处理，不编造状态。
fn visitor_banned(bans: &[Value], addr: IpAddr) -> bool {
    let key = ban_limit_key(addr);
    let now = SystemTime::now();
    bans.iter().any(|entry| {
        if entry["key"].as_str() != Some(key.as_str()) {
            return false;
        }
        if entry["permanent"].as_bool().unwrap_or(false) {
            return true;
        }
        entry["until"]
            .as_str()
            .and_then(|value| gately_banlist::parse_rfc3339(value).ok())
            .is_some_and(|until| until > now)
    })
}

/// 与 Go `listenerNamesLocked` 一致：返回监听 key 到显示名称的映射。
fn visitor_listener_names(state: &State) -> HashMap<String, String> {
    state
        .cfg
        .listeners
        .iter()
        .map(|listener| {
            (
                listener.key.clone(),
                listener_log_label(listener, &state.cfg.listeners),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use gately_http::Handler;
    use gately_logbuf::LogBuffer;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn request(method: &str, path: &str, body: Value) -> Request {
        let mut request = Request::new(method, path);
        request.body = serde_json::to_vec(&body).unwrap();
        request
    }

    fn setup() -> Module {
        let dir = std::env::temp_dir().join(format!(
            "gately-webservice-test-{}-{}-{}",
            std::process::id(),
            runtime::now_ns(),
            TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let logs = Arc::new(LogBuffer::new(100));
        let mut module = Module::new();
        module.init(&Env::new(dir, logs)).unwrap();
        module
    }

    #[derive(Debug)]
    struct KnownWafInstances(HashSet<String>);

    impl HasInstance for KnownWafInstances {
        fn has_instance(&self, key: &str) -> bool {
            self.0.contains(key)
        }
    }

    fn setup_with_waf(keys: &[&str]) -> Module {
        let instances = KnownWafInstances(keys.iter().map(|key| (*key).to_owned()).collect());
        setup().with_waf_instances(Arc::new(instances))
    }

    fn json_body(response: Option<Response>) -> Value {
        serde_json::from_slice(&response.expect("响应为空").body).unwrap()
    }

    fn break_save(module: &Module) {
        let path = {
            let state = Module::lock(&module.state);
            state.store.as_ref().expect("store").path(ID).unwrap()
        };
        if path.is_file() {
            std::fs::remove_file(&path).unwrap();
        }
        std::fs::create_dir(&path).unwrap();
    }

    fn create_listener(module: &Module, name: &str, port: i64, sites: Value) -> Value {
        json_body(module.handle(&request(
            "POST",
            "/api/webservice/listeners",
            json!({"name": name, "port": port, "sites": sites}),
        )))
    }

    fn listeners_view(module: &Module) -> Value {
        json_body(module.handle(&Request::new("GET", "/api/webservice/listeners")))
    }

    fn find_listener<'a>(view: &'a Value, key: &str) -> &'a Value {
        view.as_array()
            .unwrap()
            .iter()
            .find(|listener| listener["key"] == key)
            .unwrap()
    }

    fn site_keys(listener: &Value) -> Vec<&str> {
        listener["sites"]
            .as_array()
            .unwrap()
            .iter()
            .map(|site| site["key"].as_str().unwrap())
            .collect()
    }

    fn find_site<'a>(listener: &'a Value, key: &str) -> &'a Value {
        listener["sites"]
            .as_array()
            .unwrap()
            .iter()
            .find(|site| site["key"] == key)
            .unwrap()
    }

    #[test]
    fn module_contract_and_routes() {
        let module = Module::new();
        assert_eq!(module.id(), "webservice");
        assert_eq!(module.title(), "Web 服务");
        assert!(module.is_access_logger());
        let routes = module.routes();
        assert_eq!(routes.len(), 82);
        assert!(routes.iter().all(|route| route.scope.is_some()));
        assert!(routes.contains(&Route::new("GET", "settings").scoped("webservice:read")));
        assert!(routes.contains(&Route::new("POST", "import/nginx").scoped("webservice:write")));
        assert!(routes.contains(
            &Route::new("DELETE", "users/{id}/passkeys/{cred}").scoped("webservice:write")
        ));
        assert!(module
            .handle(&Request::new("GET", "/api/unknown"))
            .is_none());
    }

    #[test]
    fn every_registered_route_has_a_handler() {
        let module = setup();
        for route in module.routes() {
            let path = format!("/api/webservice/{}", route.path);
            let path = path
                .replace("{key}", "missing")
                .replace("{id}", "missing")
                .replace("{cred}", "missing");
            let response = module.handle(&request(route.method, &path, json!({})));
            assert!(
                response.is_some(),
                "route {} {} 未登记处理函数",
                route.method,
                route.path
            );
        }
    }

    #[test]
    fn init_creates_config_file() {
        let dir = std::env::temp_dir().join(format!("gately-ws-init-{}", runtime::now_ns()));
        let logs = Arc::new(LogBuffer::new(10));
        let mut module = Module::new();
        module.init(&Env::new(&dir, logs)).unwrap();
        assert!(dir.join("webservice.json").exists());
        let state = Module::lock(&module.state);
        assert!(!state.cfg.settings.auth_secret.is_empty());
        drop(state);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn settings_get_put_and_secret_keep() {
        let module = setup();
        let get = module
            .handle(&Request::new("GET", "/api/webservice/settings"))
            .unwrap();
        assert_eq!(get.status, 200);
        let mut settings: Value = serde_json::from_slice(&get.body).unwrap();
        assert_eq!(settings["authSecret"], "");
        settings["authMarkerKey"] = json!(SECRET_MASK);
        settings["autoBanSeconds"] = json!(60);
        let response = module
            .handle(&request("PUT", "/api/webservice/settings", settings))
            .unwrap();
        assert_eq!(response.status, 200);
        let state = Module::lock(&module.state);
        assert_eq!(state.cfg.settings.auto_ban_seconds, 60);
        assert!(state.cfg.settings.auth_marker_key.is_empty());
    }

    #[test]
    fn settings_put_keeps_omitted_auth_fields() {
        let module = setup();
        {
            let mut state = Module::lock(&module.state);
            state.cfg.settings.sso_domains = vec!["sso.example.com".into()];
            state.cfg.settings.self_service_password = true;
            state.cfg.settings.passkey_login = true;
        }
        let response = module
            .handle(&request(
                "PUT",
                "/api/webservice/settings",
                json!({"enable": true, "autoBanSeconds": 60}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        {
            let state = Module::lock(&module.state);
            assert_eq!(state.cfg.settings.sso_domains, vec!["sso.example.com"]);
            assert!(state.cfg.settings.self_service_password);
            assert!(state.cfg.settings.passkey_login);
        }

        let response = module
            .handle(&request(
                "PUT",
                "/api/webservice/settings",
                json!({"ssoDomains": ["new.example.com"], "passkeyLogin": false}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let state = Module::lock(&module.state);
        assert_eq!(state.cfg.settings.sso_domains, vec!["new.example.com"]);
        assert!(state.cfg.settings.self_service_password);
        assert!(!state.cfg.settings.passkey_login);
    }

    #[test]
    fn settings_validation_rejects_bad_prefix() {
        let module = setup();
        let body = json!({"enable": true, "trustedProxies": ["not-a-cidr"]});
        let response = module
            .handle(&request("PUT", "/api/webservice/settings", body))
            .unwrap();
        assert_eq!(response.status, 400);
    }

    #[test]
    fn listener_crud_round_trip() {
        let module = setup();
        let created = module.handle(&request(
            "POST",
            "/api/webservice/listeners",
            json!({
                "name": "web", "enable": true, "port": 8080,
                "sites": [{"name": "app", "enable": true, "domains": ["app.example.com"],
                           "targets": ["http://127.0.0.1:3000"]}]
            }),
        ));
        assert_eq!(created.as_ref().unwrap().status, 200);
        let created = json_body(created);
        let key = created["key"].as_str().unwrap();
        assert_eq!(created["sites"][0]["type"], "proxy");
        let list = json_body(module.handle(&Request::new("GET", "/api/webservice/listeners")));
        assert_eq!(list.as_array().unwrap().len(), 1);
        let updated = json_body(module.handle(&request(
            "PUT",
            &format!("/api/webservice/listeners/{key}"),
            json!({"name": "renamed", "port": 8080}),
        )));
        assert_eq!(updated["name"], "renamed");
        let response = module.handle(&Request::new(
            "DELETE",
            format!("/api/webservice/listeners/{key}"),
        ));
        assert_eq!(response.unwrap().status, 200);
        let list = json_body(module.handle(&Request::new("GET", "/api/webservice/listeners")));
        assert!(list.as_array().unwrap().is_empty());
    }

    #[test]
    fn listener_list_view_masks_users() {
        let module = setup();
        module.handle(&request(
            "POST",
            "/api/webservice/listeners",
            json!({
                "name": "auth", "port": 80,
                "sites": [{"name": "app", "domains": ["a.example.com"],
                           "targets": ["http://127.0.0.1:8080"], "users": ["alice:secret"]}]
            }),
        ));
        let list = json_body(module.handle(&Request::new("GET", "/api/webservice/listeners")));
        assert_eq!(list[0]["sites"][0]["users"][0], "alice:********");
    }

    #[test]
    fn iplist_crud_and_merge() {
        let (url, _server) = mock_iplist_server("192.0.2.0/24\n");
        let module = setup();
        let created = json_body(module.handle(&request(
            "POST",
            "/api/webservice/iplists",
            json!({"name": "trusted", "url": url, "enable": true}),
        )));
        let key = created["key"].as_str().unwrap().to_owned();
        {
            let mut state = Module::lock(&module.state);
            state.cfg.ip_lists[0].count = 42;
            state.cfg.ip_lists[0].updated_at = "2026-01-01T00:00:00Z".into();
        }
        let updated = json_body(module.handle(&request(
            "PUT",
            &format!("/api/webservice/iplists/{key}"),
            json!({"name": "trusted", "url": url, "enable": true}),
        )));
        assert_eq!(updated["count"], 42);
        let refreshed = json_body(module.handle(&request(
            "POST",
            &format!("/api/webservice/iplists/{key}/refresh"),
            json!({}),
        )));
        assert_eq!(refreshed["count"], 1);
        assert_eq!(refreshed["loaded"], true);
    }

    fn mock_iplist_server(body: &str) -> (String, JoinHandle<()>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let body = body.to_owned();
        let handle = std::thread::spawn(move || {
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buffer = [0u8; 2048];
                let _ = stream.read(&mut buffer);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        (format!("http://{addr}/list.txt"), handle)
    }

    #[test]
    fn iplist_refresh_downloads_caches_and_rebuilds_filter() {
        let (url, _server) = mock_iplist_server("203.0.113.0/24\n198.51.100.7\n");
        let module = setup();
        let created = json_body(module.handle(&request(
            "POST",
            "/api/webservice/iplists",
            json!({"name": "blocked", "url": url, "enable": true}),
        )));
        let key = created["key"].as_str().unwrap().to_owned();
        let refreshed = json_body(module.handle(&request(
            "POST",
            &format!("/api/webservice/iplists/{key}/refresh"),
            json!({}),
        )));
        assert_eq!(refreshed["count"], 2);
        assert_eq!(refreshed["loaded"], true);
        assert_eq!(refreshed["refreshing"], false);
        assert!(refreshed["lastError"].is_null());
        assert!(refreshed["nextRetry"].is_null());
        assert!(!refreshed["updatedAt"].as_str().unwrap().is_empty());
        {
            let state = Module::lock(&module.state);
            let set = iplist::default_registry()
                .get(&key)
                .expect("列表应在刷新后立即发布到注册表");
            assert!(set.contains("203.0.113.9".parse().unwrap()));
            assert!(set.contains("198.51.100.7".parse().unwrap()));
            let cache = IpLists::cache_path(&state, &key).expect("cache path");
            assert_eq!(
                fs::read_to_string(cache).unwrap(),
                "203.0.113.0/24\n198.51.100.7\n"
            );
        }
        // 模拟重启：清空注册表后从缓存文件恢复，ACL 无需联网即可重新生效。
        iplist::default_registry().store(&key, None);
        {
            let state = Module::lock(&module.state);
            let item = state.cfg.ip_lists[0].clone();
            IpLists::load_locked(&state, &item);
        }
        let set = iplist::default_registry()
            .get(&key)
            .expect("缓存文件应能恢复列表");
        assert!(set.contains("203.0.113.9".parse().unwrap()));
    }

    #[test]
    fn iplist_refresh_failure_keeps_cache_and_sets_backoff() {
        let (url, _server) = mock_iplist_server("192.0.2.0/24\n");
        let module = setup();
        let created = json_body(module.handle(&request(
            "POST",
            "/api/webservice/iplists",
            json!({"name": "trusted", "url": url, "enable": true}),
        )));
        let key = created["key"].as_str().unwrap().to_owned();
        let ok = module.handle(&request(
            "POST",
            &format!("/api/webservice/iplists/{key}/refresh"),
            json!({}),
        ));
        assert_eq!(ok.unwrap().status, 200);
        {
            let mut state = Module::lock(&module.state);
            state.cfg.ip_lists[0].url = "http://127.0.0.1:1/list.txt".into();
        }
        let failed = module.handle(&request(
            "POST",
            &format!("/api/webservice/iplists/{key}/refresh"),
            json!({}),
        ));
        assert_eq!(failed.unwrap().status, 502);
        {
            let state = Module::lock(&module.state);
            let runtime = &state.iplist_states[&key];
            assert!(!runtime.refreshing);
            assert!(!runtime.last_error.is_empty());
            assert!(runtime.next_retry > runtime::now_secs());
        }
        {
            let view = json_body(module.handle(&Request::new("GET", "/api/webservice/iplists")));
            let item = view
                .as_array()
                .unwrap()
                .iter()
                .find(|item| item["key"] == key)
                .unwrap();
            assert!(!item["lastError"].as_str().unwrap().is_empty());
            assert!(!item["nextRetry"].as_str().unwrap().is_empty());
            assert_eq!(item["loaded"], true);
        }
        // 旧缓存与 ACL 仍然有效。
        let set = iplist::default_registry()
            .get(&key)
            .expect("失败应保留旧列表");
        assert!(set.contains("192.0.2.1".parse().unwrap()));
    }

    #[test]
    fn iplist_reference_guard_and_used_by() {
        let module = setup();
        let list = json_body(module.handle(&request(
            "POST",
            "/api/webservice/iplists",
            json!({"name": "trusted", "url": "https://example.com/list.txt", "enable": true}),
        )));
        let key = list["key"].as_str().unwrap().to_owned();

        let invalid = module
            .handle(&request(
                "POST",
                "/api/webservice/listeners",
                json!({
                    "name": "bad", "port": 81,
                    "sites": [{"name": "bad", "domains": ["bad.example.com"],
                               "targets": ["http://127.0.0.1:8080"], "ipSets": ["missing"]}],
                }),
            ))
            .unwrap();
        assert_eq!(invalid.status, 400);
        assert!(String::from_utf8_lossy(&invalid.body).contains("IP 列表"));
        assert!(listeners_view(&module).as_array().unwrap().is_empty());

        let created = create_listener(
            &module,
            "web",
            80,
            json!([
                {"key": "a", "name": "a", "enable": true, "domains": ["a.example.com"],
                 "targets": ["http://127.0.0.1:8080"], "ipSets": [key.clone()]},
                {"key": "b", "name": "b", "enable": true, "domains": ["b.example.com"],
                 "targets": ["http://127.0.0.1:8081"],
                 "rules": [{"prefix": "/rule", "ipSets": [key.clone()]}]},
                {"key": "c", "name": "c", "enable": true, "domains": ["c.example.com"],
                 "targets": ["http://127.0.0.1:8083"], "ipDenySets": [key.clone()]},
            ]),
        );
        {
            let mut state = Module::lock(&module.state);
            let listener = state
                .cfg
                .listeners
                .iter_mut()
                .find(|listener| listener.key == created["key"].as_str().unwrap())
                .unwrap();
            listener.default.enable = true;
            listener.default.targets = vec!["http://127.0.0.1:8082".into()];
            listener.default.ip_sets = vec![key.clone()];
            listener.validate().unwrap();
        }
        let views = json_body(module.handle(&Request::new("GET", "/api/webservice/iplists")));
        let view = views
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["key"] == key)
            .unwrap();
        assert_eq!(
            view["usedBy"],
            json!(["web / a", "web / b", "web / c", "web / 默认站点"])
        );

        let batch = module
            .handle(&request(
                "POST",
                "/api/webservice/iplists-delete",
                json!({"keys": [key.clone()]}),
            ))
            .unwrap();
        assert_eq!(batch.status, 409);
        let deleted = module
            .handle(&request(
                "DELETE",
                &format!("/api/webservice/iplists/{key}"),
                json!({}),
            ))
            .unwrap();
        assert_eq!(deleted.status, 409);
        assert!(String::from_utf8_lossy(&deleted.body).contains("web / a"));

        let listener_key = created["key"].as_str().unwrap();
        let removed = module.handle(&request(
            "DELETE",
            &format!("/api/webservice/listeners/{listener_key}"),
            json!({}),
        ));
        assert_eq!(removed.unwrap().status, 200);
        let deleted = module.handle(&request(
            "DELETE",
            &format!("/api/webservice/iplists/{key}"),
            json!({}),
        ));
        assert_eq!(deleted.unwrap().status, 200);
    }

    #[test]
    fn panel_crud_and_reference_guard() {
        let module = setup();
        let panel = json_body(module.handle(&request(
            "POST",
            "/api/webservice/panels",
            json!({"name": "main", "enable": true}),
        )));
        let key = panel["key"].as_str().unwrap().to_owned();
        module.handle(&request(
            "POST",
            "/api/webservice/listeners",
            json!({"name": "web", "port": 80, "sites": [{
                "name": "nav", "enable": true, "type": "panel", "panel": key, "domains": ["nav.example.com"]
            }]}),
        ));
        let response = module.handle(&request(
            "DELETE",
            &format!("/api/webservice/panels/{key}"),
            json!({}),
        ));
        assert_eq!(response.unwrap().status, 409);
        let group = module.handle(&request(
            "PUT",
            "/api/webservice/panels-group",
            json!({"keys": [key], "group": "apps"}),
        ));
        assert_eq!(group.unwrap().status, 200);
    }

    #[derive(Debug)]
    struct KnownKnockGate;

    impl iplist::KnockGate for KnownKnockGate {
        fn rule_exists(&self, key: &str) -> bool {
            key == "known" || key == "known2"
        }

        fn allowed(&self, _addr: IpAddr, _key: &str) -> bool {
            false
        }

        fn set_users(&self, _owner: &str, _users: HashMap<String, Vec<String>>) {}
    }

    struct KnockGateGuard;

    impl Drop for KnockGateGuard {
        fn drop(&mut self) {
            iplist::set_knock_gate(None);
        }
    }

    #[test]
    fn listener_validates_panel_refs() {
        let module = setup();
        let post = |body: Value| {
            module
                .handle(&request("POST", "/api/webservice/listeners", body))
                .unwrap()
        };

        let missing = post(json!({
            "name": "bad", "port": 81,
            "sites": [{"name": "nav", "enable": true, "type": "panel", "panel": "missing",
                       "domains": ["nav.example.com"]}],
        }));
        assert_eq!(missing.status, 400);
        assert!(String::from_utf8_lossy(&missing.body).contains("导航面板不存在"));
        assert!(listeners_view(&module).as_array().unwrap().is_empty());

        let empty = post(json!({
            "name": "bad", "port": 82,
            "sites": [{"name": "nav", "enable": true, "type": "panel", "panel": "",
                       "domains": ["nav.example.com"]}],
        }));
        assert_eq!(empty.status, 400);
        assert!(String::from_utf8_lossy(&empty.body).contains("请选择导航面板"));

        let panel = json_body(module.handle(&request(
            "POST",
            "/api/webservice/panels",
            json!({"name": "main", "enable": true}),
        )));
        let key = panel["key"].as_str().unwrap();
        let valid = post(json!({
            "name": "web", "port": 83,
            "sites": [{"name": "nav", "enable": true, "type": "panel", "panel": key,
                       "domains": ["nav.example.com"]}],
        }));
        assert_eq!(valid.status, 200);

        let bad_default = post(json!({
            "name": "", "port": 84, "sites": [],
            "default": {"enable": true, "type": "panel", "panel": "missing"},
        }));
        assert_eq!(bad_default.status, 400);
        assert!(String::from_utf8_lossy(&bad_default.body).contains(":84 / 默认站点"));

        let disabled_default = post(json!({
            "name": "disabled-default", "port": 85, "sites": [],
            "default": {"enable": false, "type": "panel", "panel": "missing"},
        }));
        assert_eq!(disabled_default.status, 200);
    }

    #[test]
    fn listener_validates_knock_refs() {
        let _guard = KnockGateGuard;
        iplist::set_knock_gate(Some(Arc::new(KnownKnockGate)));
        let module = setup();
        let post = |body: Value| {
            module
                .handle(&request("POST", "/api/webservice/listeners", body))
                .unwrap()
        };

        let missing = post(json!({
            "name": "bad", "port": 86,
            "sites": [{"name": "a", "enable": false, "domains": ["a.example.com"],
                       "targets": ["http://127.0.0.1:8080"], "knock": "missing"}],
        }));
        assert_eq!(missing.status, 400);
        assert!(String::from_utf8_lossy(&missing.body).contains("敲门规则"));
        assert!(String::from_utf8_lossy(&missing.body).contains("敲门模块未启用或规则已删除"));
        assert!(listeners_view(&module).as_array().unwrap().is_empty());

        let missing_grant = post(json!({
            "name": "bad-grant", "port": 87,
            "sites": [{"name": "a", "enable": true, "domains": ["a.example.com"],
                       "targets": ["http://127.0.0.1:8080"], "basicAuth": true,
                       "sharedUsers": true, "knockGrant": {"rule": "missing"}}],
        }));
        assert_eq!(missing_grant.status, 400);

        let bad_default = post(json!({
            "name": "bad-default", "port": 88, "sites": [],
            "default": {"enable": false, "knock": "missing"},
        }));
        assert_eq!(bad_default.status, 400);

        let valid = post(json!({
            "name": "web", "port": 89,
            "sites": [{"name": "a", "enable": true, "domains": ["a.example.com"],
                       "targets": ["http://127.0.0.1:8080"], "basicAuth": true,
                       "sharedUsers": true, "knock": "known",
                       "knockGrant": {"rule": "known2"}}],
        }));
        assert_eq!(valid.status, 200);
    }

    #[test]
    fn batch_enable_validates_keys_and_rolls_back() {
        let module = setup();
        let create = |name: &str, enable: bool| {
            let created = json_body(module.handle(&request(
                "POST",
                "/api/webservice/iplists",
                json!({"name": name, "url": "https://example.com/list.txt", "enable": enable}),
            )));
            created["key"].as_str().unwrap().to_owned()
        };
        let a = create("a", false);
        let b = create("b", true);
        let status = |body: Value| {
            module
                .handle(&request("PUT", "/api/webservice/iplists-enable", body))
                .unwrap()
                .status
        };
        assert_eq!(status(json!({"keys": [], "enable": true})), 400);
        let many: Vec<String> = (0..501).map(|index| format!("k{index}")).collect();
        assert_eq!(status(json!({"keys": many, "enable": true})), 400);
        let raw: Vec<String> = (0..1001).map(|index| format!("k{index}")).collect();
        assert_eq!(status(json!({"keys": raw, "enable": true})), 400);

        let result = json_body(module.handle(&request(
            "PUT",
            "/api/webservice/iplists-enable",
            json!({"keys": [a.clone(), a.clone(), b.clone()], "enable": true}),
        )));
        assert_eq!(result["changed"], 1);
        assert!(Module::lock(&module.state)
            .cfg
            .ip_lists
            .iter()
            .all(|item| item.enable));

        let snapshot = Module::lock(&module.state).cfg.ip_lists.clone();
        assert_eq!(
            status(json!({"keys": [a.clone(), "missing"], "enable": false})),
            404
        );
        assert_eq!(Module::lock(&module.state).cfg.ip_lists, snapshot);

        break_save(&module);
        assert_eq!(status(json!({"keys": [a, b], "enable": false})), 500);
        assert_eq!(Module::lock(&module.state).cfg.ip_lists, snapshot);
    }

    #[test]
    fn batch_delete_requires_existing_keys_and_allows_only_unreferenced() {
        let module = setup();
        let main = json_body(module.handle(&request(
            "POST",
            "/api/webservice/panels",
            json!({"name": "main", "enable": true}),
        )));
        let spare = json_body(module.handle(&request(
            "POST",
            "/api/webservice/panels",
            json!({"name": "spare", "enable": true}),
        )));
        let main_key = main["key"].as_str().unwrap().to_owned();
        let spare_key = spare["key"].as_str().unwrap().to_owned();
        module.handle(&request(
            "POST",
            "/api/webservice/listeners",
            json!({"name": "web", "port": 80, "sites": [{
                "name": "nav", "enable": true, "type": "panel", "panel": main_key,
                "domains": ["nav.example.com"]
            }]}),
        ));
        let status = |body: Value| {
            module
                .handle(&request("POST", "/api/webservice/panels-delete", body))
                .unwrap()
                .status
        };

        assert_eq!(status(json!({"keys": [spare_key.clone(), main_key]})), 409);
        assert_eq!(Module::lock(&module.state).cfg.panels.len(), 2);
        assert_eq!(status(json!({"keys": [spare_key.clone(), "missing"]})), 404);
        assert_eq!(Module::lock(&module.state).cfg.panels.len(), 2);

        break_save(&module);
        assert_eq!(status(json!({"keys": [spare_key]})), 500);
        assert_eq!(Module::lock(&module.state).cfg.panels.len(), 2);
    }

    #[test]
    fn batch_group_validates_keys_and_rolls_back() {
        let module = setup();
        let create = |name: &str| {
            let created = json_body(module.handle(&request(
                "POST",
                "/api/webservice/panels",
                json!({"name": name, "enable": true}),
            )));
            created["key"].as_str().unwrap().to_owned()
        };
        let a = create("a");
        let b = create("b");
        let status = |body: Value| {
            module
                .handle(&request("PUT", "/api/webservice/panels-group", body))
                .unwrap()
                .status
        };
        assert_eq!(status(json!({"keys": [], "group": "ops"})), 400);
        assert_eq!(
            status(json!({"keys": [a.clone(), b.clone()], "group": "x".repeat(65)})),
            400
        );
        assert_eq!(
            status(json!({"keys": [a.clone(), "missing"], "group": "ops"})),
            404
        );
        assert_eq!(
            status(json!({"keys": [a.clone(), b.clone()], "group": "ops"})),
            200
        );
        {
            let state = Module::lock(&module.state);
            assert!(state.cfg.panels.iter().all(|item| item.group == "ops"));
        }

        break_save(&module);
        assert_eq!(status(json!({"keys": [a, b], "group": "dev"})), 500);
        let state = Module::lock(&module.state);
        assert!(state.cfg.panels.iter().all(|item| item.group == "ops"));
    }

    #[test]
    fn batch_enable_checks_listener_port_conflict() {
        let module = setup();
        let site = json!([{"name": "app", "enable": true, "domains": ["app.example.com"],
                           "targets": ["http://127.0.0.1:3000"]}]);
        module.handle(&request(
            "POST",
            "/api/webservice/listeners",
            json!({"name": "a", "enable": true, "port": 8443, "tls": true,
                   "httpPort": 80, "sites": site.clone()}),
        ));
        let created = json_body(module.handle(&request(
            "POST",
            "/api/webservice/listeners",
            json!({"name": "b", "port": 8444, "tls": true,
                   "httpPort": 80, "sites": site}),
        )));
        let key = created["key"].as_str().unwrap().to_owned();
        let status = module
            .handle(&request(
                "PUT",
                "/api/webservice/listeners-enable",
                json!({"keys": [key], "enable": true}),
            ))
            .unwrap()
            .status;
        assert_eq!(status, 400);
        assert!(!Module::lock(&module.state).cfg.listeners[1].enable);
    }

    #[test]
    fn batch_order_rejects_duplicate_keys() {
        let module = setup();
        for name in ["a", "b"] {
            module.handle(&request(
                "POST",
                "/api/webservice/iplists",
                json!({"name": name, "url": "https://example.com/list.txt"}),
            ));
        }
        let before: Vec<String> = Module::lock(&module.state)
            .cfg
            .ip_lists
            .iter()
            .map(|item| item.key.clone())
            .collect();
        let status = module
            .handle(&request(
                "PUT",
                "/api/webservice/iplists-order",
                json!({"keys": [before[0], before[0]]}),
            ))
            .unwrap()
            .status;
        assert_eq!(status, 400);
        let after: Vec<String> = Module::lock(&module.state)
            .cfg
            .ip_lists
            .iter()
            .map(|item| item.key.clone())
            .collect();
        assert_eq!(after, before);
    }

    #[test]
    fn users_view_and_masked_passwords() {
        let module = setup();
        let body = json!({
            "authUsers": [{"name": "alice", "password": "secret", "totpSecret": "totp"}],
            "ssoDomains": ["example.com"]
        });
        let view = json_body(module.handle(&request("PUT", "/api/webservice/users", body)));
        assert_eq!(view["authUsers"][0]["password"], SECRET_MASK);
        let state = Module::lock(&module.state);
        assert_eq!(state.cfg.settings.auth_users[0].password, "secret");
        assert_eq!(
            state.cfg.settings.sso_domains,
            vec!["example.com".to_owned()]
        );
    }

    fn users_test_site() -> Site {
        Site {
            key: "s1".into(),
            name: "站点一".into(),
            domains: vec!["a.example.com".into()],
            group: "常用".into(),
            enable: true,
            type_: config::TYPE_PROXY.into(),
            targets: vec!["http://127.0.0.1:9000".into()],
            basic_auth: false,
            web_auth: true,
            users: vec!["alice".into()],
            shared_users: true,
            ..Site::default()
        }
    }

    fn add_users_test_site(module: &Module, site: Site) {
        let mut state = Module::lock(&module.state);
        state.cfg.listeners.push(Listener {
            key: "l1".into(),
            name: "监听一".into(),
            port: 8080,
            enable: true,
            sites: vec![site],
            ..Listener::default()
        });
    }

    #[test]
    fn users_view_contains_go_site_fields() {
        let module = setup();
        add_users_test_site(&module, users_test_site());
        let view = json_body(module.handle(&Request::new("GET", "/api/webservice/users")));
        let sites = view["sites"].as_array().unwrap();
        let site = sites.iter().find(|site| site["site"] == "s1").unwrap();
        assert_eq!(site["listener"], "l1");
        assert_eq!(site["listenerName"], "监听一");
        assert_eq!(site["name"], "站点一");
        assert_eq!(site["domains"], json!(["a.example.com"]));
        assert_eq!(site["group"], "常用");
        assert_eq!(site["enable"], true);
        assert_eq!(site["default"], false);
        assert_eq!(site["type"], config::TYPE_PROXY);
        assert_eq!(site["basicAuth"], false);
        assert_eq!(site["webAuth"], true);
        assert_eq!(site["sharedUsers"], true);
        assert_eq!(site["otherAuth"], true);
        assert_eq!(site["forwardAuth"], false);
        assert!(site.get("siteName").is_none());
    }

    #[test]
    fn users_put_auto_enables_web_auth_and_requires_disable_auth() {
        let module = setup();
        let mut site = users_test_site();
        site.shared_users = false;
        site.web_auth = false;
        site.users.clear();
        add_users_test_site(&module, site);

        let response = module
            .handle(&request(
                "PUT",
                "/api/webservice/users",
                json!({"sites": [{"listener": "l1", "site": "s1", "sharedUsers": true}]}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        {
            let state = Module::lock(&module.state);
            let site = &state.cfg.listeners[0].sites[0];
            assert!(site.shared_users);
            assert!(site.web_auth);
        }

        let response = module
            .handle(&request(
                "PUT",
                "/api/webservice/users",
                json!({"sites": [{"listener": "l1", "site": "s1", "sharedUsers": false}]}),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        let body = json_body(Some(response));
        assert!(body["error"].as_str().unwrap().contains("disableAuth"));
        {
            let state = Module::lock(&module.state);
            let site = &state.cfg.listeners[0].sites[0];
            assert!(site.shared_users);
            assert!(site.web_auth);
        }

        let response = module
            .handle(&request(
                "PUT",
                "/api/webservice/users",
                json!({"sites": [{"listener": "l1", "site": "s1", "sharedUsers": false, "disableAuth": true}]}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let state = Module::lock(&module.state);
        let site = &state.cfg.listeners[0].sites[0];
        assert!(!site.shared_users);
        assert!(!site.web_auth);
    }

    #[test]
    fn users_put_rejects_forward_auth_and_unknown_targets() {
        let module = setup();
        let mut site = users_test_site();
        site.shared_users = false;
        site.forward_auth.url = "https://auth.example.com".into();
        add_users_test_site(&module, site);

        let response = module
            .handle(&request(
                "PUT",
                "/api/webservice/users",
                json!({"sites": [{"listener": "l1", "site": "s1", "sharedUsers": true}]}),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert!(json_body(Some(response))["error"]
            .as_str()
            .unwrap()
            .contains("转发认证"));

        let response = module
            .handle(&request(
                "PUT",
                "/api/webservice/users",
                json!({"sites": [{"listener": "missing", "site": "s1", "sharedUsers": true}]}),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(json_body(Some(response))["error"], "监听器 missing 不存在");

        let response = module
            .handle(&request(
                "PUT",
                "/api/webservice/users",
                json!({"sites": [{"listener": "l1", "site": "missing", "sharedUsers": true}]}),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        assert_eq!(json_body(Some(response))["error"], "站点 missing 不存在");
        assert!(!Module::lock(&module.state).cfg.listeners[0].sites[0].shared_users);
    }

    #[test]
    fn secrets_endpoints_return_plaintext() {
        let module = setup();
        {
            let mut state = Module::lock(&module.state);
            state.cfg.settings.auth_marker_key = "marker-key-0123456789".into();
            state.cfg.settings.auth_users.push(AuthUser {
                name: "u".into(),
                totp_secret: "totp-secret".into(),
                ..AuthUser::default()
            });
        }
        let marker = json_body(module.handle(&Request::new(
            "GET",
            "/api/webservice/settings/secrets/marker",
        )));
        assert_eq!(marker["authMarkerKey"], "marker-key-0123456789");
        let totp = json_body(module.handle(&Request::new(
            "GET",
            "/api/webservice/settings/secrets/totp",
        )));
        assert_eq!(totp["u"], "totp-secret");
    }

    #[test]
    fn nginx_import_registers_listeners() {
        let module = setup();
        let body = json!({
            "config": "server { listen 8081; server_name a.example.com; location / { proxy_pass http://127.0.0.1:9000; } }",
            "apply": true,
            "enable": true
        });
        let result =
            json_body(module.handle(&request("POST", "/api/webservice/import/nginx", body)));
        assert_eq!(result["applied"], true);
        assert_eq!(result["sites"], 1);
        assert_eq!(result["listeners"][0]["port"], 8081);
        assert_eq!(result["listeners"][0]["sites"][0]["name"], "a.example.com");
        let list = json_body(module.handle(&Request::new("GET", "/api/webservice/listeners")));
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["port"], 8081);
        assert_eq!(list[0]["sites"][0]["enable"], true);
    }

    #[test]
    fn nginx_import_preview_does_not_write_config() {
        let module = setup();
        let body = json!({
            "config": "server { listen 8082; server_name preview.example.com; location / { proxy_pass http://127.0.0.1:9001; } }"
        });
        let result =
            json_body(module.handle(&request("POST", "/api/webservice/import/nginx", body)));
        assert_eq!(result["applied"], false);
        assert_eq!(result["sites"], 1);
        assert_eq!(result["listeners"][0]["port"], 8082);
        let list = json_body(module.handle(&Request::new("GET", "/api/webservice/listeners")));
        assert!(list.as_array().unwrap().is_empty());
    }

    #[test]
    fn nginx_import_apply_requires_importable_site_and_rejects_empty_config() {
        let module = setup();
        let empty = module.handle(&request(
            "POST",
            "/api/webservice/import/nginx",
            json!({"config": "   ", "apply": true}),
        ));
        assert_eq!(empty.unwrap().status, 400);

        let config = "server { listen 8083; server_name dup.example.com; location / { proxy_pass http://127.0.0.1:9002; } }";
        let first = module.handle(&request(
            "POST",
            "/api/webservice/import/nginx",
            json!({"config": config, "apply": true, "enable": true}),
        ));
        assert_eq!(first.unwrap().status, 200);
        let second = module.handle(&request(
            "POST",
            "/api/webservice/import/nginx",
            json!({"config": config, "apply": true}),
        ));
        assert_eq!(second.unwrap().status, 400);
    }

    #[test]
    fn batch_site_actions() {
        let module = setup();
        let created = json_body(module.handle(&request(
            "POST",
            "/api/webservice/listeners",
            json!({"name": "web", "port": 80, "sites": [{
                "name": "app", "enable": true, "domains": ["a.example.com"],
                "targets": ["http://127.0.0.1:8080"]
            }]}),
        )));
        let key = created["sites"][0]["key"].as_str().unwrap().to_owned();
        let result = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            json!({
                "sites": [{"listener": created["key"], "site": key}],
                "action": "addDomains",
                "domains": ["b.example.com"]
            }),
        )));
        assert_eq!(result["changed"], 1);
        let list = json_body(module.handle(&Request::new("GET", "/api/webservice/listeners")));
        assert_eq!(list[0]["sites"][0]["domains"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn batch_site_domain_actions_normalize_and_validate() {
        let module = setup();
        let created = create_listener(
            &module,
            "web",
            80,
            json!([
                {"key": "a", "name": "a", "domains": ["a.example.com"],
                 "targets": ["http://127.0.0.1:8080"]},
                {"key": "b", "name": "b", "domains": ["b.example.com"],
                 "targets": ["http://127.0.0.1:8081"]},
            ]),
        );
        let listener = created["key"].as_str().unwrap().to_owned();
        let status = |body: Value| {
            module
                .handle(&request("POST", "/api/webservice/sites/batch", body))
                .unwrap()
                .status
        };
        let site = |key: &str| {
            let view = listeners_view(&module);
            find_listener(&view, &listener)["sites"]
                .as_array()
                .unwrap()
                .iter()
                .find(|site| site["key"].as_str().unwrap() == key)
                .unwrap()
                .clone()
        };
        let domains = |key: &str| {
            site(key)["domains"]
                .as_array()
                .unwrap()
                .iter()
                .map(|domain| domain.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };

        let added = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            json!({
                "sites": [{"listener": listener, "site": "a"}],
                "action": "addDomains",
                "domains": [" NEW.Example.COM. ", "new.example.com"],
            }),
        )));
        assert_eq!(added["changed"], 1);
        assert_eq!(
            domains("a"),
            vec!["a.example.com".to_owned(), "new.example.com".to_owned()]
        );

        let before = domains("a");
        assert_eq!(
            status(json!({
                "sites": [{"listener": listener, "site": "a"}],
                "action": "addDomains",
                "domains": ["b.example.com"],
            })),
            400
        );
        assert_eq!(domains("a"), before);
        assert_eq!(
            status(json!({
                "sites": [{"listener": listener, "site": "default"}],
                "action": "addDomains",
                "domains": ["new.example.org"],
            })),
            400
        );
        assert_eq!(
            status(json!({
                "sites": [{"listener": listener, "site": "a"}],
                "action": "addDomains",
                "domains": [],
            })),
            400
        );
        assert_eq!(
            status(json!({
                "sites": [{"listener": listener, "site": "a"}],
                "action": "addDomains",
                "domains": ["bad host"],
            })),
            400
        );
        assert_eq!(
            status(json!({
                "sites": [{"listener": listener, "site": "a"}],
                "action": "removeDomains",
                "domains": ["a.example.com", "new.example.com"],
            })),
            400
        );
        assert_eq!(domains("a"), before);
    }

    #[test]
    fn batch_site_replace_domain_validation_and_dedup() {
        let module = setup();
        let created = create_listener(
            &module,
            "web",
            80,
            json!([
                {"key": "a", "name": "a", "domains": ["old.example.com", "sub.old.example.com", "other.com"],
                 "targets": ["http://127.0.0.1:8080"]},
                {"key": "b", "name": "b", "domains": ["a.old.test", "a.new.test"],
                 "targets": ["http://127.0.0.1:8081"]},
            ]),
        );
        let listener = created["key"].as_str().unwrap().to_owned();
        let status = |body: Value| {
            module
                .handle(&request("POST", "/api/webservice/sites/batch", body))
                .unwrap()
                .status
        };
        let domains = |key: &str| {
            let view = listeners_view(&module);
            find_listener(&view, &listener)["sites"]
                .as_array()
                .unwrap()
                .iter()
                .find(|site| site["key"].as_str().unwrap() == key)
                .unwrap()["domains"]
                .as_array()
                .unwrap()
                .iter()
                .map(|domain| domain.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };

        let replaced = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            json!({
                "sites": [{"listener": listener, "site": "a"}],
                "action": "replaceDomain",
                "from": " OLD.Example.COM. ",
                "to": "new.example.com",
            }),
        )));
        assert_eq!(replaced["changed"], 1);
        assert_eq!(
            domains("a"),
            vec![
                "new.example.com".to_owned(),
                "sub.new.example.com".to_owned(),
                "other.com".to_owned()
            ]
        );

        let merged = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            json!({
                "sites": [{"listener": listener, "site": "b"}],
                "action": "replaceDomain",
                "from": "old.test",
                "to": "new.test",
            }),
        )));
        assert_eq!(merged["changed"], 1);
        assert_eq!(domains("b"), vec!["a.new.test".to_owned()]);

        assert_eq!(
            status(json!({
                "sites": [{"listener": listener, "site": "a"}],
                "action": "replaceDomain",
                "from": "*.example.com",
                "to": "new.example.com",
            })),
            400
        );
        assert_eq!(
            status(json!({
                "sites": [{"listener": listener, "site": "a"}],
                "action": "replaceDomain",
                "from": "old.example.com",
                "to": "bad host",
            })),
            400
        );
    }

    #[test]
    fn batch_site_refs_are_deduped_and_limited() {
        let module = setup();
        let created = create_listener(
            &module,
            "web",
            80,
            json!([{"key": "a", "name": "a", "enable": false, "domains": ["a.example.com"],
                    "targets": ["http://127.0.0.1:8080"]}]),
        );
        let listener = created["key"].as_str().unwrap().to_owned();
        let many: Vec<Value> = (0..501)
            .map(|index| json!({"listener": listener, "site": format!("site-{index}")}))
            .collect();
        assert_eq!(
            module
                .handle(&request(
                    "POST",
                    "/api/webservice/sites/batch",
                    json!({"sites": many, "action": "disable"}),
                ))
                .unwrap()
                .status,
            400
        );

        let result = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            json!({
                "sites": [
                    {"listener": listener, "site": "a"},
                    {"listener": listener, "site": "a"},
                ],
                "action": "enable",
            }),
        )));
        assert_eq!(result["changed"], 1);
        assert_eq!(result["unchanged"], 0);
        let view = listeners_view(&module);
        assert_eq!(find_listener(&view, &listener)["sites"][0]["enable"], true);
    }

    #[test]
    fn batch_site_missing_ref_returns_404_without_change() {
        let module = setup();
        let created = create_listener(
            &module,
            "web",
            80,
            json!([
                {"key": "a", "name": "a", "enable": true, "domains": ["a.example.com"],
                 "targets": ["http://127.0.0.1:8080"]},
                {"key": "b", "name": "b", "enable": true, "domains": ["b.example.com"],
                 "targets": ["http://127.0.0.1:8081"]},
            ]),
        );
        let listener_key = created["key"].as_str().unwrap().to_owned();
        let status = |sites: Value| {
            module
                .handle(&request(
                    "POST",
                    "/api/webservice/sites/batch",
                    json!({"sites": sites, "action": "disable"}),
                ))
                .unwrap()
                .status
        };
        let enabled = |key: &str| {
            let view = listeners_view(&module);
            let listener = find_listener(&view, &listener_key);
            listener["sites"]
                .as_array()
                .unwrap()
                .iter()
                .find(|site| site["key"].as_str().unwrap() == key)
                .unwrap()["enable"]
                .as_bool()
                .unwrap()
        };

        assert_eq!(status(json!([{"listener": "missing", "site": "a"}])), 404);
        assert!(enabled("a"));
        assert_eq!(
            status(json!([{"listener": listener_key, "site": "nope"}])),
            404
        );
        assert!(enabled("a"));
        assert_eq!(
            status(json!([
                {"listener": listener_key, "site": "a"},
                {"listener": listener_key, "site": "nope"},
            ])),
            404
        );
        assert!(enabled("a"));
    }

    #[test]
    fn batch_site_set_options_validation() {
        let module = setup();
        let created = create_listener(
            &module,
            "web",
            80,
            json!([{"key": "a", "name": "a", "domains": ["a.example.com"],
                    "targets": ["http://127.0.0.1:8080"]}]),
        );
        let listener = created["key"].as_str().unwrap().to_owned();
        let status = |body: Value| {
            module
                .handle(&request("POST", "/api/webservice/sites/batch", body))
                .unwrap()
                .status
        };
        let body = |options: Value| {
            json!({
                "sites": [{"listener": listener.clone(), "site": "a"}],
                "action": "set",
                "options": options,
            })
        };
        let site = || {
            let view = listeners_view(&module);
            find_listener(&view, &listener)["sites"][0].clone()
        };

        let result = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            body(json!({"compress": true, "waf": " w1 "})),
        )));
        assert_eq!(result["changed"], 1);
        assert_eq!(site()["waf"].as_str().unwrap(), "w1");
        assert!(site()["compress"].as_bool().unwrap());

        let again = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            body(json!({"compress": true, "waf": "w1"})),
        )));
        assert_eq!(again["unchanged"], 1);
        assert_eq!(again["changed"], 0);

        let before = site();
        let long_waf = "w".repeat(65);
        assert_eq!(status(body(json!({}))), 400);
        assert_eq!(
            status(json!({
                "sites": [{"listener": listener, "site": "a"}],
                "action": "set",
            })),
            400
        );
        assert_eq!(
            status(body(json!({"cors": true, "targets": ["http://evil:1"]}))),
            400
        );
        assert_eq!(
            status(json!({
                "sites": [{"listener": listener, "site": "a"}],
                "action": "set",
                "options": {"cors": true},
                "bogus": 1,
            })),
            400
        );
        assert_eq!(status(body(json!({"waf": long_waf}))), 400);
        assert_eq!(
            status(body(json!({
                "errorPage": {"style": "blueprint", "page": "", "bogus": 1},
            }))),
            400
        );
        assert_eq!(status(body(json!({"compress": "yes"}))), 400);
        assert_eq!(site(), before);
    }

    #[test]
    fn batch_site_set_checks_waf_reference() {
        let module = setup_with_waf(&["w1"]);
        let created = create_listener(
            &module,
            "web",
            80,
            json!([{"key": "a", "name": "a", "domains": ["a.example.com"],
                    "targets": ["http://127.0.0.1:8080"]}]),
        );
        let listener = created["key"].as_str().unwrap().to_owned();
        let body = |options: Value| {
            json!({
                "sites": [{"listener": listener.clone(), "site": "a"}],
                "action": "set",
                "options": options,
            })
        };
        let site_waf = || {
            let view = listeners_view(&module);
            find_listener(&view, &listener)["sites"][0]["waf"]
                .as_str()
                .unwrap()
                .to_owned()
        };

        let rejected = module
            .handle(&request(
                "POST",
                "/api/webservice/sites/batch",
                body(json!({"waf": "typo"})),
            ))
            .unwrap();
        assert_eq!(rejected.status, 400);
        assert_eq!(json_body(Some(rejected))["error"], "引用的 WAF 实例不存在");
        assert_eq!(site_waf(), "");

        let accepted = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            body(json!({"waf": " w1 "})),
        )));
        assert_eq!(accepted["changed"], 1);
        assert_eq!(site_waf(), "w1");

        let cleared = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            body(json!({"waf": "   "})),
        )));
        assert_eq!(cleared["changed"], 1);
        assert_eq!(site_waf(), "");
    }

    #[test]
    fn listener_rejects_invalid_header_lines() {
        let module = setup();
        let status = |headers: Value| {
            module
                .handle(&request(
                    "POST",
                    "/api/webservice/listeners",
                    json!({
                        "name": "web",
                        "port": 80,
                        "sites": [{
                            "name": "a",
                            "domains": ["a.example.com"],
                            "targets": ["http://127.0.0.1:8080"],
                            "responseHeaders": headers,
                        }],
                    }),
                ))
                .unwrap()
                .status
        };

        assert_eq!(status(json!(["Bad Name: x"])), 400);
        assert!(listeners_view(&module).as_array().unwrap().is_empty());
        assert_eq!(status(json!(["X-Custom: yes"])), 200);
        assert_eq!(listeners_view(&module).as_array().unwrap().len(), 1);
    }

    #[test]
    fn batch_site_set_error_page_options() {
        let module = setup();
        let created = create_listener(
            &module,
            "web",
            80,
            json!([
                {"key": "a", "name": "a", "domains": ["a.example.com"], "type": "redirect",
                 "redirectTo": "https://x.example.com", "errorPage": {"intercept": true, "codes": "404"}},
                {"key": "close", "name": "close", "type": "close", "domains": ["close.example.com"]},
            ]),
        );
        let listener_key = created["key"].as_str().unwrap().to_owned();
        let refs = json!([
            {"listener": listener_key, "site": "a"},
            {"listener": listener_key, "site": "default"},
            {"listener": listener_key, "site": "close"},
        ]);
        let status = |body: Value| {
            module
                .handle(&request("POST", "/api/webservice/sites/batch", body))
                .unwrap()
                .status
        };
        let set = |style: &str, page: &str| {
            json!({
                "sites": refs.clone(),
                "action": "set",
                "options": {"errorPage": {"style": style, "page": page}},
            })
        };

        let response = module
            .handle(&request(
                "POST",
                "/api/webservice/sites/batch",
                set(" blueprint ", ""),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(json_body(Some(response))["changed"], 2);
        let (a_style, default_style, close_style, intercept, codes) = {
            let state = Module::lock(&module.state);
            let listener = &state.cfg.listeners[0];
            let site = listener.sites.iter().find(|site| site.key == "a").unwrap();
            let close = listener
                .sites
                .iter()
                .find(|site| site.key == "close")
                .unwrap();
            (
                site.error_page.style.clone(),
                listener.default.error_page.style.clone(),
                close.error_page.style.clone(),
                site.error_page.intercept,
                site.error_page.codes.clone(),
            )
        };
        assert_eq!(a_style, "blueprint");
        assert_eq!(default_style, "blueprint");
        assert_eq!(close_style, "");
        assert!(intercept);
        assert_eq!(codes, "404");

        let again = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            set("blueprint", ""),
        )));
        assert_eq!(again["unchanged"], 3);
        assert_eq!(again["changed"], 0);

        assert_eq!(status(set("custom", "none")), 400);
        assert_eq!(status(set("nope", "")), 400);
        let a_style = Module::lock(&module.state).cfg.listeners[0]
            .sites
            .iter()
            .find(|site| site.key == "a")
            .unwrap()
            .error_page
            .style
            .clone();
        assert_eq!(a_style, "blueprint");
    }

    #[test]
    fn batch_site_move_basic_and_same_listener_unchanged() {
        let module = setup();
        let source = create_listener(
            &module,
            "source",
            80,
            json!([{"key": "a", "name": "a", "domains": ["a.example.com"],
                    "targets": ["http://127.0.0.1:8080"]}]),
        );
        let target = create_listener(
            &module,
            "target",
            81,
            json!([{"key": "b", "name": "b", "domains": ["b.example.com"],
                    "targets": ["http://127.0.0.1:8081"]}]),
        );
        let source_key = source["key"].as_str().unwrap().to_owned();
        let target_key = target["key"].as_str().unwrap().to_owned();
        let site_key = source["sites"][0]["key"].as_str().unwrap().to_owned();
        let body = json!({
            "sites": [{"listener": source_key, "site": site_key}],
            "action": "move",
            "move": {"listener": target_key}
        });

        let result = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            body.clone(),
        )));
        assert_eq!(result["changed"], 1);
        assert_eq!(result["unchanged"], 0);
        assert_eq!(result["moved"][0]["from"]["listener"], source_key);
        assert_eq!(result["moved"][0]["from"]["site"], site_key);
        assert_eq!(result["moved"][0]["to"]["listener"], target_key);
        assert_eq!(result["moved"][0]["to"]["site"], site_key);

        let view = listeners_view(&module);
        assert!(find_listener(&view, &source_key)["sites"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(
            site_keys(find_listener(&view, &target_key)),
            vec!["b", site_key.as_str()]
        );

        let again = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            json!({
                "sites": [{"listener": target_key.clone(), "site": site_key}],
                "action": "move",
                "move": {"listener": target_key}
            }),
        )));
        assert_eq!(again["changed"], 0);
        assert_eq!(again["unchanged"], 1);
        assert_eq!(again["moved"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn batch_site_move_group_and_anchor_positions() {
        let module = setup();
        let target = create_listener(
            &module,
            "target",
            90,
            json!([
                {"key": "g1", "name": "g1", "group": "G", "domains": ["g1.example.com"],
                 "targets": ["http://127.0.0.1:8080"]},
                {"key": "u1", "name": "u1", "domains": ["u1.example.com"],
                 "targets": ["http://127.0.0.1:8081"]},
                {"key": "g2", "name": "g2", "group": "G", "domains": ["g2.example.com"],
                 "targets": ["http://127.0.0.1:8082"]},
            ]),
        );
        let target_key = target["key"].as_str().unwrap().to_owned();
        let sources = [
            ("m1", "m1.example.com", 91),
            ("m2", "m2.example.com", 92),
            ("m3", "m3.example.com", 93),
        ];
        let mut source_keys = Vec::new();
        for (key, domain, port) in sources {
            let source = create_listener(
                &module,
                key,
                port,
                json!([{"key": key, "name": key, "domains": [domain],
                        "targets": ["http://127.0.0.1:8080"]}]),
            );
            source_keys.push(source["key"].as_str().unwrap().to_owned());
        }
        let move_one = |index: usize, mut extra: Value| {
            extra["listener"] = json!(target_key.clone());
            json_body(module.handle(&request(
                "POST",
                "/api/webservice/sites/batch",
                json!({
                    "sites": [{"listener": source_keys[index], "site": sources[index].0}],
                    "action": "move",
                    "move": extra
                }),
            )))
        };

        assert_eq!(move_one(0, json!({"group": "H"}))["changed"], 1);
        assert_eq!(
            move_one(1, json!({"before": "u1", "group": "IGNORED"}))["changed"],
            1
        );
        assert_eq!(move_one(2, json!({"after": "g1"}))["changed"], 1);

        let view = listeners_view(&module);
        let target = find_listener(&view, &target_key);
        assert_eq!(site_keys(target), vec!["g1", "m3", "m1", "m2", "u1", "g2"]);
        assert_eq!(find_site(target, "m1")["group"], "H");
        assert_eq!(find_site(target, "m2")["group"], "");
        assert_eq!(find_site(target, "m3")["group"], "G");
    }

    #[test]
    fn batch_site_move_key_conflict_gets_new_key() {
        let module = setup();
        let source = create_listener(
            &module,
            "source",
            100,
            json!([{"key": "dup", "name": "source", "domains": ["s.example.com"],
                    "targets": ["http://127.0.0.1:8080"]}]),
        );
        let target = create_listener(
            &module,
            "target",
            101,
            json!([{"key": "dup", "name": "target", "domains": ["t.example.com"],
                    "targets": ["http://127.0.0.1:8081"]}]),
        );
        let result = json_body(module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            json!({
                "sites": [{"listener": source["key"], "site": "dup"}],
                "action": "move",
                "move": {"listener": target["key"]}
            }),
        )));
        let moved_key = result["moved"][0]["to"]["site"].as_str().unwrap();
        assert_ne!(moved_key, "dup");
        assert_ne!(moved_key, "default");
        assert!(!moved_key.is_empty());

        let view = listeners_view(&module);
        let target = find_listener(&view, target["key"].as_str().unwrap());
        let keys = site_keys(target);
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&"dup"));
        assert!(keys.contains(&moved_key));
        assert_eq!(find_site(target, "dup")["name"], "target");
    }

    #[test]
    fn batch_site_move_rejects_domain_conflict_without_changes() {
        let module = setup();
        let source = create_listener(
            &module,
            "source",
            110,
            json!([{"key": "a", "name": "a", "domains": ["same.example.com"],
                    "targets": ["http://127.0.0.1:8080"]}]),
        );
        let target = create_listener(
            &module,
            "target",
            111,
            json!([{"key": "b", "name": "b", "domains": ["same.example.com"],
                    "targets": ["http://127.0.0.1:8081"]}]),
        );
        let response = module.handle(&request(
            "POST",
            "/api/webservice/sites/batch",
            json!({
                "sites": [{"listener": source["key"], "site": "a"}],
                "action": "move",
                "move": {"listener": target["key"]}
            }),
        ));
        assert_eq!(response.unwrap().status, 400);
        let view = listeners_view(&module);
        assert_eq!(
            site_keys(find_listener(&view, source["key"].as_str().unwrap())),
            vec!["a"]
        );
        assert_eq!(
            site_keys(find_listener(&view, target["key"].as_str().unwrap())),
            vec!["b"]
        );
    }

    #[test]
    fn batch_site_move_rejects_invalid_targets() {
        let module = setup();
        let source = create_listener(
            &module,
            "source",
            120,
            json!([{"key": "a", "name": "a", "domains": ["a.example.com"],
                    "targets": ["http://127.0.0.1:8080"]}]),
        );
        let target = create_listener(
            &module,
            "target",
            121,
            json!([{"key": "b", "name": "b", "domains": ["b.example.com"],
                    "targets": ["http://127.0.0.1:8081"]}]),
        );
        let source_key = source["key"].as_str().unwrap().to_owned();
        let target_key = target["key"].as_str().unwrap().to_owned();
        let status = |body: Value| {
            module
                .handle(&request("POST", "/api/webservice/sites/batch", body))
                .unwrap()
                .status
        };
        let base = json!({"sites": [{"listener": source_key, "site": "a"}], "action": "move"});

        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove("move");
        assert_eq!(status(missing), 400);
        assert_eq!(
            status(json!({
                "sites": [{"listener": source_key, "site": "a"}], "action": "move",
                "move": {"listener": target_key, "before": "b", "after": "b"}
            })),
            400
        );
        assert_eq!(
            status(json!({
                "sites": [{"listener": source_key, "site": "a"}], "action": "move",
                "move": {"listener": target_key, "group": "x".repeat(65)}
            })),
            400
        );
        assert_eq!(
            status(json!({
                "sites": [{"listener": source_key, "site": "a"}], "action": "move",
                "move": {"listener": "missing"}
            })),
            404
        );
        assert_eq!(
            status(json!({
                "sites": [{"listener": source_key, "site": "default"}], "action": "move",
                "move": {"listener": target_key}
            })),
            400
        );
        assert_eq!(
            status(json!({
                "sites": [{"listener": source_key, "site": "a"}], "action": "move",
                "move": {"listener": target_key, "before": "missing"}
            })),
            400
        );
        assert_eq!(
            status(json!({
                "sites": [{"listener": "missing", "site": "a"}], "action": "move",
                "move": {"listener": target_key}
            })),
            404
        );
    }

    #[test]
    fn stats_metrics_and_topology_views() {
        let mut module = setup();
        module.handle(&request(
            "POST",
            "/api/webservice/listeners",
            json!({"name": "web", "enable": true, "port": 80, "sites": [{
                "name": "app", "enable": true, "domains": ["a.example.com"],
                "targets": ["http://127.0.0.1:8080"]
            }]}),
        ));
        // 测试不占用特权端口：端口 0 由内核分配，绑定/停止走真实数据面。
        module.state.lock().unwrap().cfg.listeners[0].port = 0;
        module.start(&Runtime::new()).unwrap();
        assert!(module
            .listener_addr(&module.state.lock().unwrap().cfg.listeners[0].key)
            .is_some());
        let (listener_key, site_key) = {
            let state = module.state.lock().unwrap();
            (
                state.cfg.listeners[0].key.clone(),
                state.cfg.listeners[0].sites[0].key.clone(),
            )
        };
        let stats = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/stats",
            &format!("listener={listener_key}&site={site_key}"),
            json!({}),
        )));
        assert!(stats["upstreams"].as_array().is_some());
        let metrics = module
            .handle(&Request::new("GET", "/api/webservice/metrics"))
            .unwrap();
        let body = String::from_utf8_lossy(&metrics.body);
        assert!(body.contains("# TYPE gately_site_requests_total counter"));
        assert!(body.contains("gately_site_requests_total{listener="));
        let topology = json_body(module.handle(&Request::new("GET", "/api/webservice/topology")));
        assert_eq!(topology["listeners"].as_array().unwrap().len(), 1);
        module.stop().unwrap();
    }

    #[test]
    fn topology_counts_and_nodes_match_go() {
        let module = setup();
        let now = runtime::now_ns() / 1_000_000_000;
        let minute = runtime::now_minute();
        {
            let mut state = Module::lock(&module.state);
            state.started = true;
            state.cfg.settings.enable = true;

            let mut app = Site {
                key: "app".into(),
                name: "App".into(),
                enable: true,
                group: "web".into(),
                type_: config::TYPE_PROXY.into(),
                targets: vec!["http://10.0.0.1:80".into()],
                locations: vec![config::Location {
                    prefix: "/api".into(),
                    targets: vec!["http://10.0.0.2:80".into()],
                    ..config::Location::default()
                }],
                user_routes: vec![config::UserRoute {
                    users: vec!["alice".into(), "bob".into()],
                    targets: vec!["http://10.0.0.3:80".into()],
                }],
                basic_auth: true,
                waf: "captcha".into(),
                rate_limit: config::RateLimit {
                    enable: true,
                    ..config::RateLimit::default()
                },
                access_log: true,
                ..Site::default()
            };
            app.fill_defaults();

            let mut text = Site {
                key: "text".into(),
                name: "Text".into(),
                enable: false,
                type_: config::TYPE_TEXT.into(),
                status_code: 418,
                basic_auth: true,
                waf: "captcha".into(),
                ip_deny_list: vec!["192.0.2.9".into()],
                country_mode: "allow".into(),
                countries: vec!["CN".into()],
                deny_close: true,
                rate_limit: config::RateLimit {
                    enable: true,
                    ..config::RateLimit::default()
                },
                locations: vec![config::Location {
                    prefix: "/ignored".into(),
                    targets: vec!["http://10.0.0.9:80".into()],
                    ..config::Location::default()
                }],
                ..Site::default()
            };
            text.fill_defaults();

            let mut fallback = Site {
                key: "fallback".into(),
                name: "Fallback".into(),
                enable: true,
                type_: config::TYPE_TEXT.into(),
                status_code: 404,
                ..Site::default()
            };
            fallback.fill_defaults();

            state.cfg.listeners = vec![
                Listener {
                    key: "l1".into(),
                    name: "web".into(),
                    enable: true,
                    network: "tcp".into(),
                    port: 8080,
                    sites: vec![app, text],
                    default: Site::default(),
                    ..Listener::default()
                },
                Listener {
                    key: "l2".into(),
                    name: "fallback".into(),
                    enable: true,
                    network: "tcp".into(),
                    port: 8081,
                    default: fallback,
                    ..Listener::default()
                },
            ];

            let app_stats = Arc::new(TrafficStats::default());
            for (ip, status) in [
                ("192.0.2.1", 200),
                ("192.0.2.1", 404),
                ("192.0.2.2", 500),
                ("192.0.2.3", 200),
            ] {
                app_stats.record_request(ip, status, 0, 10, None, minute);
            }
            app_stats.record_error();
            for _ in 0..3 {
                app_stats.begin_active();
            }
            app_stats.block("ip");
            app_stats.block("waf");
            state.site_traffic.insert("l1/app".into(), app_stats);

            let fallback_stats = Arc::new(TrafficStats::default());
            fallback_stats.record_request("192.0.2.4", 404, 0, 5, None, minute);
            fallback_stats.begin_active();
            state
                .site_traffic
                .insert("l2/default".into(), fallback_stats);

            let base = Arc::new(UpstreamPool::new(&["http://10.0.0.1:80".into()], "").unwrap());
            base.pick(None, now);
            base.record_bytes(0, 10);
            let location = Arc::new(
                UpstreamPool::new(&["http://10.0.0.2:80".into()], "")
                    .unwrap()
                    .with_scope("location", "/api"),
            );
            location.pick(None, now);
            location.record_bytes(0, 20);
            location.set_down(0, true, now);
            let user = Arc::new(
                UpstreamPool::new(&["http://10.0.0.3:80".into()], "")
                    .unwrap()
                    .with_scope("user", "alice,bob"),
            );
            user.pick(None, now);
            user.record_bytes(0, 30);
            state.pools.insert(pool_key("l1", "app", None, None), base);
            state
                .pools
                .insert(pool_key("l1", "app", None, Some("/api")), location);
            state
                .pools
                .insert(pool_key("l1", "app", Some(0), None), user);

            let actions = Arc::new(runtime::ListenerActions::default());
            for _ in 0..4 {
                actions.record_not_found("192.0.2.254".parse().unwrap(), 0);
            }
            state.actions.insert("l1".into(), actions);
        }

        let view = json_body(module.handle(&Request::new("GET", "/api/webservice/topology")));
        assert_eq!(view["enabled"].as_bool(), Some(true));
        assert_eq!(view["window"].as_u64(), Some(10));
        assert!(view["time"].as_i64().unwrap() > 0);
        assert_eq!(view["requests"].as_u64(), Some(9));
        assert_eq!(view["active"].as_u64(), Some(4));
        assert_eq!(view["ips"].as_array().unwrap().len(), 0);
        assert_eq!(view["ipTotal"].as_u64(), Some(0));
        assert!(view["focus"].is_null());

        let listeners = view["listeners"].as_array().unwrap();
        assert_eq!(listeners.len(), 2);
        let listener = &listeners[0];
        assert_eq!(listener["id"].as_str(), Some("l:l1"));
        assert_eq!(listener["network"].as_str(), Some("tcp"));
        assert_eq!(listener["running"].as_bool(), Some(true));
        assert_eq!(listener["requests"].as_u64(), Some(8));
        assert_eq!(listener["active"].as_u64(), Some(3));
        assert!(listener["error"].is_null());
        assert!(listener["httpPort"].is_null());
        assert!(listener["httpPortMode"].is_null());

        let fallback_listener = &listeners[1];
        assert_eq!(fallback_listener["id"].as_str(), Some("l:l2"));
        assert_eq!(fallback_listener["requests"].as_u64(), Some(1));
        assert_eq!(fallback_listener["active"].as_u64(), Some(1));
        assert_eq!(fallback_listener["actions"].as_array().unwrap().len(), 0);

        let actions = listener["actions"].as_array().unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0]["id"].as_str(), Some("a:l1/notfound"));
        assert_eq!(actions[0]["kind"].as_str(), Some("notFound"));
        assert_eq!(actions[0]["requests"].as_u64(), Some(4));

        let sites = listener["sites"].as_array().unwrap();
        assert_eq!(sites.len(), 2);
        let app = &sites[0];
        assert_eq!(app["id"].as_str(), Some("s:l1/app"));
        assert_eq!(app["group"].as_str(), Some("web"));
        assert_eq!(app["running"].as_bool(), Some(true));
        assert_eq!(app["requests"].as_u64(), Some(4));
        assert_eq!(app["active"].as_u64(), Some(3));
        assert_eq!(app["errors"].as_u64(), Some(1));
        assert_eq!(app["status"]["2xx"].as_u64(), Some(2));
        assert_eq!(app["status"]["3xx"].as_u64(), Some(0));
        assert_eq!(app["status"]["4xx"].as_u64(), Some(1));
        assert_eq!(app["status"]["5xx"].as_u64(), Some(1));
        assert_eq!(app["blocked"]["ban"].as_u64(), Some(0));
        assert_eq!(app["blocked"]["ip"].as_u64(), Some(1));
        assert_eq!(app["blocked"]["waf"].as_u64(), Some(1));
        assert_eq!(app["accessLog"].as_bool(), Some(true));
        assert_eq!(app["guards"], json!(["auth", "waf", "rateLimit"]));

        let upstreams = app["upstreams"].as_array().unwrap();
        assert_eq!(upstreams.len(), 3);
        assert_eq!(upstreams[0]["id"].as_str(), Some("u:l1/app/0"));
        assert_eq!(upstreams[0]["url"].as_str(), Some("http://10.0.0.1:80"));
        assert!(upstreams[0]["scope"].is_null());
        assert!(upstreams[0]["match"].is_null());
        assert_eq!(upstreams[0]["healthy"].as_bool(), Some(true));
        assert_eq!(upstreams[0]["conns"].as_i64(), Some(1));
        assert_eq!(upstreams[0]["requests"].as_i64(), Some(1));
        assert_eq!(upstreams[0]["bytes"].as_i64(), Some(10));
        assert_eq!(upstreams[1]["id"].as_str(), Some("u:l1/app/1"));
        assert_eq!(upstreams[1]["scope"].as_str(), Some("location"));
        assert_eq!(upstreams[1]["match"].as_str(), Some("/api"));
        assert_eq!(upstreams[1]["healthy"].as_bool(), Some(false));
        assert_eq!(upstreams[2]["id"].as_str(), Some("u:l1/app/2"));
        assert_eq!(upstreams[2]["scope"].as_str(), Some("user"));
        assert_eq!(upstreams[2]["match"].as_str(), Some("alice,bob"));

        let text = &sites[1];
        assert_eq!(text["id"].as_str(), Some("s:l1/text"));
        assert_eq!(text["target"].as_str(), Some("418"));
        assert_eq!(text["running"].as_bool(), Some(false));
        assert_eq!(text["requests"].as_u64(), Some(0));
        assert_eq!(text["upstreams"].as_array().unwrap().len(), 0);
        let guards = text["guards"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            guards,
            vec!["auth", "waf", "ip", "country", "rateLimit", "denyClose"]
        );

        let fallback_sites = fallback_listener["sites"].as_array().unwrap();
        assert_eq!(fallback_sites.len(), 1);
        let fallback = &fallback_sites[0];
        assert_eq!(fallback["id"].as_str(), Some("s:l2/default"));
        assert_eq!(fallback["key"].as_str(), Some("default"));
        assert_eq!(fallback["default"].as_bool(), Some(true));
        assert_eq!(fallback["target"].as_str(), Some("404"));
        assert_eq!(fallback["requests"].as_u64(), Some(1));
        assert_eq!(fallback["active"].as_u64(), Some(1));
        assert_eq!(fallback["upstreams"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn topology_query_validation_and_focus() {
        let module = setup();
        for query in ["window=0", "window=61", "window=abc", "ip=not-an-ip"] {
            let response = module
                .handle(&query_request(
                    "GET",
                    "/api/webservice/topology",
                    query,
                    json!({}),
                ))
                .unwrap();
            assert_eq!(response.status, 400);
            let body: Value = serde_json::from_slice(&response.body).unwrap();
            assert!(body["error"].as_str().is_some());
        }
        let view = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/topology",
            "focus=s%3Al1%2Fapp&window=1&ip=192.0.2.1",
            json!({}),
        )));
        assert_eq!(view["window"].as_u64(), Some(1));
        assert_eq!(view["focus"].as_str(), Some("s:l1/app"));
        assert_eq!(view["listeners"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn topology_rate_series_and_recent_ips_match_go() {
        let module = setup();
        let now = runtime::now_ns() / 1_000_000_000 - 1;
        let visitor: IpAddr = "192.0.2.1".parse().unwrap();
        let action_ip: IpAddr = "192.0.2.2".parse().unwrap();
        let stats = Arc::new(TrafficStats::default());
        let active_id: u64;
        {
            let mut state = Module::lock(&module.state);
            state.started = true;
            state.cfg.settings.enable = true;
            let mut app = Site {
                key: "app".into(),
                name: "App".into(),
                enable: true,
                type_: config::TYPE_PROXY.into(),
                targets: vec!["http://10.0.0.1:80".into()],
                ..Site::default()
            };
            app.fill_defaults();
            state.cfg.listeners = vec![Listener {
                key: "l1".into(),
                name: "web".into(),
                enable: true,
                sites: vec![app],
                ..Listener::default()
            }];

            stats.note_request(visitor, now, 0);
            stats.note_down(now, 100);
            stats.record_request(
                &visitor.to_string(),
                200,
                0,
                100,
                None,
                runtime::now_minute(),
            );
            active_id = stats.begin_request(visitor, now);
            stats.set_active_upstream(active_id, "u:l1/app/0".into());
            state
                .site_traffic
                .insert("l1/app".into(), Arc::clone(&stats));

            let pool = Arc::new(UpstreamPool::new(&["http://10.0.0.1:80".into()], "").unwrap());
            pool.note_use(0, Some(visitor), now);
            pool.record_rate(0, now, 50, 10);
            state.pools.insert(pool_key("l1", "app", None, None), pool);

            let actions = Arc::new(runtime::ListenerActions::default());
            actions.record_not_found(action_ip, now);
            state.actions.insert("l1".into(), actions);
        }

        let view = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/topology",
            "focus=l%3Al1&window=1",
            json!({}),
        )));
        let site = &view["listeners"][0]["sites"][0];
        assert_eq!(site["rate"]["qps"].as_f64(), Some(1.0));
        assert_eq!(site["rate"]["bps"].as_f64(), Some(100.0));
        assert_eq!(site["rate"]["upBps"].as_f64(), Some(0.0));
        assert!((site["rate"]["qps60"].as_f64().unwrap() - 1.0 / 60.0).abs() < 1e-9);

        let upstream = &site["upstreams"][0];
        assert_eq!(upstream["rate"]["qps"].as_f64(), Some(1.0));
        assert_eq!(upstream["rate"]["bps"].as_f64(), Some(50.0));
        assert_eq!(upstream["rate"]["upBps"].as_f64(), Some(10.0));

        let action = &view["listeners"][0]["actions"][0];
        assert_eq!(action["rate"]["qps"].as_f64(), Some(1.0));
        assert_eq!(view["listeners"][0]["rate"]["qps"].as_f64(), Some(2.0));
        assert_eq!(view["listeners"][0]["rate"]["bps"].as_f64(), Some(100.0));
        assert_eq!(view["rate"]["qps"].as_f64(), Some(2.0));
        assert!((view["rate"]["qps60"].as_f64().unwrap() - 2.0 / 60.0).abs() < 1e-9);

        let series = view["series"].as_array().unwrap();
        assert_eq!(series.len(), 60);
        assert_eq!(series[0]["t"].as_i64(), Some(now - 59));
        assert_eq!(series[59]["t"].as_i64(), Some(now));
        assert_eq!(series[58]["requests"].as_i64(), Some(0));
        assert_eq!(series[59]["requests"].as_i64(), Some(2));
        assert_eq!(series[59]["bytes"].as_i64(), Some(100));

        let ips = view["ips"].as_array().unwrap();
        assert_eq!(view["ipTotal"].as_u64(), Some(2));
        assert!(!view["ipTruncated"].as_bool().unwrap());
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0]["ip"].as_str(), Some("192.0.2.1"));
        assert_eq!(ips[0]["nodes"], json!(["s:l1/app", "u:l1/app/0"]));
        assert_eq!(ips[0]["last"].as_i64(), Some(now));
        assert_eq!(ips[0]["active"].as_i64(), Some(1));
        assert_eq!(ips[0]["activeAt"], json!({"s:l1/app": 1, "u:l1/app/0": 1}));
        assert_eq!(ips[1]["ip"].as_str(), Some("192.0.2.2"));
        assert_eq!(ips[1]["nodes"], json!(["a:l1/notfound"]));
        assert_eq!(ips[1]["active"].as_i64(), Some(0));
        assert!(ips[1]["activeAt"].is_null());

        stats.end_request(active_id);
        let after = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/topology",
            "focus=l%3Al1&window=1",
            json!({}),
        )));
        let after_ips = after["ips"].as_array().unwrap();
        assert_eq!(after_ips[0]["active"].as_i64(), Some(0));
        assert!(after_ips[0]["activeAt"].is_null());
    }

    #[test]
    fn connections_api_lists_real_request_and_closes_it() {
        let module = setup();
        let stats = Arc::new(TrafficStats::default());
        let now = runtime::now_ns() / 1_000_000_000;
        let (id, _) = stats.begin_conn(
            runtime::ConnMeta {
                ip: "192.0.2.5".parse().unwrap(),
                port: 5555,
                method: "GET".into(),
                host: "app.test".into(),
                path: "/stream".into(),
                incoming: 4,
                ..runtime::ConnMeta::default()
            },
            now,
        );
        stats.note_conn_down(id, 7);
        {
            let mut state = Module::lock(&module.state);
            state.started = true;
            state.cfg.settings.enable = true;
            state.cfg.listeners = vec![Listener {
                key: "l1".into(),
                name: "web".into(),
                enable: true,
                sites: vec![Site {
                    key: "app".into(),
                    name: "App".into(),
                    enable: true,
                    ..Site::default()
                }],
                ..Listener::default()
            }];
            state
                .site_traffic
                .insert("l1/app".into(), Arc::clone(&stats));
        }

        let view = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/connections",
            "listener=l1&site=app",
            json!({}),
        )));
        assert_eq!(
            (view["total"].as_u64(), view["matched"].as_u64()),
            (Some(1), Some(1))
        );
        let row = &view["active"][0];
        assert_eq!(row["id"].as_str(), Some(id.to_string().as_str()));
        assert_eq!(row["ip"].as_str(), Some("192.0.2.5"));
        assert_eq!(row["port"].as_u64(), Some(5555));
        assert_eq!(row["proto"].as_str(), Some("HTTP/1.1"));
        assert_eq!(row["method"].as_str(), Some("GET"));
        assert_eq!(row["host"].as_str(), Some("app.test"));
        assert_eq!(row["path"].as_str(), Some("/stream"));
        assert_eq!(
            (row["up"].as_i64(), row["down"].as_i64()),
            (Some(4), Some(7))
        );
        assert!(row["start"].as_str().is_some());
        assert!(row["end"].is_null());
        assert!(row["result"].is_null());
        assert!(row["websocket"].is_null());
        assert_eq!(view["history"].as_array().unwrap().len(), 0);

        let mut close = query_request(
            "POST",
            "/api/webservice/connections/close",
            "",
            json!({"listener":"l1","site":"app","id":id.to_string(),"banSeconds":0}),
        );
        close
            .headers
            .push((REMOTE_ADDR_HEADER.to_owned(), "198.51.100.10:1234".into()));
        let result = json_body(module.handle(&close));
        assert_eq!(result["closed"].as_u64(), Some(1));
        assert!(result["banKey"].is_null());
        let after = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/connections",
            "listener=l1&site=app",
            json!({}),
        )));
        assert_eq!(after["closed"].as_u64(), Some(1));
        stats.end_request(id);
        let after = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/connections",
            "listener=l1&site=app",
            json!({}),
        )));
        assert_eq!(after["history"][0]["result"].as_str(), Some("closed"));
        assert!(after["history"][0]["end"].as_str().is_some());
    }

    #[test]
    fn connections_close_validates_and_bans_across_sites() {
        let module = setup();
        let app = Arc::new(TrafficStats::default());
        let other = Arc::new(TrafficStats::default());
        let now = runtime::now_ns() / 1_000_000_000;
        let (target, _) = app.begin_conn(
            runtime::ConnMeta {
                ip: "192.0.2.5".parse().unwrap(),
                ..runtime::ConnMeta::default()
            },
            now,
        );
        let (loopback, _) = app.begin_conn(
            runtime::ConnMeta {
                ip: "127.0.0.1".parse().unwrap(),
                ..runtime::ConnMeta::default()
            },
            now,
        );
        let (remote, _) = other.begin_conn(
            runtime::ConnMeta {
                ip: "192.0.2.5".parse().unwrap(),
                ..runtime::ConnMeta::default()
            },
            now,
        );
        {
            let mut state = Module::lock(&module.state);
            state.started = true;
            state.cfg.settings.enable = true;
            state.cfg.listeners = vec![Listener {
                key: "l1".into(),
                name: "web".into(),
                enable: true,
                sites: vec![
                    Site {
                        key: "app".into(),
                        name: "App".into(),
                        enable: true,
                        ..Site::default()
                    },
                    Site {
                        key: "other".into(),
                        name: "Other".into(),
                        enable: true,
                        ..Site::default()
                    },
                ],
                ..Listener::default()
            }];
            state.site_traffic.insert("l1/app".into(), Arc::clone(&app));
            state
                .site_traffic
                .insert("l1/other".into(), Arc::clone(&other));
        }

        let close = |id: &str, seconds: i64, remote_ip: &str| {
            let mut request = query_request(
                "POST",
                "/api/webservice/connections/close",
                "",
                json!({
                    "listener": "l1",
                    "site": "app",
                    "id": id,
                    "banSeconds": seconds,
                }),
            );
            request
                .headers
                .push((REMOTE_ADDR_HEADER.to_owned(), format!("{remote_ip}:1234")));
            module.handle(&request).expect("响应为空")
        };
        assert_eq!(close("not-a-number", 0, "198.51.100.10").status, 400);
        assert_eq!(close(&target.to_string(), -2, "198.51.100.10").status, 400);
        assert_eq!(
            close(&(target + 1000).to_string(), 0, "198.51.100.10").status,
            404
        );
        assert_eq!(close(&target.to_string(), 60, "192.0.2.5").status, 400);
        assert_eq!(
            close(&loopback.to_string(), 60, "198.51.100.10").status,
            400
        );
        let response = close(&target.to_string(), 60, "198.51.100.10");
        assert_eq!(response.status, 200);
        let body = serde_json::from_slice::<Value>(&response.body).unwrap();
        assert_eq!(body["closed"].as_u64(), Some(2));
        assert_eq!(body["banKey"].as_str(), Some("192.0.2.5"));
        assert_eq!((target, remote), (1, 1));
        let state = Module::lock(&module.state);
        assert!(state.bans.iter().any(|item| {
            item["key"].as_str() == Some("192.0.2.5")
                && item["reason"].as_str() == Some("从实时连接封禁")
                && item["until"].as_str().is_some()
        }));
    }

    #[test]
    fn metrics_matches_go_prometheus_semantics() {
        let module = setup();
        {
            let mut state = Module::lock(&module.state);
            state.started = true;
            state.cfg.settings.enable = true;
            let mut alpha = Site {
                key: "s1".into(),
                name: "Alpha".into(),
                enable: true,
                ..Site::default()
            };
            alpha.fill_defaults();
            let mut zed = Site {
                key: "s2".into(),
                domains: vec!["z.example.com".into()],
                enable: true,
                ..Site::default()
            };
            zed.fill_defaults();
            state.cfg.listeners = vec![Listener {
                key: "l1".into(),
                name: "web".into(),
                enable: true,
                sites: vec![zed, alpha],
                ..Listener::default()
            }];
            let minute = runtime::now_minute();
            let stats = Arc::new(TrafficStats::default());
            stats.record_request("192.0.2.1", 200, 0, 10, Some(4.0), minute);
            stats.record_request("192.0.2.2", 404, 0, 20, Some(6.0), minute);
            stats.record_request("192.0.2.3", 500, 0, 30, Some(120000.0), minute);
            stats.record_error();
            stats.begin_active();
            stats.block("ban");
            stats.block("rateLimit");
            state.site_traffic.insert("l1/s1".into(), stats);
            let other = Arc::new(TrafficStats::default());
            other.record_request("192.0.2.4", 301, 0, 5, Some(7.0), minute);
            state.site_traffic.insert("l1/s2".into(), other);

            let pool = Arc::new(
                UpstreamPool::new(&["http://127.0.0.1:8080".into()], "round_robin").unwrap(),
            );
            state.pools.insert("l1/s1/".into(), pool);
            let location = Arc::new(
                UpstreamPool::new(&["http://127.0.0.1:8081".into()], "round_robin")
                    .unwrap()
                    .with_scope("location", "/api"),
            );
            state.pools.insert("l1/s1/l/api".into(), location);
            let user = Arc::new(
                UpstreamPool::new(&["http://127.0.0.1:8082".into()], "round_robin")
                    .unwrap()
                    .with_scope("user", "alice"),
            );
            state.pools.insert("l1/s1/u0/".into(), user);

            let actions = Arc::new(runtime::ListenerActions::default());
            actions.record_redirect("192.0.2.254".parse().unwrap(), 0);
            actions.record_not_found("192.0.2.254".parse().unwrap(), 0);
            actions.record_not_found("192.0.2.254".parse().unwrap(), 0);
            state.actions.insert("l1".into(), actions);
        }

        let response = module.handle_metrics();
        assert_eq!(response.status, 200);
        assert!(response
            .headers
            .iter()
            .any(|(name, value)| name == "content-type"
                && value == "text/plain; version=0.0.4; charset=utf-8"));
        let body = String::from_utf8(response.body).unwrap();
        let has_line = |line: &str| {
            assert!(
                body.lines().any(|item| item == line),
                "缺少指标行 {line:?}:\n{body}"
            );
        };
        let types: Vec<_> = body
            .lines()
            .filter_map(|line| line.strip_prefix("# TYPE "))
            .collect();
        assert_eq!(
            types,
            vec![
                "gately_site_requests_total counter",
                "gately_site_errors_total counter",
                "gately_site_active_requests gauge",
                "gately_site_response_bytes_total counter",
                "gately_site_responses_total counter",
                "gately_site_blocked_total counter",
                "gately_site_request_duration_seconds histogram",
                "gately_site_request_duration_seconds_sum gauge",
                "gately_site_request_duration_seconds_count gauge",
                "gately_upstream_up gauge",
                "gately_upstream_requests_total counter",
                "gately_upstream_response_bytes_total counter",
                "gately_listener_requests_total counter",
            ]
        );
        has_line("gately_site_requests_total{listener=\"web#l1\",site=\"Alpha\"} 3");
        has_line("gately_site_requests_total{listener=\"web#l1\",site=\"z.example.com\"} 1");
        has_line("gately_site_errors_total{listener=\"web#l1\",site=\"Alpha\"} 1");
        has_line("gately_site_active_requests{listener=\"web#l1\",site=\"Alpha\"} 1");
        has_line("gately_site_response_bytes_total{listener=\"web#l1\",site=\"Alpha\"} 60");
        has_line("gately_site_responses_total{class=\"2xx\",listener=\"web#l1\",site=\"Alpha\"} 1");
        has_line("gately_site_responses_total{class=\"3xx\",listener=\"web#l1\",site=\"Alpha\"} 0");
        has_line("gately_site_responses_total{class=\"4xx\",listener=\"web#l1\",site=\"Alpha\"} 1");
        has_line("gately_site_responses_total{class=\"5xx\",listener=\"web#l1\",site=\"Alpha\"} 1");
        has_line("gately_site_blocked_total{listener=\"web#l1\",reason=\"ban\",site=\"Alpha\"} 1");
        has_line("gately_site_blocked_total{listener=\"web#l1\",reason=\"ip\",site=\"Alpha\"} 0");
        has_line(
            "gately_site_blocked_total{listener=\"web#l1\",reason=\"country\",site=\"Alpha\"} 0",
        );
        has_line(
            "gately_site_blocked_total{listener=\"web#l1\",reason=\"rateLimit\",site=\"Alpha\"} 1",
        );
        has_line("gately_site_blocked_total{listener=\"web#l1\",reason=\"waf\",site=\"Alpha\"} 0");
        has_line(
            "gately_site_request_duration_seconds_bucket{le=\"0.005\",listener=\"web#l1\",site=\"Alpha\"} 1",
        );
        has_line(
            "gately_site_request_duration_seconds_bucket{le=\"0.01\",listener=\"web#l1\",site=\"Alpha\"} 2",
        );
        has_line(
            "gately_site_request_duration_seconds_bucket{le=\"60\",listener=\"web#l1\",site=\"Alpha\"} 2",
        );
        has_line(
            "gately_site_request_duration_seconds_bucket{le=\"+Inf\",listener=\"web#l1\",site=\"Alpha\"} 3",
        );
        has_line(
            "gately_site_request_duration_seconds_sum{listener=\"web#l1\",site=\"Alpha\"} 120.01",
        );
        has_line(
            "gately_site_request_duration_seconds_count{listener=\"web#l1\",site=\"Alpha\"} 3",
        );
        let alpha_buckets = body
            .lines()
            .filter(|line| {
                line.starts_with("gately_site_request_duration_seconds_bucket{")
                    && line.contains("site=\"Alpha\"")
            })
            .count();
        assert_eq!(alpha_buckets, 14);
        has_line(
            "gately_upstream_up{listener=\"web#l1\",site=\"Alpha\",upstream=\"http://127.0.0.1:8080\"} 1",
        );
        has_line(
            "gately_upstream_requests_total{listener=\"web#l1\",site=\"Alpha\",upstream=\"http://127.0.0.1:8080\"} 0",
        );
        has_line(
            "gately_upstream_response_bytes_total{listener=\"web#l1\",site=\"Alpha\",upstream=\"http://127.0.0.1:8080\"} 0",
        );
        has_line(
            "gately_upstream_up{listener=\"web#l1\",route=\"/api\",site=\"Alpha\",upstream=\"http://127.0.0.1:8081\"} 1",
        );
        has_line(
            "gately_upstream_up{listener=\"web#l1\",route=\"@alice\",site=\"Alpha\",upstream=\"http://127.0.0.1:8082\"} 1",
        );
        has_line("gately_listener_requests_total{action=\"https_redirect\",listener=\"web#l1\"} 1");
        has_line("gately_listener_requests_total{action=\"not_found\",listener=\"web#l1\"} 2");
    }

    #[test]
    fn metric_text_escaping_matches_go() {
        let mut labels = BTreeMap::new();
        labels.insert("name".to_owned(), "a\"b\\c\nd".to_owned());
        let body = write_metric_samples(&[MetricSample {
            name: "gately_test_total",
            family: "gately_test_total",
            help: "help text",
            metric_type: "counter",
            labels,
            value: 2.0,
        }]);
        assert_eq!(
            body,
            "# HELP gately_test_total help text\n# TYPE gately_test_total counter\ngately_test_total{name=\"a\\\"b\\\\c\\nd\"} 2\n"
        );
    }

    #[test]
    fn placeholders_are_explicit() {
        let module = setup();
        let response = module
            .handle(&request(
                "POST",
                "/api/webservice/panels/favicon",
                json!({}),
            ))
            .unwrap();
        assert_eq!(response.status, 501);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(value["placeholder"], true);
    }

    type TestLog = (
        &'static str,
        &'static str,
        &'static str,
        &'static [(&'static str, &'static str)],
    );

    fn push_test_logs(module: &Module, entries: &[TestLog]) {
        let logs = module
            .state
            .lock()
            .unwrap()
            .logs
            .as_ref()
            .expect("log buffer")
            .clone();
        for (level, source, message, fields) in entries {
            let mut map = HashMap::new();
            for (key, value) in fields.iter() {
                map.insert((*key).to_owned(), (*value).to_owned());
            }
            logs.push_fields(level, source, *message, map);
        }
    }

    fn log_seqs(value: &Value) -> Vec<u64> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["seq"].as_u64().unwrap())
            .collect()
    }

    fn seed_logs(module: &Module) {
        push_test_logs(
            module,
            &[
                (
                    "info",
                    "web",
                    "alpha",
                    &[
                        ("ip", "192.0.2.1"),
                        ("status", "200"),
                        ("site", "app"),
                        ("listener", "l1"),
                    ],
                ),
                (
                    "warn",
                    "guard",
                    "beta",
                    &[
                        ("ip", "192.0.2.2"),
                        ("status", "404"),
                        ("site", "app"),
                        ("listener", "l1"),
                    ],
                ),
                (
                    "error",
                    "web",
                    "gamma",
                    &[
                        ("ip", "198.51.100.8"),
                        ("status", "500"),
                        ("site", "admin"),
                        ("listener", "l2"),
                        ("deny", "ban"),
                        ("admin", "root"),
                    ],
                ),
                (
                    "info",
                    "web",
                    "delta",
                    &[
                        ("ip", "192.0.2.3"),
                        ("status", "200"),
                        ("site", "app"),
                        ("listener", "l1"),
                    ],
                ),
                (
                    "debug",
                    "web",
                    "epsilon",
                    &[
                        ("ip", "192.0.2.4"),
                        ("status", "404"),
                        ("site", "app"),
                        ("listener", "l1"),
                    ],
                ),
                (
                    "info",
                    "web",
                    "zeta",
                    &[
                        ("ip", "203.0.113.9"),
                        ("status", "200"),
                        ("site", "app"),
                        ("listener", "l1"),
                        ("deny", "ban"),
                    ],
                ),
            ],
        );
    }

    fn logs_query(module: &Module, query: &str) -> Vec<u64> {
        let response = module.handle(&query_request(
            "GET",
            "/api/webservice/logs",
            query,
            json!({}),
        ));
        log_seqs(&json_body(response))
    }

    #[test]
    fn logs_list_matches_go_range_and_order() {
        let module = setup();
        seed_logs(&module);
        assert_eq!(logs_query(&module, ""), vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(logs_query(&module, "since=2&before=5"), vec![3, 4]);
        assert_eq!(logs_query(&module, "limit=2"), vec![5, 6]);
        assert_eq!(logs_query(&module, "limit=0"), vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(logs_query(&module, "since=1&limit=2"), vec![5, 6]);
    }

    #[test]
    fn logs_list_filters_match_go() {
        let module = setup();
        seed_logs(&module);
        assert_eq!(logs_query(&module, "level=warn"), vec![2, 3]);
        assert_eq!(logs_query(&module, "level=error"), vec![3]);
        assert_eq!(logs_query(&module, "level=all"), vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(logs_query(&module, "source=WEB"), vec![1, 3, 4, 5, 6]);
        assert_eq!(logs_query(&module, "listener=l1"), vec![1, 2, 4, 5, 6]);
        assert_eq!(logs_query(&module, "status=4xx"), vec![2, 5]);
        assert_eq!(logs_query(&module, "status=500-599"), vec![3]);
        assert_eq!(logs_query(&module, "site=admin"), vec![3]);
        assert_eq!(logs_query(&module, "ip=192.0.2.0/24"), vec![1, 2, 4, 5]);
        assert_eq!(logs_query(&module, "ip=!192.0.2.2"), vec![1, 3, 4, 5, 6]);
        assert_eq!(logs_query(&module, "q=alpha"), vec![1]);
        assert_eq!(logs_query(&module, "q=alpha%20-delta"), vec![1]);
        assert_eq!(logs_query(&module, "exclude=beta"), vec![1, 3, 4, 5, 6]);
        assert_eq!(logs_query(&module, "host=app"), vec![1, 2, 4, 5, 6]);
        assert_eq!(logs_query(&module, "hideAdmin=1"), vec![1, 2, 4, 5, 6]);

        module.state.lock().unwrap().bans.push(json!({
            "key": "198.51.100.8", "permanent": true,
        }));
        assert_eq!(logs_query(&module, "hideBanned=1"), vec![1, 2, 4, 5]);

        let times = module
            .state
            .lock()
            .unwrap()
            .logs
            .as_ref()
            .unwrap()
            .lines(usize::MAX);
        let from = times.iter().map(|entry| entry.time).min().unwrap();
        let to = times.iter().map(|entry| entry.time).max().unwrap();
        assert_eq!(
            logs_query(&module, &format!("from={from}&to={to}")),
            vec![1, 2, 3, 4, 5, 6]
        );
    }

    #[test]
    fn logs_list_rejects_invalid_query_params() {
        let module = setup();
        seed_logs(&module);
        let reversed = format!("from={}&to={}", i64::MAX, i64::MIN);
        let cases = [
            ("since=x", "since 参数无效"),
            ("before=-1", "before 参数无效"),
            ("limit=abc", "limit 参数无效"),
            ("limit=-1", "limit 参数无效"),
            ("level=trace", "level 参数无效"),
            ("status=700", "状态码格式无效，可填写 404、4xx 或 500-599"),
            ("from=x", "from 参数无效"),
            ("to=2026-99-99T00:00:00Z", "to 参数无效"),
            (reversed.as_str(), "from 不能晚于 to"),
        ];
        for (query, message) in cases {
            let response = module
                .handle(&query_request(
                    "GET",
                    "/api/webservice/logs",
                    query,
                    json!({}),
                ))
                .unwrap();
            assert_eq!(response.status, 400, "query={query}");
            let body: Value = serde_json::from_slice(&response.body).unwrap();
            assert_eq!(body["error"].as_str(), Some(message), "query={query}");
        }
    }

    #[test]
    fn logs_export_validates_format_and_applies_filters() {
        let module = setup();
        push_test_logs(
            &module,
            &[
                ("info", "web", "alpha-export", &[]),
                ("warn", "guard", "beta-export", &[]),
            ],
        );
        let response = module
            .handle(&query_request(
                "GET",
                "/api/webservice/logs/export",
                "format=csv&level=warn",
                json!({}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let body = String::from_utf8_lossy(&response.body);
        assert!(body.contains("beta-export"));
        assert!(!body.contains("alpha-export"));

        let response = module
            .handle(&query_request(
                "GET",
                "/api/webservice/logs/export",
                "format=xml",
                json!({}),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(
            body["error"].as_str(),
            Some("format 参数无效，可选 jsonl 或 csv")
        );
    }

    #[test]
    fn summary_and_log_sources() {
        let module = setup();
        module.handle(&request(
            "POST",
            "/api/webservice/listeners",
            json!({"name": "web", "enable": true, "port": 8080}),
        ));
        let summary: String = gately_module::Summarizer::summary(&module);
        assert!(summary.contains("Web") || summary.contains("运行中"));
        let sources: Vec<String> = gately_module::LogSourcer::log_sources(&module);
        assert_eq!(sources, vec!["web".to_owned()]);
    }

    #[test]
    fn listener_log_label_matches_go() {
        let build = |key: &str, name: &str, network: &str, listen_ip: &str, port: i64| Listener {
            key: key.to_owned(),
            name: name.to_owned(),
            network: network.to_owned(),
            listen_ip: listen_ip.to_owned(),
            port,
            ..Listener::default()
        };
        let all = vec![
            build("a", "HTTPS", "tcp4", "", 443),
            build("b", "HTTPS", "tcp6", "", 443),
            build("c", "HTTPS", "tcp", "", 8443),
            build("d", "管理", "tcp", "10.0.0.1", 80),
            build("e", "", "tcp", "", 80),
            build("f", "", "tcp", "10.0.0.1", 80),
        ];
        let expected: Vec<String> = [
            "HTTPS (0.0.0.0:443)",
            "HTTPS ([::]:443)",
            "HTTPS (*:8443)",
            "管理",
            ":80 (*:80)",
            ":80 (10.0.0.1:80)",
        ]
        .iter()
        .map(|label| (*label).to_owned())
        .collect();
        for (listener, want) in all.iter().zip(&expected) {
            assert_eq!(listener_log_label(listener, &all), want.as_str());
        }

        let module = setup();
        {
            let mut state = Module::lock(&module.state);
            state.cfg.listeners = all;
            state.cfg.ip_lists.clear();
        }
        let sources: Vec<String> = gately_module::LogSourcer::log_sources(&module);
        assert_eq!(sources, expected);
    }

    #[test]
    fn geoip_info_matches_contract_zero_value() {
        let module = setup();
        let response = module
            .handle(&request("GET", "/api/webservice/geoip", json!({})))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(json_body(Some(response)), json!({"loaded": false}));
    }

    #[test]
    fn geoip_delete_removes_database_file() {
        let module = setup();
        let dir = {
            let state = Module::lock(&module.state);
            state.store.as_ref().unwrap().dir().to_path_buf()
        };
        let path = dir.join("geoip").join("country.mmdb");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"stub").unwrap();

        let response = module
            .handle(&request("DELETE", "/api/webservice/geoip", json!({})))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(json_body(Some(response)), json!({"loaded": false}));
        assert!(!path.exists());
    }

    #[test]
    fn lucky_mapping_is_exposed() {
        let (report, listeners) = convert_lucky_document(
            &json!({"ReverseProxyRuleList": [{
                "RuleName": "lucky", "Enable": true, "ListenPort": 80,
                "ProxyList": [{"Enable": true, "Domains": ["a.example.com"], "Locations": ["http://127.0.0.1:8080"]}]
            }]}),
            LuckyOptions::default(),
        );
        assert_eq!(report.imported, 1);
        assert_eq!(listeners[0].sites.len(), 1);
    }

    fn query_request(method: &str, path: &str, query: &str, body: Value) -> Request {
        let mut request = request(method, path, body);
        request.query = query.to_owned();
        request
    }

    fn replay_value(requests: i64, qps: f64) -> Value {
        let rate = json!({"qps": qps, "bps": qps * 100.0, "upBps": 0.0, "qps60": qps});
        json!({
            "enabled": true,
            "requests": requests,
            "active": 1,
            "rate": rate,
            "listeners": [{
                "id": "l:l1", "key": "l1", "enable": true, "running": true,
                "requests": requests, "rate": rate, "actions": [],
                "sites": [{
                    "id": "s:l1/a", "key": "a", "enable": true, "running": true,
                    "requests": requests, "rate": rate, "upstreams": [],
                }],
            }],
            "ips": [{"ip": "192.0.2.1", "nodes": ["s:l1/a"]}],
            "ipTotal": 1,
        })
    }

    fn push_replay_frame(module: &Module, at: i64, requests: i64, qps: f64) {
        let summary = ReplaySummary {
            qps,
            bps: qps * 100.0,
            active: 1,
            ips: 1,
            issue: false,
        };
        Module::lock(&module.state)
            .replay
            .push_summary(at, replay_value(requests, qps), summary);
    }

    #[test]
    fn replay_settings_and_query_validation() {
        let module = setup();
        let index = "/api/webservice/topology/replay";
        for query in ["from=x", "to=-5", "points=1.5", "last=abc"] {
            let response = module
                .handle(&query_request("GET", index, query, json!({})))
                .unwrap();
            assert_eq!(response.status, 400, "{query}");
        }
        let frame_path = "/api/webservice/topology/replay/frame";
        for query in ["t=-1", "t=abc", "t=1&focus=a%00b"] {
            let response = module
                .handle(&query_request("GET", frame_path, query, json!({})))
                .unwrap();
            assert_eq!(response.status, 400, "{query}");
        }
        let missing = module
            .handle(&query_request("GET", frame_path, "t=1", json!({})))
            .unwrap();
        assert_eq!(missing.status, 404);
        let error: Value = serde_json::from_slice(&missing.body).unwrap();
        assert_eq!(error["error"], "暂无回放数据");

        for body in [json!({"sizeMB": 257}), json!({"sizeMB": -1})] {
            let response = module
                .handle(&request(
                    "PUT",
                    "/api/webservice/topology/replay/settings",
                    body,
                ))
                .unwrap();
            assert_eq!(response.status, 400);
        }
        push_replay_frame(&module, 100, 1, 0.0);
        let settings = json_body(module.handle(&Request::new("GET", "/api/webservice/settings")));
        let saved = module
            .handle(&request("PUT", "/api/webservice/settings", settings))
            .unwrap();
        assert_eq!(saved.status, 200);
        let preserved = json_body(module.handle(&Request::new("GET", index)));
        assert_eq!(preserved["frames"], 1);

        let disabled = json_body(module.handle(&request(
            "PUT",
            "/api/webservice/topology/replay/settings",
            json!({"enable": false, "sizeMB": 0}),
        )));
        assert_eq!(disabled["settings"]["sizeMB"], 8);
        assert_eq!(disabled["settings"]["enable"], false);
        assert_eq!(disabled["limit"], 8_i64 * 1024 * 1024);
        assert_eq!(disabled["step"], REPLAY_STEP);
        assert_eq!(disabled["frames"], 0);
        assert!(disabled["buckets"].as_array().unwrap().is_empty());
        assert!(module.replay_thread.lock().unwrap().is_none());
    }

    #[test]
    fn replay_frame_index_and_series() {
        let module = setup();
        let base = 1_700_000_000;
        for (index, requests) in [100, 110, 130, 130, 5, 25].into_iter().enumerate() {
            push_replay_frame(
                &module,
                base + index as i64 * REPLAY_STEP,
                requests,
                index as f64,
            );
        }
        let at = base + 25;
        let frame = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/topology/replay/frame",
            &format!("t={at}&focus=s%3Al1%2Fa"),
            json!({}),
        )));
        assert_eq!(frame["time"].as_i64().unwrap(), at);
        assert_eq!(frame["requests"], 25);
        assert_eq!(frame["focus"], "s:l1/a");
        assert_eq!(frame["seriesStep"], REPLAY_STEP);
        assert_eq!(frame["replay"]["start"], base);
        assert_eq!(frame["replay"]["end"], at);
        assert_eq!(frame["replay"]["step"], REPLAY_STEP);
        let series = frame["series"].as_array().unwrap();
        assert_eq!(series.len(), 12);
        let last: Vec<i64> = series[series.len() - 6..]
            .iter()
            .map(|point| point["requests"].as_i64().unwrap())
            .collect();
        assert_eq!(last, [0, 10, 20, 0, 20, 20]);
        assert_eq!(series[series.len() - 4]["bytes"], 1000);

        // 相同内容相邻采样合并为一段，样本数仍按采样间隔累计。
        push_replay_frame(&module, at + REPLAY_STEP, 25, 5.0);
        let index = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/topology/replay",
            "last=20&points=100000",
            json!({}),
        )));
        assert_eq!(index["frames"], 6);
        assert_eq!(index["samples"], 7);
        assert_eq!(index["start"], base);
        assert_eq!(index["end"], at + REPLAY_STEP);
        assert_eq!(index["from"], at - 15);
        assert_eq!(index["to"], at + REPLAY_STEP);
        assert_eq!(index["bucket"].as_i64().unwrap() % REPLAY_STEP, 0);
        assert_eq!(index["buckets"].as_array().unwrap().len(), 5);

        let merged = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/topology/replay/frame",
            &format!("t={}", at + REPLAY_STEP),
            json!({}),
        )));
        assert_eq!(merged["time"], at + REPLAY_STEP);
        assert_eq!(merged["replay"]["frameStart"], at);
        assert_eq!(merged["replay"]["frameEnd"], at + REPLAY_STEP);
        assert_eq!(merged["replay"]["prev"], at);
        assert_eq!(merged["replay"]["next"], 0);
    }

    #[test]
    fn replay_sampler_follows_module_lifecycle() {
        let mut module = setup();
        create_listener(
            &module,
            "web",
            8080,
            json!([{"name": "app", "enable": true, "domains": ["a.example.com"],
                    "targets": ["http://127.0.0.1:8080"]}]),
        );
        module.state.lock().unwrap().cfg.listeners[0].port = 0;
        module.state.lock().unwrap().cfg.replay.enable = true;
        module.start(&Runtime::new()).unwrap();
        assert!(module.replay_thread.lock().unwrap().is_some());
        module.stop().unwrap();
        assert!(module.replay_thread.lock().unwrap().is_none());
        assert!(!module.state.lock().unwrap().started);
    }

    #[test]
    fn replay_sampler_starts_independently_of_webservice_switch() {
        let module = setup();
        {
            let mut state = Module::lock(&module.state);
            state.started = true;
            state.cfg.settings.enable = false;
            state.cfg.replay.enable = true;
        }
        module.sync_replay_sampler();
        assert!(module.replay_thread.lock().unwrap().is_some());
        module.stop_replay_sampler();
        assert!(module.replay_thread.lock().unwrap().is_none());
    }

    #[test]
    fn visitor_settings_api_matches_go_shape_and_validation() {
        let module = setup();
        let path = "/api/webservice/visitors/settings";

        let initial = module.handle(&request("GET", path, json!({}))).unwrap();
        assert_eq!(initial.status, 200);
        let initial_body = json_body(Some(initial));
        assert_eq!(
            initial_body,
            json!({"disable": false, "days": 30, "max": 10000, "count": 0, "fileBytes": 0})
        );
        assert!(initial_body.get("enable").is_none());
        assert!(initial_body.get("keepDays").is_none());
        assert!(initial_body.get("ignoreLocal").is_none());

        let saved = module
            .handle(&request(
                "PUT",
                path,
                json!({"disable": true, "days": 7, "max": 500}),
            ))
            .unwrap();
        assert_eq!(saved.status, 200);
        assert_eq!(
            json_body(Some(saved)),
            json!({"disable": true, "days": 7, "max": 500, "count": 0, "fileBytes": 0})
        );
        assert_eq!(
            Module::lock(&module.state).cfg.visitors,
            VisitorSettings {
                disable: true,
                days: 7,
                max: 500,
            }
        );

        let defaults = module
            .handle(&request(
                "PUT",
                path,
                json!({"disable": false, "days": 0, "max": 0}),
            ))
            .unwrap();
        assert_eq!(defaults.status, 200);
        assert_eq!(
            json_body(Some(defaults)),
            json!({"disable": false, "days": 30, "max": 10000, "count": 0, "fileBytes": 0})
        );

        for (body, message) in [
            (
                json!({"days": 181, "max": 500}),
                "访客审计的保留天数需在 1~180 之间",
            ),
            (
                json!({"days": 7, "max": 99}),
                "访客审计的最多访客数需在 100~100000 之间",
            ),
        ] {
            let response = module.handle(&request("PUT", path, body)).unwrap();
            assert_eq!(response.status, 400);
            assert_eq!(json_body(Some(response))["error"], message);
        }

        break_save(&module);
        let failed = module
            .handle(&request(
                "PUT",
                path,
                json!({"disable": true, "days": 10, "max": 1000}),
            ))
            .unwrap();
        assert_eq!(failed.status, 500);
        assert_eq!(
            Module::lock(&module.state).cfg.visitors,
            VisitorSettings {
                disable: false,
                days: 30,
                max: 10_000,
            }
        );
    }

    fn record_visitor_hit(
        module: &Module,
        addr: &str,
        edit: impl FnOnce(&mut crate::visitors_store::Hit),
    ) {
        let mut hit = crate::visitors_store::Hit::new(
            addr.parse().unwrap(),
            runtime::now_ns() / 1_000_000_000,
        );
        hit.listener = "l1".into();
        hit.site = "s1".into();
        hit.site_name = "Site".into();
        hit.host = "app.test".into();
        hit.method = "GET".into();
        hit.path = "/probe".into();
        hit.status = 200;
        hit.bytes = 10;
        hit.ua = "agent".into();
        edit(&mut hit);
        Module::lock(&module.state).visitors.record(hit);
    }

    #[test]
    fn visitors_api_list_query_detail_and_listeners() {
        let module = setup();
        Module::lock(&module.state).cfg.listeners.push(Listener {
            key: "l1".into(),
            name: "Web".into(),
            port: 80,
            ..Listener::default()
        });
        record_visitor_hit(&module, "192.0.2.1", |hit| hit.ua = "ua-a".into());
        record_visitor_hit(&module, "192.0.2.1", |hit| hit.ua = "ua-a".into());
        record_visitor_hit(&module, "192.0.2.2", |hit| {
            hit.status = 403;
            hit.deny = "ip".into();
            hit.unmatched = true;
            hit.site.clear();
        });
        record_visitor_hit(&module, "192.0.2.3", |hit| {
            hit.site = "s2".into();
            hit.path = "/c".into();
            hit.ua = "ua-c".into();
        });

        let body = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/visitors",
            "",
            json!({}),
        )));
        assert_eq!(body["total"], 3);
        assert_eq!(body["items"].as_array().unwrap().len(), 3);
        assert_eq!(body["summary"]["requests"], 4);
        assert_eq!(body["summary"]["denied"], 1);
        assert_eq!(body["summary"]["new"], 3);
        assert_eq!(body["daily"].as_array().unwrap().len(), 30);
        assert_eq!(body["info"]["count"], 3);
        assert_eq!(body["info"]["fileBytes"], 0);
        assert!(body["info"].get("savedAt").is_none());
        assert!(body["info"].get("error").is_none());
        assert_eq!(body["listeners"]["l1"], "Web");
        let items = body["items"].as_array().unwrap();
        let first = items.iter().find(|item| item["ip"] == "192.0.2.1").unwrap();
        assert_eq!(first["requests"], 2);
        assert_eq!(first["agent"], "ua-a");
        assert_eq!(first["lastReq"]["path"], "/probe");

        let by_agent = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/visitors",
            "q=ua-c",
            json!({}),
        )));
        assert_eq!(by_agent["total"], 1);
        assert_eq!(by_agent["items"][0]["ip"], "192.0.2.3");

        let denied = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/visitors",
            "filter=denied",
            json!({}),
        )));
        assert_eq!(denied["total"], 1);
        assert_eq!(denied["summary"]["denied"], 1);

        let by_site = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/visitors",
            "site=l1%2Fs2",
            json!({}),
        )));
        assert_eq!(by_site["total"], 1);
        assert_eq!(by_site["items"][0]["ip"], "192.0.2.3");

        let sorted = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/visitors",
            "sort=requests&limit=1",
            json!({}),
        )));
        assert_eq!(sorted["total"], 3);
        assert_eq!(sorted["items"].as_array().unwrap().len(), 1);
        assert_eq!(sorted["items"][0]["ip"], "192.0.2.1");

        let paged = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/visitors",
            "sort=requests&limit=1&offset=1",
            json!({}),
        )));
        assert_eq!(paged["items"].as_array().unwrap().len(), 1);
        assert_eq!(paged["items"][0]["ip"], "192.0.2.2");

        let detail = module.handle(&query_request(
            "GET",
            "/api/webservice/visitors/detail",
            "ip=192.0.2.1",
            json!({}),
        ));
        assert_eq!(detail.as_ref().unwrap().status, 200);
        let detail = json_body(detail);
        assert_eq!(detail["requests"], 2);
        assert_eq!(detail["status"][1], 2);
        assert_eq!(detail["bytes"], 20);
        assert_eq!(detail["deny"].as_array().unwrap().len(), 0);
        assert_eq!(detail["sites"][0]["req"], 2);
        assert_eq!(detail["paths"][0]["path"], "/probe");
        assert_eq!(detail["agents"][0]["ua"], "ua-a");
        assert_eq!(detail["daily"].as_array().unwrap().len(), 30);
        assert!(detail["lastReq"].is_object());
        assert!(detail["noiseOnly"].is_boolean());
        assert!(detail.get("country").is_none());
        assert_eq!(detail["listeners"]["l1"], "Web");

        record_visitor_hit(&module, "127.0.0.1", |_| {});
        let lan = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/visitors/detail",
            "ip=127.0.0.1",
            json!({}),
        )));
        assert_eq!(lan["country"], "LAN");

        let missing = module.handle(&query_request(
            "GET",
            "/api/webservice/visitors/detail",
            "ip=192.0.2.99",
            json!({}),
        ));
        assert_eq!(missing.unwrap().status, 404);
        let invalid = module.handle(&query_request(
            "GET",
            "/api/webservice/visitors/detail",
            "ip=not-an-ip",
            json!({}),
        ));
        assert_eq!(invalid.unwrap().status, 400);
    }

    #[test]
    fn visitors_api_delete_validates_ips_and_supports_all() {
        let module = setup();
        record_visitor_hit(&module, "192.0.2.1", |_| {});
        record_visitor_hit(&module, "192.0.2.2", |_| {});

        let deleted = json_body(module.handle(&request(
            "POST",
            "/api/webservice/visitors/delete",
            json!({"ips": ["192.0.2.1", "192.0.2.99"]}),
        )));
        assert_eq!(deleted, json!({"deleted": 1}));
        assert_eq!(
            json_body(module.handle(&request(
                "GET",
                "/api/webservice/visitors/settings",
                json!({}),
            )))["count"],
            1
        );

        let invalid = module.handle(&request(
            "POST",
            "/api/webservice/visitors/delete",
            json!({"ips": ["not-an-ip"]}),
        ));
        assert_eq!(invalid.unwrap().status, 400);
        let too_many = module.handle(&request(
            "POST",
            "/api/webservice/visitors/delete",
            json!({"ips": vec!["192.0.2.1"; 1001]}),
        ));
        assert_eq!(too_many.unwrap().status, 400);
        let empty = module.handle(&request(
            "POST",
            "/api/webservice/visitors/delete",
            json!({}),
        ));
        assert_eq!(empty.unwrap().status, 400);

        let cleared = json_body(module.handle(&request(
            "POST",
            "/api/webservice/visitors/delete",
            json!({"all": true}),
        )));
        assert_eq!(cleared, json!({"deleted": 1}));
        let list = json_body(module.handle(&query_request(
            "GET",
            "/api/webservice/visitors",
            "",
            json!({}),
        )));
        assert_eq!(list["total"], 0);
    }

    #[test]
    fn visitor_settings_count_reflects_memory_and_disable_stops_recording() {
        let module = setup();
        record_visitor_hit(&module, "192.0.2.1", |_| {});
        let settings = json_body(module.handle(&request(
            "GET",
            "/api/webservice/visitors/settings",
            json!({}),
        )));
        assert_eq!(settings["count"], 1);
        assert_eq!(settings["disable"], false);

        let saved = json_body(module.handle(&request(
            "PUT",
            "/api/webservice/visitors/settings",
            json!({"disable": true, "days": 30, "max": 10000}),
        )));
        assert_eq!(saved["disable"], true);
        assert_eq!(saved["count"], 1);
        record_visitor_hit(&module, "192.0.2.2", |_| {});
        let after = json_body(module.handle(&request(
            "GET",
            "/api/webservice/visitors/settings",
            json!({}),
        )));
        assert_eq!(after["count"], 1);

        let reenabled = json_body(module.handle(&request(
            "PUT",
            "/api/webservice/visitors/settings",
            json!({"disable": false}),
        )));
        assert_eq!(reenabled["disable"], false);
        record_visitor_hit(&module, "192.0.2.3", |_| {});
        let final_settings = json_body(module.handle(&request(
            "GET",
            "/api/webservice/visitors/settings",
            json!({}),
        )));
        assert_eq!(final_settings["count"], 2);
    }

    fn ban_request(method: &str, body: Value, remote: Option<&str>) -> Request {
        let mut request = request(method, "/api/webservice/bans", body);
        if let Some(remote) = remote {
            request
                .headers
                .push((REMOTE_ADDR_HEADER.to_owned(), remote.to_owned()));
        }
        request
    }

    #[test]
    fn bans_validation_and_response_shape() {
        let module = setup();
        let path = "/api/webservice/bans";
        for (body, remote) in [
            (json!({"key": "not-an-ip", "seconds": 0}), None),
            (json!({"key": "198.51.100.9", "seconds": -2}), None),
            (
                json!({"key": "198.51.100.9", "seconds": 30 * 24 * 3600 + 1}),
                None,
            ),
            (
                json!({"key": "203.0.113.10", "seconds": 0}),
                Some("203.0.113.10:1234"),
            ),
            (json!({"key": "127.0.0.1", "seconds": 0}), None),
        ] {
            let response = module
                .handle(&ban_request("POST", body, remote))
                .expect("响应为空");
            assert_eq!(response.status, 400);
        }
        module.state.lock().unwrap().cfg.settings.real_ip_from = vec!["10.0.0.0/8".into()];
        let trusted = module
            .handle(&ban_request(
                "POST",
                json!({"key": "10.1.2.3", "seconds": 0}),
                Some("198.51.100.1:1234"),
            ))
            .unwrap();
        assert_eq!(trusted.status, 400);
        let error: Value = serde_json::from_slice(&trusted.body).unwrap();
        assert!(error["error"].as_str().unwrap().contains("可信代理"));

        module
            .state
            .lock()
            .unwrap()
            .cfg
            .settings
            .real_ip_from
            .clear();
        let created = json_body(module.handle(&ban_request(
            "POST",
            json!({"key": "198.51.100.9", "seconds": 0, "reason": "自定义"}),
            Some("198.51.100.1:1234"),
        )));
        assert_eq!(created, json!({"key": "198.51.100.9"}));
        let permanent = json_body(module.handle(&ban_request(
            "POST",
            json!({"key": "198.51.100.10", "seconds": -1}),
            Some("198.51.100.1:1234"),
        )));
        assert_eq!(permanent, json!({"key": "198.51.100.10"}));
        let ipv6 = json_body(module.handle(&ban_request(
            "POST",
            json!({"key": "2001:db8:abcd:1234::1", "seconds": 60}),
            Some("198.51.100.1:1234"),
        )));
        assert_eq!(ipv6, json!({"key": "2001:db8:abcd:1234::/64"}));

        let listed = json_body(module.handle(&Request::new("GET", path)));
        let listed = listed.as_array().unwrap();
        let temporary = listed
            .iter()
            .find(|entry| entry["key"] == "198.51.100.9")
            .unwrap();
        assert_eq!(temporary["manual"], true);
        assert_eq!(temporary["reason"], "手动封禁");
        assert_eq!(temporary["source"], "manual");
        assert!(temporary["permanent"].is_null());
        let until = temporary["until"].as_str().unwrap();
        assert!(until.contains('T') && until.ends_with('Z'));
        let forever = listed
            .iter()
            .find(|entry| entry["key"] == "198.51.100.10")
            .unwrap();
        assert_eq!(forever["permanent"], true);
        assert!(forever["until"].is_null());

        let removed = json_body(module.handle(&ban_request(
            "DELETE",
            json!({"key": "2001:db8:abcd:1234::2"}),
            None,
        )));
        assert_eq!(removed, json!({"ok": true}));
        let listed = json_body(module.handle(&Request::new("GET", path)));
        assert!(listed
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["key"] != "2001:db8:abcd:1234::/64"));
    }

    #[test]
    fn bans_list_sorts_temporary_before_permanent() {
        let module = setup();
        {
            let mut state = Module::lock(&module.state);
            state.bans = vec![
                json!({"key": "permanent", "permanent": true, "reason": "p", "manual": true, "source": "manual"}),
                json!({"key": "later", "until": "2030-01-01T00:00:00Z", "reason": "l", "manual": true, "source": "manual"}),
                json!({"key": "earlier", "until": "2029-01-01T00:00:00Z", "reason": "e", "manual": true, "source": "manual"}),
            ];
        }
        let listed = json_body(module.handle(&Request::new("GET", "/api/webservice/bans")));
        let keys: Vec<&str> = listed
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["key"].as_str().unwrap())
            .collect();
        assert_eq!(keys, ["earlier", "later", "permanent"]);
    }

    #[test]
    fn settings_reject_auto_ban_seconds_over_limit() {
        let module = setup();
        let mut settings =
            json_body(module.handle(&Request::new("GET", "/api/webservice/settings")));
        settings["autoBanSeconds"] = json!(30 * 24 * 3600 + 1);
        let response = module
            .handle(&request(
                "PUT",
                "/api/webservice/settings",
                settings.clone(),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        settings["autoBanSeconds"] = json!(30 * 24 * 3600);
        let response = module
            .handle(&request("PUT", "/api/webservice/settings", settings))
            .unwrap();
        assert_eq!(response.status, 200);
    }

    fn errorpages_request(method: &str, path: &str, body: Value) -> Request {
        let mut request = request(method, path, body);
        request
            .headers
            .push(("accept-language".to_owned(), "zh-CN".to_owned()));
        request
    }

    #[test]
    fn errorpages_check_inline_report_and_preview() {
        let module = setup();
        let response = module
            .handle(&errorpages_request(
                "POST",
                "/api/webservice/errorpages/check",
                json!({
                    "source": "inline",
                    "html": "<h1>{code} {host} {path}</h1><img src=\"https://cdn.example.com/x.png\">",
                    "code": 404,
                }),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        let preview = value["preview"].as_str().unwrap();
        assert!(preview.contains("404 www.example.com"));
        assert!(preview.contains("/missing/page"));
        assert!(preview.contains("http-equiv=\"Content-Security-Policy\""));
        assert!(preview.contains("name=\"referrer\""));
        let warnings = value["report"]["warnings"].as_array().unwrap();
        assert!(!warnings.is_empty());
        assert!(warnings
            .iter()
            .any(|item| item.as_str().unwrap().contains("cdn.example.com")));
        let placeholders = value["report"]["placeholders"].as_array().unwrap();
        assert!(placeholders.iter().any(|item| item == "{code}"));
        assert!(placeholders.iter().any(|item| item == "{host}"));
        assert!(placeholders.iter().any(|item| item == "{path}"));
        assert!(Module::lock(&module.state).cfg.error_pages.is_empty());
    }

    #[test]
    fn errorpages_check_file_source_and_missing_file() {
        let module = setup();
        let dir = std::env::temp_dir().join(format!(
            "gately-errorpages-check-{}-{}",
            std::process::id(),
            runtime::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("page.html");
        std::fs::write(&path, "<h1>from-file {code}</h1>").unwrap();
        let file = path.to_string_lossy().into_owned();
        let response = module
            .handle(&errorpages_request(
                "POST",
                "/api/webservice/errorpages/check",
                json!({"source": "file", "file": file, "code": 200}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        assert!(value["preview"].as_str().unwrap().contains("from-file 502"));
        let missing = module
            .handle(&errorpages_request(
                "POST",
                "/api/webservice/errorpages/check",
                json!({"source": "file", "file": format!("{}.missing.html", path.to_string_lossy())}),
            ))
            .unwrap();
        assert_eq!(missing.status, 400);
        let relative = module
            .handle(&errorpages_request(
                "POST",
                "/api/webservice/errorpages/check",
                json!({"source": "file", "file": "page.html"}),
            ))
            .unwrap();
        assert_eq!(relative.status, 400);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn errorpages_check_sanitizes_unsafe_content() {
        let module = setup();
        let response = module
            .handle(&errorpages_request(
                "POST",
                "/api/webservice/errorpages/check",
                json!({
                    "source": "inline",
                    "html": "<!doctype html><html><head><meta http-equiv=\"refresh\" content=\"0\"><title>  Bad  </title></head><body><script>alert(1)</script><a href=\"javascript:alert(1)\" onclick=\"x()\">x</a><form><input type=text></form><style>a{expression(alert(1))}</style><div>ok {title} {detail}</div></body></html>",
                    "code": 502,
                }),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        let removed = value["report"]["removed"].as_array().unwrap();
        let removed = removed
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect::<Vec<_>>();
        for expected in [
            "脚本",
            "meta http-equiv（自动跳转等）",
            "javascript: 等脚本链接",
            "事件处理属性（onclick 等）",
            "表单",
            "含有危险写法的样式",
        ] {
            assert!(removed.contains(&expected), "缺少清理项 {expected}");
        }
        assert_eq!(value["report"]["pageTitle"], "Bad");
        let preview = value["preview"].as_str().unwrap();
        assert!(!preview.contains("<script"));
        assert!(!preview.contains("javascript:"));
        assert!(!preview.contains("onclick"));
        assert!(!preview.contains("http-equiv=\"refresh\""));
        assert!(preview.contains("无法连接到后端服务"));
    }

    #[test]
    fn errorpages_check_rejects_invalid_pages() {
        let module = setup();
        for body in [
            json!({"source": "inline", "html": ""}),
            json!({"source": "inline", "html": "plain text"}),
            json!({"source": "unknown", "html": "<h1>x</h1>"}),
            json!({"html": "<h1>x</h1>"}),
        ] {
            let response = module
                .handle(&errorpages_request(
                    "POST",
                    "/api/webservice/errorpages/check",
                    body.clone(),
                ))
                .unwrap();
            assert_eq!(response.status, 400, "意外接受 {body:?}");
        }
    }

    #[test]
    fn errorpages_save_wraps_report_and_reads_full_page() {
        let module = setup();
        let response = module
            .handle(&errorpages_request(
                "POST",
                "/api/webservice/errorpages",
                json!({
                    "name": " 品牌 ",
                    "source": "inline",
                    "html": "<h1 onclick=\"x()\">{code}</h1><script>alert(1)</script>",
                    "remark": " 说明 ",
                }),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let saved = json_body(Some(response));
        let page = saved["page"].as_object().unwrap();
        let key = page["key"].as_str().unwrap().to_owned();
        assert_eq!(page["name"], "品牌");
        assert_eq!(page["remark"], "说明");
        assert!(page.get("html").is_none_or(|value| value.is_null()));
        assert!(page["size"].as_u64().unwrap() > 0);
        assert!(!page["updatedAt"].as_str().unwrap().is_empty());
        let removed = saved["report"]["removed"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item.as_str())
            .collect::<Vec<_>>();
        assert!(removed.contains(&"脚本"), "{removed:?}");
        assert!(
            removed.contains(&"事件处理属性（onclick 等）"),
            "{removed:?}"
        );
        let stored = Module::lock(&module.state).cfg.error_pages[0].clone();
        assert!(!stored.html.contains("<script"));
        assert!(!stored.html.contains("onclick"));

        let path = format!("/api/webservice/errorpages/{key}");
        let get = module.handle(&Request::new("GET", &path)).unwrap();
        assert_eq!(get.status, 200);
        let full = json_body(Some(get));
        assert_eq!(full["key"], key);
        assert!(full["html"].as_str().unwrap().contains("<h1>"));
        assert!(!full["html"].as_str().unwrap().contains("<script"));

        let duplicate = module
            .handle(&errorpages_request(
                "POST",
                "/api/webservice/errorpages",
                json!({"name": "品牌", "source": "inline", "html": "<h1>x</h1>"}),
            ))
            .unwrap();
        assert_eq!(duplicate.status, 400);

        let updated = module
            .handle(&errorpages_request(
                "PUT",
                &path,
                json!({"name": "品牌2", "source": "inline", "html": "<h1>{title}</h1>"}),
            ))
            .unwrap();
        assert_eq!(updated.status, 200);
        let updated = json_body(Some(updated));
        assert_eq!(updated["page"]["key"], key);
        assert_eq!(updated["page"]["name"], "品牌2");
        assert_eq!(Module::lock(&module.state).cfg.error_pages.len(), 1);

        let missing = module
            .handle(&errorpages_request(
                "PUT",
                "/api/webservice/errorpages/none",
                json!({"name": "x", "source": "inline", "html": "<h1>x</h1>"}),
            ))
            .unwrap();
        assert_eq!(missing.status, 404);
        let get_missing = module
            .handle(&Request::new("GET", "/api/webservice/errorpages/none"))
            .unwrap();
        assert_eq!(get_missing.status, 404);
    }

    #[test]
    fn errorpages_save_validates_pages_and_enforces_limit() {
        let module = setup();
        for body in [
            json!({"name": "", "source": "inline", "html": "<h1>x</h1>"}),
            json!({"name": "x", "source": "url", "html": "<h1>x</h1>"}),
            json!({"name": "x", "source": "inline", "html": ""}),
            json!({"name": "x", "source": "inline", "html": "plain text"}),
            json!({"name": "x", "source": "file", "file": "page.html"}),
        ] {
            let response = module
                .handle(&errorpages_request(
                    "POST",
                    "/api/webservice/errorpages",
                    body.clone(),
                ))
                .unwrap();
            assert_eq!(response.status, 400, "意外接受 {body:?}");
        }
        for index in 0..32 {
            let response = module
                .handle(&errorpages_request(
                    "POST",
                    "/api/webservice/errorpages",
                    json!({
                        "name": format!("p{index}"),
                        "source": "inline",
                        "html": "<h1>x</h1>",
                    }),
                ))
                .unwrap();
            assert_eq!(response.status, 200, "第 {index} 个页面保存失败");
        }
        let over = module
            .handle(&errorpages_request(
                "POST",
                "/api/webservice/errorpages",
                json!({"name": "over", "source": "inline", "html": "<h1>x</h1>"}),
            ))
            .unwrap();
        assert_eq!(over.status, 400);
    }

    #[test]
    fn errorpages_save_file_source_reports_and_clears_html() {
        let module = setup();
        let dir = std::env::temp_dir().join(format!(
            "gately-errorpages-save-{}-{}",
            std::process::id(),
            runtime::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("page.html");
        std::fs::write(&path, "<h1>from-file {code}</h1>").unwrap();
        let file = path.to_string_lossy().into_owned();
        let response = module
            .handle(&errorpages_request(
                "POST",
                "/api/webservice/errorpages",
                json!({"name": "文件页", "source": "file", "file": file, "html": "<h1>ignored</h1>"}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let saved = json_body(Some(response));
        assert_eq!(saved["page"]["file"], file);
        assert_eq!(saved["page"]["source"], "file");
        assert!(saved["report"]["size"].as_u64().unwrap() > 0);
        let (stored_html, stored_file) = {
            let state = Module::lock(&module.state);
            (
                state.cfg.error_pages[0].html.clone(),
                state.cfg.error_pages[0].file.clone(),
            )
        };
        assert!(stored_html.is_empty());
        assert_eq!(stored_file, file);

        let missing = module
            .handle(&errorpages_request(
                "POST",
                "/api/webservice/errorpages",
                json!({
                    "name": "缺失文件",
                    "source": "file",
                    "file": format!("{}.missing.html", file),
                }),
            ))
            .unwrap();
        assert_eq!(missing.status, 400);
        std::fs::remove_file(&path).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn errorpages_preview_renders_inline_page_and_falls_back_code() {
        let module = setup();
        {
            let mut state = Module::lock(&module.state);
            state.cfg.error_pages.push(ErrorPage {
                key: "inline".to_owned(),
                name: "inline".to_owned(),
                source: "inline".to_owned(),
                html: "<h1>{code} {host}</h1>".to_owned(),
                ..Default::default()
            });
        }
        let response = module
            .handle(&query_request(
                "GET",
                "/api/webservice/errorpages/inline/preview",
                "code=503",
                json!({}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(value["id"], "inline");
        let html = value["html"].as_str().unwrap();
        assert!(html.contains("503 www.example.com"));
        assert!(html.contains("http-equiv=\"Content-Security-Policy\""));
        assert!(html.contains("name=\"referrer\""));
        assert!(value["style"].is_null());
        assert!(value["page"].is_null());
        let fallback = module
            .handle(&query_request(
                "GET",
                "/api/webservice/errorpages/inline/preview",
                "code=abc",
                json!({}),
            ))
            .unwrap();
        assert_eq!(fallback.status, 200);
        let value: Value = serde_json::from_slice(&fallback.body).unwrap();
        assert!(value["html"]
            .as_str()
            .unwrap()
            .contains("502 www.example.com"));
    }

    #[test]
    fn errorpages_preview_rejects_unknown_key() {
        let module = setup();
        let response = module
            .handle(&query_request(
                "GET",
                "/api/webservice/errorpages/missing/preview",
                "",
                json!({}),
            ))
            .unwrap();
        assert_eq!(response.status, 404);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        assert!(value["error"].as_str().unwrap().contains("不存在"));
    }

    #[test]
    fn errorpages_preview_reports_missing_file() {
        let module = setup();
        let dir = std::env::temp_dir().join(format!(
            "gately-errorpages-preview-{}-{}",
            std::process::id(),
            runtime::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("page.html");
        std::fs::write(&path, "<h1>from-file {code}</h1>").unwrap();
        {
            let mut state = Module::lock(&module.state);
            state.cfg.error_pages.push(ErrorPage {
                key: "file".to_owned(),
                name: "file".to_owned(),
                source: "file".to_owned(),
                file: path.to_string_lossy().into_owned(),
                ..Default::default()
            });
        }
        let response = module
            .handle(&query_request(
                "GET",
                "/api/webservice/errorpages/file/preview",
                "",
                json!({}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(value["id"], "file");
        assert!(value["html"].as_str().unwrap().contains("from-file 502"));
        std::fs::remove_file(&path).unwrap();
        let missing = module
            .handle(&query_request(
                "GET",
                "/api/webservice/errorpages/file/preview",
                "",
                json!({}),
            ))
            .unwrap();
        assert_eq!(missing.status, 400);
        let value: Value = serde_json::from_slice(&missing.body).unwrap();
        assert!(value["error"].as_str().unwrap().contains("不存在"));
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn errorpages_list_exposes_used_by_and_file_state() {
        let module = setup();
        let dir = std::env::temp_dir().join(format!(
            "gately-errorpages-view-{}-{}",
            std::process::id(),
            runtime::now_ns()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("page.html");
        std::fs::write(&file, "<p>file</p>").unwrap();
        {
            let mut state = Module::lock(&module.state);
            state.cfg.error_pages.push(ErrorPage {
                key: "inline".into(),
                name: "inline".into(),
                source: "inline".into(),
                html: "<h1>inline</h1>".into(),
                ..ErrorPage::default()
            });
            state.cfg.error_pages.push(ErrorPage {
                key: "file".into(),
                name: "file".into(),
                source: "file".into(),
                file: file.to_string_lossy().into_owned(),
                ..ErrorPage::default()
            });
            state.cfg.listeners.push(Listener {
                key: "l1".into(),
                name: "web".into(),
                port: 80,
                sites: vec![Site {
                    key: "s1".into(),
                    name: "site".into(),
                    error_page: ErrorPageOptions {
                        style: "custom".into(),
                        page: "inline".into(),
                        ..ErrorPageOptions::default()
                    },
                    ..Site::default()
                }],
                default: Site {
                    error_page: ErrorPageOptions {
                        style: "custom".into(),
                        page: "inline".into(),
                        ..ErrorPageOptions::default()
                    },
                    ..Site::default()
                },
                ..Listener::default()
            });
            state.cfg.listeners.push(Listener {
                key: "l2".into(),
                port: 8080,
                sites: vec![Site {
                    key: "s2".into(),
                    error_page: ErrorPageOptions {
                        style: "custom".into(),
                        page: "inline".into(),
                        ..ErrorPageOptions::default()
                    },
                    ..Site::default()
                }],
                ..Listener::default()
            });
        }
        let pages = json_body(module.handle(&Request::new("GET", "/api/webservice/errorpages")));
        let pages = pages.as_array().unwrap();
        let inline = pages.iter().find(|item| item["key"] == "inline").unwrap();
        assert!(inline["html"].is_null());
        assert_eq!(inline["size"], "<h1>inline</h1>".len());
        assert_eq!(
            inline["usedBy"],
            json!(["web / site", "web / @default", "s2"])
        );
        let expected = runtime::sanitize_custom_page(b"<p>file</p>").unwrap().0;
        let file_view = pages.iter().find(|item| item["key"] == "file").unwrap();
        assert_eq!(file_view["size"], expected.len());
        assert!(file_view["error"].is_null());

        std::fs::remove_file(&file).unwrap();
        let pages = json_body(module.handle(&Request::new("GET", "/api/webservice/errorpages")));
        let file_view = pages
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["key"] == "file")
            .unwrap();
        assert!(file_view["error"].as_str().unwrap().contains("不存在"));

        let response = module
            .handle(&request(
                "DELETE",
                "/api/webservice/errorpages/inline",
                json!({}),
            ))
            .unwrap();
        assert_eq!(response.status, 409);
        let error = json_body(Some(response))["error"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(error.contains("web / site"), "{error}");
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn panels_icons_match_builtin_catalog() {
        let module = setup();
        let response = module
            .handle(&Request::new("GET", "/api/webservice/panels/icons"))
            .unwrap();
        assert_eq!(response.status, 200);
        assert!(response.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("cache-control") && value == "private, max-age=3600"
        }));
        assert!(response.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type") && value.contains("application/json")
        }));
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        let icons = value.as_array().unwrap();
        assert_eq!(icons.len(), 110);
        assert!(icons.iter().all(|icon| {
            icon.get("id").is_some()
                && icon.get("name").is_some()
                && icon.get("cat").is_some()
                && icon.get("color").is_some()
                && icon.get("src").is_some()
                && icon.get("srcDark").is_some()
        }));
        let jellyfin = icons.iter().find(|icon| icon["id"] == "jellyfin").unwrap();
        assert_eq!(jellyfin["name"], "Jellyfin");
        assert_eq!(jellyfin["cat"], "apps");
        assert_eq!(jellyfin["color"], "#00a4dc");
        let src = jellyfin["src"].as_str().unwrap();
        let src_dark = jellyfin["srcDark"].as_str().unwrap();
        let prefix = "data:image/svg+xml;base64,";
        assert!(src.starts_with(prefix));
        assert!(src_dark.starts_with(prefix));
        assert_ne!(src, src_dark);
        let decode = |data_url: &str| {
            let encoded = data_url.strip_prefix(prefix).unwrap();
            let url_safe = encoded.replace('+', "-").replace('/', "_").replace('=', "");
            let bytes = gately_core::crypto::base64url_decode(&url_safe).unwrap();
            String::from_utf8(bytes).unwrap()
        };
        assert!(decode(src).contains("fill=\"#ffffff\""));
        assert!(decode(src_dark).contains("fill=\"#1f2937\""));
    }

    #[test]
    fn loginpage_view_and_validation_round_trip() {
        let module = setup();
        {
            let mut state = Module::lock(&module.state);
            state.cfg.listeners.push(Listener {
                key: "l1".into(),
                port: 80,
                sites: vec![Site {
                    key: "s1".into(),
                    login_style: "terminal".into(),
                    ..Site::default()
                }],
                default: Site {
                    login_style: "paper".into(),
                    ..Site::default()
                },
                ..Listener::default()
            });
        }
        let original = json_body(module.handle(&Request::new("GET", "/api/webservice/loginpage")));
        let styles: Vec<&str> = original["styles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap())
            .collect();
        assert_eq!(styles, config::LOGIN_STYLE_IDS.to_vec());
        assert_eq!(original["siteStyles"], json!({"terminal": 1, "paper": 1}));

        let response = module.handle(&request(
            "PUT",
            "/api/webservice/loginpage",
            json!({"style": "minimal", "color": "#AABBCC", "bgDim": 30, "title": "Hi"}),
        ));
        assert_eq!(response.as_ref().unwrap().status, 200);
        let saved = json_body(response);
        assert_eq!(saved["loginPage"]["style"], "minimal");
        assert_eq!(saved["loginPage"]["color"], "#aabbcc");
        assert_eq!(saved["styles"], original["styles"]);
        assert_eq!(saved["siteStyles"], original["siteStyles"]);
        assert_eq!(Module::lock(&module.state).cfg.login_page.style, "minimal");

        let bad = module
            .handle(&request(
                "PUT",
                "/api/webservice/loginpage",
                json!({"style": "unknown"}),
            ))
            .unwrap();
        assert_eq!(bad.status, 400);
        assert_eq!(Module::lock(&module.state).cfg.login_page.style, "minimal");

        let preview = module
            .handle(&request(
                "POST",
                "/api/webservice/loginpage/preview",
                json!({}),
            ))
            .unwrap();
        assert_eq!(preview.status, 200);
        let previews = json_body(Some(preview));
        assert_eq!(
            previews.as_array().unwrap().len(),
            config::LOGIN_STYLE_IDS.len() + 1
        );
    }

    #[test]
    fn totp_secret_returns_otpauth_url_for_name() {
        let module = setup();
        let response = module
            .handle(&request(
                "POST",
                "/api/webservice/totp-secret",
                json!({"name": "  alice  "}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let value = json_body(Some(response));
        let secret = value["secret"].as_str().unwrap();
        assert!(gately_auth::valid_totp_secret(secret));
        assert_eq!(value["url"], gately_auth::totp_url(secret, "alice"));
    }

    #[test]
    fn cache_stats_and_purge_match_go_semantics() {
        let module = setup();
        {
            let mut state = Module::lock(&module.state);
            state.cfg.listeners.push(Listener {
                key: "l1".into(),
                enable: true,
                port: 80,
                sites: vec![Site {
                    key: "s1".into(),
                    cache: CacheConfig {
                        enable: true,
                        max_mb: 8,
                        ..CacheConfig::default()
                    },
                    ..Site::default()
                }],
                ..Listener::default()
            });
            state.cache.insert(
                "l1/s1".into(),
                CacheEntry {
                    items: vec![("/a".into(), 10), ("/a/b".into(), 20), ("/c".into(), 30)],
                },
            );
        }
        let query = |site: &str| {
            query_request(
                "GET",
                "/api/webservice/cache",
                &format!("listener=l1&site={site}"),
                json!({}),
            )
        };
        let missing = module.handle(&query("missing")).unwrap();
        assert_eq!(missing.status, 404);

        let stats = json_body(module.handle(&query("s1")));
        assert_eq!(
            stats,
            json!({"enabled": true, "entries": 3, "bytes": 60, "maxBytes": 8 * 1024 * 1024})
        );
        let disabled = json_body(module.handle(&query("default")));
        assert_eq!(
            disabled,
            json!({"enabled": false, "entries": 0, "bytes": 0, "maxBytes": 0})
        );

        let purge = |path: &str, site: &str| {
            request(
                "POST",
                "/api/webservice/cache/purge",
                json!({"listener": "l1", "site": site, "path": path}),
            )
        };
        let invalid = module.handle(&purge("a", "s1")).unwrap();
        assert_eq!(invalid.status, 400);
        let disabled = module.handle(&purge("", "default")).unwrap();
        assert_eq!(disabled.status, 400);

        let purged = json_body(module.handle(&purge("/a", "s1")));
        assert_eq!(purged["removed"], 2);
        assert_eq!(purged["entries"], 1);
        assert_eq!(purged["bytes"], 30);
        assert_eq!(purged["maxBytes"], 8 * 1024 * 1024);
        assert_eq!(purged["enabled"], true);

        let purged = json_body(module.handle(&purge("", "s1")));
        assert_eq!(purged["removed"], 1);
        assert_eq!(purged["entries"], 0);
        assert_eq!(purged["bytes"], 0);
        assert_eq!(purged["maxBytes"], 8 * 1024 * 1024);
        assert_eq!(purged["enabled"], true);
    }

    #[test]
    fn stats_view_matches_go_site_semantics() {
        let module = setup();
        let current = runtime::now_minute();
        {
            let mut state = Module::lock(&module.state);
            state.started = true;
            state.cfg.settings.enable = true;
            state.cfg.listeners.push(Listener {
                key: "l1".into(),
                enable: true,
                port: 0,
                sites: vec![Site {
                    key: "s1".into(),
                    enable: true,
                    ..Site::default()
                }],
                ..Listener::default()
            });
            let stats = Arc::new(TrafficStats::default());
            stats.block("ip");
            stats.record_request("203.0.113.8", 200, 10, 120, Some(5.0), current);
            stats.record_request("2001:db8:abcd:1::1", 404, 5, 30, Some(20.0), current);
            stats.record_request("203.0.113.8", 503, 0, 50, None, current);
            state.site_traffic.insert("l1/s1".into(), stats);
            let pool = UpstreamPool::new(&["http://127.0.0.1:8080".into()], "round_robin")
                .unwrap()
                .with_scope("site", "s1");
            state.pools.insert("l1/s1/".into(), Arc::new(pool));
        }
        let stats_query = |query: &str| {
            query_request(
                "GET",
                "/api/webservice/stats",
                &format!("listener=l1&site=s1&{query}"),
                json!({}),
            )
        };
        let missing = module
            .handle(&query_request(
                "GET",
                "/api/webservice/stats",
                "listener=l1&site=missing",
                json!({}),
            ))
            .unwrap();
        assert_eq!(missing.status, 404);
        assert!(String::from_utf8_lossy(&missing.body).contains("站点不存在或所属监听未运行"));

        let value = json_body(module.handle(&stats_query("minutes=1")));
        assert_eq!(value["series"].as_array().unwrap().len(), 1);
        assert_eq!(value["series"][0]["t"], current * 60);
        assert_eq!(value["series"][0]["requests"], 3);
        assert_eq!(value["series"][0]["bytes"], 200);
        assert_eq!(value["series"][0]["s4xx"], 1);
        assert_eq!(value["series"][0]["s5xx"], 1);
        assert_eq!(value["series"][0]["p50"].as_f64().unwrap(), 5.0);
        assert_eq!(value["series"][0]["p95"].as_f64().unwrap(), 20.0);
        assert_eq!(
            value["status"],
            json!({"2xx": 1, "3xx": 0, "4xx": 1, "5xx": 1})
        );
        assert_eq!(value["bytesOut"], 200);
        assert_eq!(
            value["topIps"],
            json!([
                {"key": "203.0.113.8", "count": 2},
                {"key": "2001:db8:abcd:1::", "count": 1}
            ])
        );
        assert_eq!(value["topCountries"], json!([]));
        assert_eq!(value["blocked"]["ip"], 1);
        assert_eq!(value["blocked"]["waf"], 0);
        assert_eq!(value["upstreams"][0]["url"], "http://127.0.0.1:8080");

        let fallback = json_body(module.handle(&stats_query("minutes=0")));
        assert_eq!(fallback["series"].as_array().unwrap().len(), 60);
        let invalid = json_body(module.handle(&stats_query("minutes=bad")));
        assert_eq!(invalid["series"].as_array().unwrap().len(), 60);
        let too_large = json_body(module.handle(&stats_query("minutes=1441")));
        assert_eq!(too_large["series"].as_array().unwrap().len(), 60);
    }

    #[test]
    fn site_files_flow_from_config_to_data_plane() {
        let module = setup();
        let png = b"\x89PNG\r\n\x1a\n";
        let mut encoded = gately_core::crypto::base64url_encode(png)
            .replace('-', "+")
            .replace('_', "/");
        while !encoded.len().is_multiple_of(4) {
            encoded.push('=');
        }
        let created = create_listener(
            &module,
            "web",
            18080,
            json!([{
                "key": "s1",
                "name": "s1",
                "enable": true,
                "domains": ["site.example.com"],
                "targets": ["http://127.0.0.1:8080"],
                "robots": "disallow",
                "favicon": format!("data:image/png;base64,{encoded}"),
            }]),
        );
        let key = created["key"].as_str().unwrap().to_owned();

        // 配置保存后视图可见 robots 设置。
        let view = listeners_view(&module);
        let listener = find_listener(&view, &key);
        assert_eq!(listener["sites"][0]["robots"], "disallow");

        // 从模块状态构建数据面处理器：/robots.txt 与 /favicon.ico 不经后端直接响应。
        let handler = data_plane::ProxyHandler::new(Arc::clone(&module.state), &key);
        let robots = handler.handle(&Request {
            headers: vec![
                ("host".into(), "site.example.com".into()),
                (
                    gately_http::REMOTE_ADDR_HEADER.into(),
                    "203.0.113.7:1111".into(),
                ),
            ],
            ..Request::new("GET", "/robots.txt")
        });
        assert_eq!(robots.status, 200);
        assert_eq!(robots.body, b"User-agent: *\nDisallow: /\n");
        let expected = format!(
            "\"{}\"",
            &gately_core::crypto::sha256_hex(b"User-agent: *\nDisallow: /\n")[..16]
        );
        assert!(robots
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("etag") && value == &expected));

        let favicon = handler.handle(&Request {
            headers: vec![
                ("host".into(), "site.example.com".into()),
                (
                    gately_http::REMOTE_ADDR_HEADER.into(),
                    "203.0.113.7:1111".into(),
                ),
            ],
            ..Request::new("GET", "/favicon.ico")
        });
        assert_eq!(favicon.status, 200);
        assert_eq!(favicon.body, png);
    }
}
