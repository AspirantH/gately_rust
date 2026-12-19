//! 访客审计的纯内存存储，对应 Go `internal/visitors` 的聚合、查询、详情与删除语义。
//!
//! 按任务边界不实现 `visitors.jsonl.gz`、磁盘加载/保存与 mmdb 国家统计：
//! 进程内只保留聚合记录，`info.fileBytes` 恒为 0，且不返回 `savedAt`/`error`。

use crate::config::VisitorSettings;
use gately_iplist as iplist;
use serde::Serialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_DAYS: i64 = 30;
const DEFAULT_MAX: i64 = 10_000;

const MAX_SITES: usize = 12;
const MAX_PATHS: usize = 10;
const MAX_IDENTS: usize = 6;
const MAX_AGENTS: usize = 4;
const MAX_DENY: usize = 8;

const MAX_PATH_LEN: usize = 160;
const MAX_HOST_LEN: usize = 253;
const MAX_UA_LEN: usize = 256;
const MAX_NAME_LEN: usize = 128;
const MAX_METHOD_LEN: usize = 16;
const MAX_DENY_LEN: usize = 32;

const MAX_LIMIT: usize = 200;
const DEFAULT_LIMIT: usize = 50;

/// 一次请求结束时由数据面上报的原始信息。
#[derive(Debug, Clone)]
pub(crate) struct Hit {
    pub addr: IpAddr,
    /// Unix 秒；0 表示使用当前时间。
    pub time: i64,
    pub listener: String,
    pub site: String,
    pub site_name: String,
    pub unmatched: bool,
    pub host: String,
    pub method: String,
    /// 请求路径，不含查询串。
    pub path: String,
    pub status: i64,
    pub deny: String,
    pub bytes: i64,
    pub user: String,
    pub admin: String,
    pub ua: String,
}

impl Default for Hit {
    fn default() -> Self {
        Self {
            addr: "0.0.0.0".parse().expect("IPv4 零地址可解析"),
            time: 0,
            listener: String::new(),
            site: String::new(),
            site_name: String::new(),
            unmatched: false,
            host: String::new(),
            method: String::new(),
            path: String::new(),
            status: 0,
            deny: String::new(),
            bytes: 0,
            user: String::new(),
            admin: String::new(),
            ua: String::new(),
        }
    }
}

impl Hit {
    #[cfg(test)]
    pub(crate) fn new(addr: IpAddr, time: i64) -> Self {
        Self {
            addr,
            time,
            ..Self::default()
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Day {
    pub d: i64,
    pub req: u32,
    pub denied: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SiteStat {
    pub listener: String,
    pub key: String,
    pub name: String,
    #[serde(skip_serializing_if = "is_false")]
    pub unmatched: bool,
    pub req: u32,
    pub denied: u32,
    pub last: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PathStat {
    pub path: String,
    pub req: u32,
    pub last: i64,
    pub status: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct IdentStat {
    pub name: String,
    pub kind: String,
    pub req: u32,
    pub last: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AgentStat {
    pub ua: String,
    pub req: u32,
    pub last: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Count {
    pub name: String,
    pub n: u32,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LastReq {
    pub time: i64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub deny: String,
    pub site_name: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DayPoint {
    pub day: String,
    pub visitors: usize,
    pub requests: u64,
    pub denied: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SiteRef {
    pub listener: String,
    pub key: String,
    pub name: String,
    #[serde(skip_serializing_if = "is_false")]
    pub unmatched: bool,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub req: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VisitorSummary {
    pub visitors: usize,
    pub requests: u64,
    pub denied: u64,
    pub authed: usize,
    pub banned: usize,
    pub noise: usize,
    #[serde(rename = "new")]
    pub new: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VisitorItem {
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    pub banned: bool,
    pub noise: bool,
    pub first: i64,
    pub last: i64,
    pub requests: u64,
    pub denied: u64,
    pub total_requests: u64,
    pub sites: Vec<SiteRef>,
    pub site_count: usize,
    pub identities: Vec<IdentStat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    pub last_req: LastReq,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct QueryResult {
    pub items: Vec<VisitorItem>,
    pub total: usize,
    pub summary: VisitorSummary,
    pub daily: Vec<DayPoint>,
    pub sites: Vec<SiteRef>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VisitorDetail {
    pub ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    pub banned: bool,
    #[serde(rename = "noiseOnly")]
    pub noise_only: bool,
    pub first: i64,
    pub last: i64,
    pub requests: u64,
    pub denied: u64,
    pub noise: u64,
    pub bytes: i64,
    pub status: [u32; 5],
    pub closed: u32,
    pub deny: Vec<Count>,
    /// 保留期内的原始按天桶（旧到新）；界面主要使用展开后的 `daily`。
    pub days: Vec<Day>,
    pub daily: Vec<DayPoint>,
    pub sites: Vec<SiteStat>,
    pub paths: Vec<PathStat>,
    pub identities: Vec<IdentStat>,
    pub agents: Vec<AgentStat>,
    pub last_req: LastReq,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct VisitorInfo {
    #[serde(flatten)]
    pub settings: VisitorSettings,
    pub count: usize,
    #[serde(rename = "fileBytes")]
    pub file_bytes: u64,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct VisitorQuery {
    pub days: i64,
    pub q: String,
    pub filter: String,
    pub site: String,
    pub sort: String,
    pub offset: usize,
    pub limit: usize,
}

#[derive(Debug, Clone, Default)]
struct Visitor {
    ip: String,
    first: i64,
    last: i64,
    requests: u64,
    denied: u64,
    noise: u64,
    bytes: i64,
    status: [u32; 5],
    closed: u32,
    deny: Vec<Count>,
    days: Vec<Day>,
    sites: Vec<SiteStat>,
    paths: Vec<PathStat>,
    identities: Vec<IdentStat>,
    agents: Vec<AgentStat>,
    last_req: LastReq,
}

impl Visitor {
    fn is_noise(&self) -> bool {
        self.noise >= self.requests && self.identities.is_empty()
    }

    fn keep_tier(&self) -> u8 {
        if !self.identities.is_empty() {
            2
        } else if self.is_noise() {
            0
        } else {
            1
        }
    }

    fn range_counts(&self, from_day: i64) -> (u64, u64) {
        let mut requests = 0;
        let mut denied = 0;
        for day in self.days.iter().rev() {
            if day.d < from_day {
                break;
            }
            requests += u64::from(day.req);
            denied += u64::from(day.denied);
        }
        (requests, denied)
    }

    fn has_kind(&self, kind: &str) -> bool {
        self.identities.iter().any(|item| item.kind == kind)
    }

    fn has_site(&self, site: &str) -> bool {
        self.sites.iter().any(|item| {
            if site == "-" {
                item.unmatched
            } else {
                !item.unmatched && format!("{}/{}", item.listener, item.key) == site
            }
        })
    }

    fn matches(&self, kw: &str, country: Option<&str>) -> bool {
        if contains_fold(&self.ip, kw) || country.is_some_and(|value| contains_fold(value, kw)) {
            return true;
        }
        if contains_fold(&self.last_req.host, kw) || contains_fold(&self.last_req.path, kw) {
            return true;
        }
        self.identities
            .iter()
            .any(|item| contains_fold(&item.name, kw))
            || self.sites.iter().any(|item| contains_fold(&item.name, kw))
            || self.paths.iter().any(|item| contains_fold(&item.path, kw))
            || self.agents.iter().any(|item| contains_fold(&item.ua, kw))
    }

    fn item(
        &self,
        requests: u64,
        denied: u64,
        banned: bool,
        country: Option<String>,
    ) -> VisitorItem {
        let mut sites = self.sites.clone();
        sites.sort_by(|left, right| {
            right
                .req
                .cmp(&left.req)
                .then_with(|| left.listener.cmp(&right.listener))
                .then_with(|| left.key.cmp(&right.key))
        });
        let site_refs = sites
            .iter()
            .take(3)
            .map(|item| SiteRef {
                listener: item.listener.clone(),
                key: item.key.clone(),
                name: item.name.clone(),
                unmatched: item.unmatched,
                req: u64::from(item.req),
            })
            .collect();
        let agent = self
            .agents
            .iter()
            .max_by(|left, right| left.req.cmp(&right.req))
            .map(|item| item.ua.clone());
        VisitorItem {
            ip: self.ip.clone(),
            country,
            banned,
            noise: self.is_noise(),
            first: self.first,
            last: self.last,
            requests,
            denied,
            total_requests: self.requests,
            sites: site_refs,
            site_count: self.sites.len(),
            identities: self.identities.clone(),
            agent,
            last_req: self.last_req.clone(),
        }
    }
}

struct Inner {
    settings: VisitorSettings,
    visitors: HashMap<IpAddr, Visitor>,
}

/// 线程安全的内存访客存储。设置变化时会立即按天数与上限淘汰。
pub(crate) struct VisitorStore {
    mu: Mutex<Inner>,
    active: AtomicBool,
}

impl Default for VisitorStore {
    fn default() -> Self {
        Self::new(VisitorSettings::default())
    }
}

impl VisitorStore {
    pub(crate) fn new(settings: VisitorSettings) -> Self {
        let settings = normalize_settings(settings);
        let active = !settings.disable;
        Self {
            mu: Mutex::new(Inner {
                settings,
                visitors: HashMap::new(),
            }),
            active: AtomicBool::new(active),
        }
    }

    pub(crate) fn info(&self) -> VisitorInfo {
        let inner = self.mu.lock().unwrap_or_else(|error| error.into_inner());
        VisitorInfo {
            settings: inner.settings.clone(),
            count: inner.visitors.len(),
            file_bytes: 0,
        }
    }

    pub(crate) fn apply(&self, settings: VisitorSettings) {
        let settings = normalize_settings(settings);
        self.active.store(!settings.disable, Ordering::Release);
        let mut inner = self.mu.lock().unwrap_or_else(|error| error.into_inner());
        inner.settings = settings;
        prune(&mut inner, now_secs());
        let overflow = inner
            .visitors
            .len()
            .saturating_sub(inner.settings.max as usize);
        if overflow > 0 {
            evict(&mut inner.visitors, overflow);
        }
    }

    pub(crate) fn record(&self, hit: Hit) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let addr = iplist::unmap(hit.addr);
        let now = now_secs();
        let time = if hit.time > 0 { hit.time } else { now };
        let day = day_of(time);
        let denied = !hit.deny.trim().is_empty();
        let mut inner = self.mu.lock().unwrap_or_else(|error| error.into_inner());
        if inner.settings.disable {
            return;
        }
        if !inner.visitors.contains_key(&addr) {
            let max = inner.settings.max.max(1) as usize;
            if inner.visitors.len() >= max {
                evict(&mut inner.visitors, (max / 20).max(1));
            }
        }
        let visitor = inner.visitors.entry(addr).or_insert_with(|| Visitor {
            ip: addr.to_string(),
            first: time,
            ..Visitor::default()
        });
        visitor.last = visitor.last.max(time);
        visitor.requests = visitor.requests.saturating_add(1);
        if denied {
            visitor.denied = visitor.denied.saturating_add(1);
        }
        if denied || hit.unmatched {
            visitor.noise = visitor.noise.saturating_add(1);
        }
        if hit.bytes > 0 {
            visitor.bytes = visitor.bytes.saturating_add(hit.bytes);
        }
        let class = hit.status / 100;
        if (1..=5).contains(&class) {
            sat_inc(&mut visitor.status[(class - 1) as usize]);
        }
        if hit.status == 444 {
            sat_inc(&mut visitor.closed);
        }
        if denied {
            add_count(&mut visitor.deny, clip(&hit.deny, MAX_DENY_LEN));
        }
        add_day(&mut visitor.days, day, denied);
        add_site(visitor, &hit, time, denied);
        let path = if hit.path.is_empty() { "/" } else { &hit.path };
        add_path(
            &mut visitor.paths,
            clip(path, MAX_PATH_LEN),
            time,
            hit.status,
        );
        if !hit.user.trim().is_empty() {
            add_ident(&mut visitor.identities, &hit.user, "user", time);
        }
        if !hit.admin.trim().is_empty() {
            add_ident(&mut visitor.identities, &hit.admin, "admin", time);
        }
        if !hit.ua.trim().is_empty() {
            add_agent(&mut visitor.agents, &hit.ua, time);
        }
        if time >= visitor.last_req.time {
            visitor.last_req = LastReq {
                time,
                method: clip(&hit.method, MAX_METHOD_LEN),
                host: clip(&hit.host, MAX_HOST_LEN),
                path: clip(path, MAX_PATH_LEN),
                status: hit.status,
                deny: clip(&hit.deny, MAX_DENY_LEN),
                site_name: clip(&hit.site_name, MAX_NAME_LEN),
            };
        }
    }

    pub(crate) fn delete(&self, addrs: &[IpAddr]) -> usize {
        let mut inner = self.mu.lock().unwrap_or_else(|error| error.into_inner());
        let mut deleted = 0;
        for addr in addrs {
            if inner.visitors.remove(&iplist::unmap(*addr)).is_some() {
                deleted += 1;
            }
        }
        deleted
    }

    pub(crate) fn clear(&self) -> usize {
        let mut inner = self.mu.lock().unwrap_or_else(|error| error.into_inner());
        let count = inner.visitors.len();
        inner.visitors.clear();
        count
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let inner = self.mu.lock().unwrap_or_else(|error| error.into_inner());
        inner.visitors.len()
    }

    pub(crate) fn query(
        &self,
        query: VisitorQuery,
        banned: &dyn Fn(IpAddr) -> bool,
    ) -> QueryResult {
        let (snapshot, settings, now) = {
            let inner = self.mu.lock().unwrap_or_else(|error| error.into_inner());
            (
                inner.visitors.values().cloned().collect::<Vec<_>>(),
                inner.settings.clone(),
                now_secs(),
            )
        };
        let today = day_of(now);
        let span = if query.days <= 0 || query.days > settings.days {
            settings.days.max(1)
        } else {
            query.days
        };
        let from_day = today - span + 1;
        let from_sec = now - now.rem_euclid(86_400);
        let kw = query.q.trim().to_ascii_lowercase();
        let filter = query.filter.as_str();
        let site_filter = query.site.as_str();

        let mut result = QueryResult {
            daily: (0..span)
                .map(|offset| DayPoint {
                    day: format_day(from_day + offset),
                    ..DayPoint::default()
                })
                .collect(),
            ..QueryResult::default()
        };

        let mut site_seen: HashMap<(String, String, bool), usize> = HashMap::new();
        for visitor in &snapshot {
            for site in &visitor.sites {
                let id = if site.unmatched {
                    (String::new(), String::new(), true)
                } else {
                    (site.listener.clone(), site.key.clone(), false)
                };
                if let Some(index) = site_seen.get(&id) {
                    result.sites[*index].req += u64::from(site.req);
                    continue;
                }
                site_seen.insert(id, result.sites.len());
                result.sites.push(SiteRef {
                    listener: site.listener.clone(),
                    key: site.key.clone(),
                    name: site.name.clone(),
                    unmatched: site.unmatched,
                    req: u64::from(site.req),
                });
            }
        }
        result.sites.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.key.cmp(&right.key))
        });

        let mut candidates = Vec::new();
        for visitor in snapshot {
            let (requests, denied) = visitor.range_counts(from_day);
            if requests == 0 || visitor.last < from_sec {
                continue;
            }
            if !site_filter.is_empty() && !visitor.has_site(site_filter) {
                continue;
            }
            match filter {
                "denied" if denied == 0 => continue,
                "authed" if !visitor.has_kind("user") => continue,
                "admin" if !visitor.has_kind("admin") => continue,
                "noise" if !visitor.is_noise() => continue,
                _ => {}
            }
            let addr = visitor.ip.parse::<IpAddr>().unwrap_or_else(|_| {
                // Visitor 的 IP 来自 IpAddr::to_string，正常情况下不会走到这里。
                "0.0.0.0".parse().unwrap()
            });
            let is_banned = banned(addr);
            if filter == "banned" && !is_banned {
                continue;
            }
            let country = visitor_country(addr);
            if !kw.is_empty()
                && !visitor.matches(&kw, country.as_deref())
                && !country
                    .as_deref()
                    .is_some_and(|value| contains_fold(value, &kw))
            {
                continue;
            }
            result.summary.visitors += 1;
            result.summary.requests += requests;
            result.summary.denied += denied;
            if visitor.has_kind("user") {
                result.summary.authed += 1;
            }
            if is_banned {
                result.summary.banned += 1;
            }
            if visitor.is_noise() {
                result.summary.noise += 1;
            }
            if visitor.first >= from_sec {
                result.summary.new += 1;
            }
            for day in visitor.days.iter().rev() {
                if day.d < from_day {
                    break;
                }
                if let Ok(index) = usize::try_from(day.d - from_day) {
                    if let Some(point) = result.daily.get_mut(index) {
                        point.visitors += 1;
                        point.requests += u64::from(day.req);
                        point.denied += u64::from(day.denied);
                    }
                }
            }
            candidates.push((visitor, requests, denied, is_banned, country));
        }

        candidates.sort_by(|left, right| {
            let order = match query.sort.as_str() {
                "first" => right.0.first.cmp(&left.0.first),
                "requests" => right.1.cmp(&left.1),
                "denied" => right.2.cmp(&left.2),
                _ => right.0.last.cmp(&left.0.last),
            };
            order
                .then_with(|| right.0.last.cmp(&left.0.last))
                .then_with(|| left.0.ip.cmp(&right.0.ip))
        });
        result.total = candidates.len();
        let limit = if query.limit == 0 || query.limit > MAX_LIMIT {
            DEFAULT_LIMIT
        } else {
            query.limit
        };
        result.items = candidates
            .into_iter()
            .skip(query.offset)
            .take(limit)
            .map(|(visitor, requests, denied, is_banned, country)| {
                visitor.item(requests, denied, is_banned, country)
            })
            .collect();
        result
    }

    pub(crate) fn detail(
        &self,
        addr: IpAddr,
        banned: &dyn Fn(IpAddr) -> bool,
    ) -> Option<VisitorDetail> {
        let (visitor, days) = {
            let inner = self.mu.lock().unwrap_or_else(|error| error.into_inner());
            let visitor = inner.visitors.get(&iplist::unmap(addr))?.clone();
            (visitor, inner.settings.days.max(1))
        };
        let now = now_secs();
        let today = day_of(now);
        let from_day = today - days + 1;
        let mut detail = VisitorDetail {
            ip: visitor.ip.clone(),
            country: visitor_country(addr),
            banned: banned(iplist::unmap(addr)),
            noise_only: visitor.is_noise(),
            first: visitor.first,
            last: visitor.last,
            requests: visitor.requests,
            denied: visitor.denied,
            noise: visitor.noise,
            bytes: visitor.bytes,
            status: visitor.status,
            closed: visitor.closed,
            deny: visitor.deny.clone(),
            days: visitor
                .days
                .iter()
                .filter(|day| day.d >= from_day)
                .cloned()
                .collect(),
            daily: (0..days)
                .map(|offset| DayPoint {
                    day: format_day(from_day + offset),
                    ..DayPoint::default()
                })
                .collect(),
            sites: visitor.sites.clone(),
            paths: visitor.paths.clone(),
            identities: visitor.identities.clone(),
            agents: visitor.agents.clone(),
            last_req: visitor.last_req.clone(),
        };
        for day in &visitor.days {
            if let Ok(index) = usize::try_from(day.d - from_day) {
                if let Some(point) = detail.daily.get_mut(index) {
                    point.visitors = 1;
                    point.requests += u64::from(day.req);
                    point.denied += u64::from(day.denied);
                }
            }
        }
        detail.sites.sort_by(|left, right| {
            right
                .req
                .cmp(&left.req)
                .then_with(|| left.key.cmp(&right.key))
        });
        detail.paths.sort_by(|left, right| {
            right
                .req
                .cmp(&left.req)
                .then_with(|| left.path.cmp(&right.path))
        });
        detail.identities.sort_by(|left, right| {
            right
                .req
                .cmp(&left.req)
                .then_with(|| left.name.cmp(&right.name))
        });
        detail.agents.sort_by(|left, right| {
            right
                .req
                .cmp(&left.req)
                .then_with(|| left.ua.cmp(&right.ua))
        });
        detail.deny.sort_by(|left, right| {
            right
                .n
                .cmp(&left.n)
                .then_with(|| left.name.cmp(&right.name))
        });
        Some(detail)
    }
}

/// 本地地址返回 `LAN`；非本地地址没有 mmdb，省略 `country` 而不编造。
pub(crate) fn visitor_country(addr: IpAddr) -> Option<String> {
    let local = match iplist::unmap(addr) {
        IpAddr::V4(value) => {
            value.is_private()
                || value.is_link_local()
                || value.is_loopback()
                || value.is_unspecified()
        }
        IpAddr::V6(value) => {
            value.is_loopback()
                || value.is_unique_local()
                || value.is_unicast_link_local()
                || value.is_unspecified()
        }
    };
    local.then(|| "LAN".to_owned())
}

fn normalize_settings(mut settings: VisitorSettings) -> VisitorSettings {
    let disable = settings.disable;
    if settings.normalize().is_err() {
        settings = VisitorSettings {
            disable,
            days: DEFAULT_DAYS,
            max: DEFAULT_MAX,
        };
        let _ = settings.normalize();
    }
    settings.days = settings.days.clamp(1, 180);
    settings.max = settings.max.clamp(100, 100_000);
    settings
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

fn day_of(sec: i64) -> i64 {
    sec.div_euclid(86_400)
}

/// 日期编号转 UTC `YYYY-MM-DD`，避免为此引入 chrono 等第三方依赖。
fn format_day(day: i64) -> String {
    let z = day + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = if m <= 2 { year + 1 } else { year };
    format!("{year:04}-{m:02}-{d:02}")
}

fn clip(value: &str, limit: usize) -> String {
    let mut end = limit.min(value.len());
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end]
        .chars()
        .filter(|character| !character.is_control())
        .collect()
}

fn contains_fold(value: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    value.to_ascii_lowercase().contains(needle)
}

fn sat_inc(value: &mut u32) {
    *value = value.saturating_add(1);
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn add_count(list: &mut Vec<Count>, name: String) {
    if let Some(entry) = list.iter_mut().find(|entry| entry.name == name) {
        sat_inc(&mut entry.n);
    } else if list.len() < MAX_DENY {
        list.push(Count { name, n: 1 });
    }
}

fn add_day(days: &mut Vec<Day>, day: i64, denied: bool) {
    let index = days.partition_point(|entry| entry.d < day);
    if index < days.len() && days[index].d == day {
        sat_inc(&mut days[index].req);
        if denied {
            sat_inc(&mut days[index].denied);
        }
        return;
    }
    days.insert(
        index,
        Day {
            d: day,
            req: 1,
            denied: if denied { 1 } else { 0 },
        },
    );
}

fn replace_index<T>(items: &[T], req: impl Fn(&T) -> u32, last: impl Fn(&T) -> i64) -> usize {
    let mut best = 0;
    for index in 1..items.len() {
        if req(&items[index]) < req(&items[best])
            || (req(&items[index]) == req(&items[best]) && last(&items[index]) < last(&items[best]))
        {
            best = index;
        }
    }
    best
}

fn add_site(visitor: &mut Visitor, hit: &Hit, now: i64, denied: bool) {
    if let Some(site) = visitor.sites.iter_mut().find(|site| {
        site.listener == hit.listener && site.key == hit.site && site.unmatched == hit.unmatched
    }) {
        sat_inc(&mut site.req);
        if denied {
            sat_inc(&mut site.denied);
        }
        site.last = now;
        site.name = clip(&hit.site_name, MAX_NAME_LEN);
        return;
    }
    let site = SiteStat {
        listener: clip(&hit.listener, MAX_NAME_LEN),
        key: clip(&hit.site, MAX_NAME_LEN),
        name: clip(&hit.site_name, MAX_NAME_LEN),
        unmatched: hit.unmatched,
        req: 1,
        denied: if denied { 1 } else { 0 },
        last: now,
    };
    if visitor.sites.len() < MAX_SITES {
        visitor.sites.push(site);
    } else {
        let index = replace_index(&visitor.sites, |item| item.req, |item| item.last);
        visitor.sites[index] = site;
    }
}

fn add_path(paths: &mut Vec<PathStat>, path: String, now: i64, status: i64) {
    if let Some(entry) = paths.iter_mut().find(|entry| entry.path == path) {
        sat_inc(&mut entry.req);
        entry.last = now;
        entry.status = status;
        return;
    }
    let entry = PathStat {
        path,
        req: 1,
        last: now,
        status,
    };
    if paths.len() < MAX_PATHS {
        paths.push(entry);
    } else {
        let index = replace_index(paths, |item| item.req, |item| item.last);
        paths[index] = entry;
    }
}

fn add_ident(idents: &mut Vec<IdentStat>, name: &str, kind: &str, now: i64) {
    let name = clip(name, MAX_NAME_LEN);
    if let Some(entry) = idents
        .iter_mut()
        .find(|entry| entry.name == name && entry.kind == kind)
    {
        sat_inc(&mut entry.req);
        entry.last = now;
        return;
    }
    let entry = IdentStat {
        name,
        kind: kind.to_owned(),
        req: 1,
        last: now,
    };
    if idents.len() < MAX_IDENTS {
        idents.push(entry);
    } else {
        let index = replace_index(idents, |item| item.req, |item| item.last);
        idents[index] = entry;
    }
}

fn add_agent(agents: &mut Vec<AgentStat>, ua: &str, now: i64) {
    let ua = clip(ua, MAX_UA_LEN);
    if let Some(entry) = agents.iter_mut().find(|entry| entry.ua == ua) {
        sat_inc(&mut entry.req);
        entry.last = now;
        return;
    }
    let entry = AgentStat {
        ua,
        req: 1,
        last: now,
    };
    if agents.len() < MAX_AGENTS {
        agents.push(entry);
    } else {
        let index = replace_index(agents, |item| item.req, |item| item.last);
        agents[index] = entry;
    }
}

fn prune(inner: &mut Inner, now: i64) {
    let days = inner.settings.days.max(1);
    let cut_sec = now.saturating_sub(days.saturating_mul(86_400));
    let cut_day = day_of(now) - days + 1;
    inner.visitors.retain(|_, visitor| visitor.last >= cut_sec);
    for visitor in inner.visitors.values_mut() {
        visitor.days.retain(|day| day.d >= cut_day);
    }
}

fn evict(visitors: &mut HashMap<IpAddr, Visitor>, count: usize) {
    if count == 0 || visitors.is_empty() {
        return;
    }
    let mut candidates = visitors
        .iter()
        .map(|(addr, visitor)| (*addr, visitor.keep_tier(), visitor.last, visitor.ip.clone()))
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        left.1
            .cmp(&right.1)
            .then_with(|| left.2.cmp(&right.2))
            .then_with(|| left.3.cmp(&right.3))
    });
    for (addr, _, _, _) in candidates.into_iter().take(count) {
        visitors.remove(&addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(addr: &str, time: i64) -> Hit {
        Hit {
            addr: addr.parse().unwrap(),
            time,
            listener: "l1".into(),
            site: "s1".into(),
            site_name: "Site".into(),
            host: "app.test".into(),
            method: "GET".into(),
            path: "/probe".into(),
            status: 200,
            bytes: 10,
            ua: "test-agent".into(),
            ..Hit::default()
        }
    }

    #[test]
    fn record_query_and_detail_cover_go_contract_fields() {
        let store = VisitorStore::default();
        let now = now_secs();
        let mut first = hit("192.0.2.1", now);
        first.ua = "agent-a".into();
        store.record(first.clone());
        store.record(first.clone());
        store.record(hit("192.0.2.2", now));

        let mut denied = hit("192.0.2.3", now);
        denied.status = 403;
        denied.deny = "ip".into();
        denied.unmatched = true;
        store.record(denied);

        let result = store.query(VisitorQuery::default(), &|_| false);
        assert_eq!(result.total, 3);
        assert_eq!(result.summary.visitors, 3);
        assert_eq!(result.summary.requests, 4);
        assert_eq!(result.summary.denied, 1);
        assert_eq!(result.summary.new, 3);
        assert_eq!(result.daily.len(), 30);
        assert_eq!(result.daily.last().unwrap().requests, 4);
        assert_eq!(result.items.len(), 3);
        assert_eq!(result.items[0].total_requests, 2);
        assert_eq!(result.items[0].last_req.path, "/probe");
        assert_eq!(result.sites.len(), 2);

        let by_ip = store.query(
            VisitorQuery {
                q: "192.0.2.3".into(),
                ..VisitorQuery::default()
            },
            &|_| false,
        );
        assert_eq!(by_ip.total, 1);
        assert_eq!(by_ip.items[0].ip, "192.0.2.3");
        let denied_only = store.query(
            VisitorQuery {
                filter: "denied".into(),
                ..VisitorQuery::default()
            },
            &|_| false,
        );
        assert_eq!(denied_only.total, 1);
        assert_eq!(denied_only.summary.denied, 1);

        let detail = store
            .detail("192.0.2.1".parse().unwrap(), &|_| false)
            .unwrap();
        assert_eq!(detail.requests, 2);
        assert_eq!(detail.status[1], 2);
        assert_eq!(detail.daily.len(), 30);
        assert_eq!(detail.daily.last().unwrap().requests, 2);
        assert!(detail.country.is_none());

        let lan = store.detail("127.0.0.1".parse().unwrap(), &|_| false);
        assert!(lan.is_none());
        assert_eq!(
            visitor_country("10.0.0.1".parse().unwrap()).as_deref(),
            Some("LAN")
        );
    }

    #[test]
    fn settings_apply_prunes_days_and_evicts_by_tier() {
        let store = VisitorStore::default();
        let now = now_secs();
        store.record(hit("192.0.2.1", now - 40 * 86_400));
        store.apply(VisitorSettings {
            disable: false,
            days: 7,
            max: 100,
        });
        assert_eq!(store.len(), 0);

        for index in 0..100 {
            let mut entry = hit(&format!("192.0.2.{}", index + 1), now);
            entry.time = now - i64::from(index);
            store.record(entry);
        }
        let mut noise = hit("198.51.100.1", now - 200);
        noise.unmatched = true;
        noise.site.clear();
        store.record(noise);
        // Go 在满员时先按 5% 批量淘汰，再插入新地址，因此会短暂低于上限。
        assert_eq!(store.len(), 96);
        let detail = store
            .detail("198.51.100.1".parse().unwrap(), &|_| false)
            .unwrap();
        assert_eq!(detail.requests, 1);

        for index in 2..=5 {
            store.record(hit(&format!("198.51.100.{index}"), now));
        }
        assert_eq!(store.len(), 100);

        let mut auth = hit("203.0.113.1", now);
        auth.user = "alice".into();
        store.record(auth);
        assert_eq!(store.len(), 96);
        assert!(store
            .detail("203.0.113.1".parse().unwrap(), &|_| false)
            .is_some());
        assert!(store
            .detail("198.51.100.1".parse().unwrap(), &|_| false)
            .is_none());
    }

    #[test]
    fn disable_stops_recording_and_delete_removes_records() {
        let store = VisitorStore::default();
        store.record(hit("192.0.2.1", now_secs()));
        store.apply(VisitorSettings {
            disable: true,
            days: 30,
            max: 100,
        });
        store.record(hit("192.0.2.2", now_secs()));
        assert_eq!(store.len(), 1);
        assert_eq!(store.delete(&["192.0.2.1".parse().unwrap()]), 1);
        assert_eq!(store.len(), 0);

        store.apply(VisitorSettings {
            disable: false,
            days: 30,
            max: 100,
        });
        store.record(hit("192.0.2.2", now_secs()));
        assert_eq!(store.clear(), 1);
    }
}
