//! 按协议、域名、ALPN 与 HTTP 请求头选择分流目标，并在热更新时沿用命中计数。

use crate::config::{route_match_key, HeaderMatch, Route, Rule};
use crate::sniff::{protocol_uses_domains, SniffResult, PROTO_SPA, PROTO_TLS};
use gately_l4proxy::Picker;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

/// 一个分流目标（某条路由或默认目标）的运行时状态。
#[derive(Debug, Clone)]
pub struct Target {
    pub name: String,
    pub hosts: Vec<String>,
    pub port: i32,
    pub proxy_protocol: String,
    pub web: String,
    pub knock: String,
    pub spa: bool,
    pub fallback: bool,
    pub match_key: String,
    pub connections: Arc<AtomicU64>,
}

impl Target {
    pub fn picker(&self) -> Picker {
        Picker::new(self.hosts.clone())
    }
}

#[derive(Debug, Clone)]
struct HeaderCondition {
    name: String,
    pattern: String,
}

#[derive(Debug, Clone)]
struct HeaderRoute {
    conditions: Vec<HeaderCondition>,
    target: Target,
}

impl HeaderRoute {
    fn matches(&self, headers: &HashMap<String, Vec<String>>) -> bool {
        self.conditions.iter().all(|condition| {
            headers.get(&condition.name).is_some_and(|values| {
                values.iter().any(|value| {
                    crate::config::glob_match(&condition.pattern, &value.to_lowercase())
                })
            })
        })
    }
}

#[derive(Debug, Default, Clone)]
struct AlpnBucket {
    by_alpn: HashMap<String, Target>,
    generic: Option<Target>,
    headered: Vec<HeaderRoute>,
}

impl AlpnBucket {
    fn pick(&self, alpn: &[String], headers: &HashMap<String, Vec<String>>) -> Option<&Target> {
        for route in &self.headered {
            if route.matches(headers) {
                return Some(&route.target);
            }
        }
        for protocol in alpn {
            if let Some(target) = self.by_alpn.get(protocol) {
                return Some(target);
            }
        }
        self.generic.as_ref()
    }

    fn add(&mut self, target: Target, alpn: &[String]) {
        if alpn.is_empty() {
            self.generic = Some(target);
            return;
        }
        for protocol in alpn {
            self.by_alpn.insert(protocol.clone(), target.clone());
        }
    }

    fn add_headers(&mut self, target: Target, headers: &[HeaderMatch]) {
        let conditions = headers
            .iter()
            .map(|header| HeaderCondition {
                name: header.name.to_lowercase(),
                pattern: header.value.to_lowercase(),
            })
            .collect();
        self.headered.push(HeaderRoute { conditions, target });
    }
}

#[derive(Debug, Default, Clone)]
struct WildcardRoute {
    suffix: String,
    bucket: AlpnBucket,
}

#[derive(Debug, Default, Clone)]
struct DomainTable {
    exact: HashMap<String, AlpnBucket>,
    wildcard: Vec<WildcardRoute>,
    any: Option<AlpnBucket>,
    all: Option<AlpnBucket>,
}

impl DomainTable {
    fn bucket(&mut self, domain: &str) -> &mut AlpnBucket {
        match domain {
            "" => self.all.get_or_insert_with(AlpnBucket::default),
            "*" => self.any.get_or_insert_with(AlpnBucket::default),
            _ if domain.starts_with("*.") => {
                let suffix = domain[1..].to_owned();
                if let Some(index) = self
                    .wildcard
                    .iter()
                    .position(|route| route.suffix == suffix)
                {
                    return &mut self.wildcard[index].bucket;
                }
                self.wildcard.push(WildcardRoute {
                    suffix,
                    bucket: AlpnBucket::default(),
                });
                &mut self.wildcard.last_mut().expect("刚插入通配路由").bucket
            }
            _ => self.exact.entry(domain.to_owned()).or_default(),
        }
    }

    fn matches(
        &self,
        host: &str,
        alpn: &[String],
        headers: &HashMap<String, Vec<String>>,
    ) -> Option<&Target> {
        if !host.is_empty() {
            if let Some(target) = self
                .exact
                .get(host)
                .and_then(|bucket| bucket.pick(alpn, headers))
            {
                return Some(target);
            }
            for route in &self.wildcard {
                if host.ends_with(&route.suffix) {
                    if let Some(target) = route.bucket.pick(alpn, headers) {
                        return Some(target);
                    }
                }
            }
            if let Some(target) = self
                .any
                .as_ref()
                .and_then(|bucket| bucket.pick(alpn, headers))
            {
                return Some(target);
            }
        }
        self.all
            .as_ref()
            .and_then(|bucket| bucket.pick(alpn, headers))
    }
}

/// 路由表。新连接读取一次当前表，热更新替换整张表而不打断已有连接。
#[derive(Debug, Clone)]
pub struct Router {
    domains: HashMap<String, DomainTable>,
    others: HashMap<String, Target>,
    pub fallback: Option<Target>,
    pub targets: Vec<Target>,
    pub want_headers: HashSet<String>,
}

impl Router {
    pub fn new(rule: &Rule) -> Self {
        let mut router = Self {
            domains: HashMap::new(),
            others: HashMap::new(),
            fallback: None,
            targets: Vec::new(),
            want_headers: HashSet::new(),
        };
        for route in &rule.routes {
            let target = Target {
                name: route.name.clone(),
                hosts: route.target_addresses.clone(),
                port: route.target_port,
                proxy_protocol: route.proxy_protocol.clone(),
                web: route.target_web.clone(),
                knock: route.knock.clone(),
                spa: route.protocol == PROTO_SPA,
                fallback: false,
                match_key: route_match_key(route),
                connections: Arc::new(AtomicU64::new(0)),
            };
            router.targets.push(target.clone());
            if route.disabled {
                continue;
            }
            let protocol = route_protocol(route);
            if !protocol_uses_domains(protocol) {
                router.others.entry(protocol.to_owned()).or_insert(target);
                continue;
            }
            let table = router.domains.entry(protocol.to_owned()).or_default();
            let domains: Vec<String> = if route.domains.is_empty() {
                vec![String::new()]
            } else {
                route.domains.clone()
            };
            for domain in domains {
                if route.headers.is_empty() {
                    table.bucket(&domain).add(target.clone(), &route.alpn);
                } else {
                    table
                        .bucket(&domain)
                        .add_headers(target.clone(), &route.headers);
                }
            }
            for header in &route.headers {
                router.want_headers.insert(header.name.to_lowercase());
            }
        }
        for table in router.domains.values_mut() {
            table
                .wildcard
                .sort_by_key(|route| Reverse(route.suffix.len()));
        }
        if !rule.target_addresses.is_empty() || !rule.target_web.is_empty() {
            router.fallback = Some(Target {
                name: String::new(),
                hosts: rule.target_addresses.clone(),
                port: 0,
                proxy_protocol: rule.proxy_protocol.clone(),
                web: rule.target_web.clone(),
                knock: String::new(),
                spa: false,
                fallback: true,
                match_key: String::new(),
                connections: Arc::new(AtomicU64::new(0)),
            });
        }
        router
    }

    /// 让热更新后的路由沿用旧表的命中计数。新表与旧表直接共享同一个计数器，
    /// 热更新前开始、仍在使用旧表的连接继续累加时也 reflected 在新表快照中。
    pub fn inherit_counts(&mut self, previous: &Router) {
        let mut old: HashMap<&str, Vec<Arc<AtomicU64>>> = HashMap::new();
        for target in &previous.targets {
            old.entry(target.match_key.as_str())
                .or_default()
                .push(Arc::clone(&target.connections));
        }
        let mut assignments = Vec::new();
        for target in &mut self.targets {
            if let Some(list) = old.get_mut(target.match_key.as_str()) {
                if let Some(counter) = list.first().cloned() {
                    target.connections = Arc::clone(&counter);
                    assignments.push((target.match_key.clone(), counter));
                    list.remove(0);
                }
            }
        }
        // 匹配表持有的是 Target 的副本，必须同步计数器的 Arc，否则连接在匹配表中累加、
        // 快照却从 targets 读取，热更新后计数会看起来被清零。
        for (key, counter) in assignments {
            self.set_counter(&key, &counter);
        }
        if let (Some(new), Some(old)) = (&mut self.fallback, previous.fallback.as_ref()) {
            new.connections = Arc::clone(&old.connections);
        }
    }

    fn set_counter(&mut self, key: &str, counter: &Arc<AtomicU64>) {
        for target in &mut self.targets {
            if target.match_key == key {
                target.connections = Arc::clone(counter);
            }
        }
        for target in self.others.values_mut() {
            if target.match_key == key {
                target.connections = Arc::clone(counter);
            }
        }
        for table in self.domains.values_mut() {
            let mut buckets: Vec<&mut AlpnBucket> = table.exact.values_mut().collect();
            buckets.extend(table.wildcard.iter_mut().map(|route| &mut route.bucket));
            if let Some(bucket) = table.any.as_mut() {
                buckets.push(bucket);
            }
            if let Some(bucket) = table.all.as_mut() {
                buckets.push(bucket);
            }
            for bucket in buckets {
                if let Some(target) = bucket.generic.as_mut() {
                    if target.match_key == key {
                        target.connections = Arc::clone(counter);
                    }
                }
                for target in bucket.by_alpn.values_mut() {
                    if target.match_key == key {
                        target.connections = Arc::clone(counter);
                    }
                }
                for route in &mut bucket.headered {
                    if route.target.match_key == key {
                        route.target.connections = Arc::clone(counter);
                    }
                }
            }
        }
    }

    /// 按识别结果选择目标；未命中时返回默认目标（可能为 `None`）。
    pub fn matches(&self, result: &SniffResult) -> Option<&Target> {
        let found = if result.proto.is_empty() {
            None
        } else if protocol_uses_domains(result.proto) {
            self.domains
                .get(result.proto)
                .and_then(|table| table.matches(&result.host, &result.alpn, &result.headers))
        } else {
            self.others.get(result.proto)
        };
        found.or(self.fallback.as_ref())
    }
}

fn route_protocol(route: &Route) -> &str {
    if route.protocol.is_empty() {
        PROTO_TLS
    } else {
        &route.protocol
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(routes: Vec<Route>) -> Rule {
        Rule {
            protocols: vec!["tcp".into()],
            listen_ports: "443".into(),
            target_addresses: vec!["127.0.0.9".into()],
            routes,
            ..Rule::default()
        }
    }

    #[test]
    fn matches_exact_wildcard_and_fallback() {
        let mut config = rule(vec![
            Route {
                name: "exact".into(),
                domains: vec!["VPN.example.com.".into()],
                target_addresses: vec!["127.0.0.1".into()],
                ..Route::default()
            },
            Route {
                name: "wild".into(),
                domains: vec!["*.example.com".into()],
                target_addresses: vec!["127.0.0.2".into()],
                ..Route::default()
            },
            Route {
                name: "deep".into(),
                domains: vec!["*.home.example.com".into()],
                target_addresses: vec!["127.0.0.3".into()],
                ..Route::default()
            },
            Route {
                name: "any".into(),
                domains: vec!["*".into()],
                target_addresses: vec!["127.0.0.4".into()],
                ..Route::default()
            },
        ]);
        config.validate().unwrap();
        let router = Router::new(&config);
        for (host, want) in [
            ("vpn.example.com", "exact"),
            ("a.example.com", "wild"),
            ("a.b.example.com", "wild"),
            ("nas.home.example.com", "deep"),
            ("example.com", "any"),
            ("other.org", "any"),
        ] {
            let result = SniffResult {
                proto: PROTO_TLS,
                host: host.into(),
                ..SniffResult::default()
            };
            assert_eq!(
                router.matches(&result).map(|target| target.name.as_str()),
                Some(want)
            );
        }
        let empty = SniffResult {
            proto: PROTO_TLS,
            ..SniffResult::default()
        };
        assert!(router.matches(&empty).unwrap().fallback);
    }

    #[test]
    fn matches_alpn_and_header_routes() {
        let mut config = rule(vec![
            Route {
                name: "web".into(),
                protocol: "tls".into(),
                domains: vec!["*.example.com".into()],
                target_addresses: vec!["x".into()],
                ..Route::default()
            },
            Route {
                name: "h2".into(),
                protocol: "tls".into(),
                domains: vec!["*.example.com".into()],
                alpn: vec!["h2".into()],
                target_addresses: vec!["x".into()],
                ..Route::default()
            },
            Route {
                name: "curl".into(),
                protocol: "http".into(),
                headers: vec![HeaderMatch {
                    name: "user-agent".into(),
                    value: "curl/*".into(),
                }],
                target_addresses: vec!["x".into()],
                ..Route::default()
            },
            Route {
                name: "http-all".into(),
                protocol: "http".into(),
                target_addresses: vec!["x".into()],
                ..Route::default()
            },
        ]);
        config.validate().unwrap();
        let router = Router::new(&config);
        let result = SniffResult {
            proto: PROTO_TLS,
            host: "a.example.com".into(),
            alpn: vec!["h2".into()],
            ..SniffResult::default()
        };
        assert_eq!(router.matches(&result).unwrap().name, "h2");
        let mut headers = HashMap::new();
        headers.insert("user-agent".into(), vec!["CURL/8.4".into()]);
        let result = SniffResult {
            proto: "http",
            headers,
            ..SniffResult::default()
        };
        assert_eq!(router.matches(&result).unwrap().name, "curl");
    }

    #[test]
    fn skipped_disabled_routes_keep_counter_slot() {
        let mut config = rule(vec![Route {
            name: "off".into(),
            protocol: "ssh".into(),
            target_addresses: vec!["x".into()],
            disabled: true,
            ..Route::default()
        }]);
        config.validate().unwrap();
        let router = Router::new(&config);
        assert_eq!(router.targets.len(), 1);
        assert!(
            router
                .matches(&SniffResult {
                    proto: "ssh",
                    ..SniffResult::default()
                })
                .unwrap()
                .fallback
        );
    }
}
