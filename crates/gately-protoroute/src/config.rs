//! 配置模型、默认值、规范化与校验，字段与 Go `config.go` 一一对应。

use crate::sniff::{is_route_protocol, protocol_uses_domains, PROTO_SPA, PROTO_TLS};
use gately_iplist::Access as IpAccess;
use gately_knockgate::default_registry;
use gately_l4proxy as l4;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// 视图与提交时代表隐藏密码的占位符，与 Go `crud.SecretMask` 一致。
pub const SECRET_MASK: &str = "********";

const MIN_SNIFF_TIMEOUT: f64 = 0.1;
const MAX_SNIFF_TIMEOUT: f64 = 60.0;
const MAX_GROUP_LEN: usize = 64;
const MAX_ROUTE_HEADERS: usize = 4;
const MAX_HEADER_PATTERN_LEN: usize = 128;
const MAX_HEADER_PATTERN_STARS: usize = 4;

/// 一条协议分流规则。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Rule {
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub group: String,
    pub protocols: Vec<String>,
    pub listen_address: String,
    pub listen_ports: String,
    pub auto_firewall: bool,
    pub routes: Vec<Route>,
    pub target_addresses: Vec<String>,
    pub target_ports: String,
    pub proxy_protocol: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_web: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub upstream_proxy: String,
    pub sniff_timeout: f64,
    pub max_connections: i32,
    pub max_conns_per_source: i32,
    pub ip_mode: String,
    pub ip_list: Vec<String>,
    pub ip_sets: Vec<String>,
    pub ip_deny_list: Vec<String>,
    pub ip_deny_sets: Vec<String>,
    pub knock: String,
    pub remark: String,
}

impl Default for Rule {
    fn default() -> Self {
        Self {
            key: String::new(),
            name: String::new(),
            enable: false,
            group: String::new(),
            protocols: Vec::new(),
            listen_address: String::new(),
            listen_ports: String::new(),
            auto_firewall: false,
            routes: Vec::new(),
            target_addresses: Vec::new(),
            target_ports: String::new(),
            proxy_protocol: String::new(),
            target_web: String::new(),
            upstream_proxy: String::new(),
            sniff_timeout: 0.0,
            max_connections: 0,
            max_conns_per_source: 0,
            ip_mode: String::new(),
            ip_list: Vec::new(),
            ip_sets: Vec::new(),
            ip_deny_list: Vec::new(),
            ip_deny_sets: Vec::new(),
            knock: String::new(),
            remark: String::new(),
        }
    }
}

impl Rule {
    /// 把 camelCase 镜像字段转换为访问控制过滤器使用的结构。
    pub fn access(&self) -> IpAccess {
        IpAccess {
            ip_mode: self.ip_mode.clone(),
            ip_list: self.ip_list.clone(),
            ip_sets: self.ip_sets.clone(),
            ip_deny_list: self.ip_deny_list.clone(),
            ip_deny_sets: self.ip_deny_sets.clone(),
            knock: self.knock.clone(),
        }
    }

    /// 把规范化后的访问控制结构写回镜像字段。
    pub fn set_access(&mut self, access: IpAccess) {
        self.ip_mode = access.ip_mode;
        self.ip_list = access.ip_list;
        self.ip_sets = access.ip_sets;
        self.ip_deny_list = access.ip_deny_list;
        self.ip_deny_sets = access.ip_deny_sets;
        self.knock = access.knock;
    }

    /// 校验并规范化整条规则，错误文本与 Go 版保持一致。
    pub fn validate(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_owned();
        normalize_group(&mut self.group)?;
        self.listen_address = self
            .listen_address
            .trim()
            .trim_matches(['[', ']'])
            .to_owned();
        if self.protocols.is_empty() {
            return Err("至少选择一种协议".into());
        }
        let mut seen = HashSet::new();
        for protocol in &self.protocols {
            if !matches!(protocol.as_str(), "tcp" | "tcp4" | "tcp6") {
                return Err(format!("协议分流仅支持 TCP，不支持 {protocol:?}"));
            }
            if !seen.insert(protocol.clone()) {
                return Err(format!("协议 {protocol:?} 重复"));
            }
        }
        if !self.listen_address.is_empty()
            && self.listen_address.parse::<std::net::IpAddr>().is_err()
        {
            return Err(format!("监听地址 {:?} 不是有效 IP", self.listen_address));
        }
        self.target_web = self.target_web.trim().to_owned();
        if !self.target_web.is_empty()
            && (!l4::clean_targets(&self.target_addresses).is_empty()
                || !self.target_ports.trim().is_empty()
                || !self.proxy_protocol.is_empty())
        {
            return Err(
                "默认目标选择本机 Web 监听时，不能再填写目标地址、目标端口或 PROXY 协议".into(),
            );
        }
        let (targets, port) = l4::split_targets(&self.target_addresses)?;
        self.target_ports = l4::merge_target_ports(&self.target_ports, port)?;
        self.target_addresses = targets;
        l4::map_ports(&self.listen_ports, &self.target_ports)?;
        l4::validate_proxy_protocol(&self.proxy_protocol)?;
        self.upstream_proxy = prepare_proxy(&self.upstream_proxy)?;
        if self.sniff_timeout != 0.0
            && (self.sniff_timeout < MIN_SNIFF_TIMEOUT || self.sniff_timeout > MAX_SNIFF_TIMEOUT)
        {
            return Err(format!(
                "识别超时需为 0（使用默认 5 秒）或 {MIN_SNIFF_TIMEOUT}～{MAX_SNIFF_TIMEOUT} 秒"
            ));
        }
        if self.max_connections < 0 || self.max_conns_per_source < 0 {
            return Err("连接数不能为负数".into());
        }
        if self.routes.is_empty() && self.target_addresses.is_empty() && self.target_web.is_empty()
        {
            return Err("至少添加一条路由或填写默认目标".into());
        }
        let mut access = self.access();
        access.normalize().map_err(|error| error.0)?;
        self.set_access(access);
        self.validate_routes()?;
        Ok(())
    }

    fn validate_routes(&mut self) -> Result<(), String> {
        #[derive(Default)]
        struct Owners {
            generic: String,
            alpn: HashMap<String, String>,
            headers: HashMap<String, String>,
        }
        let mut domain_owner: HashMap<String, Owners> = HashMap::new();
        let mut proto_owner: HashMap<String, String> = HashMap::new();
        for index in 0..self.routes.len() {
            let route = &mut self.routes[index];
            route.name = route.name.trim().to_owned();
            let label = if route.name.is_empty() {
                format!("第 {} 条路由", index + 1)
            } else {
                route.name.clone()
            };
            route.protocol = route.protocol.trim().to_lowercase();
            if route.protocol.is_empty() {
                route.protocol = PROTO_TLS.to_owned();
            }
            if !is_route_protocol(&route.protocol) {
                return Err(format!("{label}: 不支持的协议 {:?}", route.protocol));
            }
            let domains =
                clean_route_domains(&route.domains).map_err(|error| format!("{label}: {error}"))?;
            let alpn = clean_alpn(&route.alpn).map_err(|error| format!("{label}: {error}"))?;
            let headers =
                clean_headers(&route.headers).map_err(|error| format!("{label}: {error}"))?;
            if route.protocol != "http" && !headers.is_empty() {
                return Err(format!("{label}: 只有 HTTP 路由可以填写请求头条件"));
            }
            route.headers = headers.clone();
            if !protocol_uses_domains(&route.protocol) && !domains.is_empty() {
                return Err(format!(
                    "{label}: 只有 TLS、HTTP 与 Minecraft 路由可以填写域名"
                ));
            }
            if route.protocol != PROTO_TLS && !alpn.is_empty() {
                return Err(format!("{label}: 只有 TLS 路由可以填写 ALPN"));
            }
            route.domains = domains.clone();
            route.alpn = alpn.clone();

            if !route.disabled {
                if protocol_uses_domains(&route.protocol) {
                    let keys = if domains.is_empty() {
                        vec![String::new()]
                    } else {
                        domains.clone()
                    };
                    for domain in keys {
                        let key = format!("{} {}", route.protocol, domain);
                        let owners = domain_owner.entry(key).or_default();
                        if !headers.is_empty() {
                            let header_key = headers_key(&headers);
                            if let Some(previous) = owners.headers.get(&header_key) {
                                return Err(header_conflict_error(&domain, previous, &label));
                            }
                            owners.headers.insert(header_key, label.clone());
                            continue;
                        }
                        if alpn.is_empty() {
                            if !owners.generic.is_empty() {
                                return Err(conflict_error(&domain, "", &owners.generic, &label));
                            }
                            owners.generic = label.clone();
                            continue;
                        }
                        for protocol in &alpn {
                            if let Some(previous) = owners.alpn.get(protocol) {
                                return Err(conflict_error(&domain, protocol, previous, &label));
                            }
                            owners.alpn.insert(protocol.clone(), label.clone());
                        }
                    }
                } else if let Some(previous) =
                    proto_owner.insert(route.protocol.clone(), label.clone())
                {
                    return Err(format!(
                        "{previous} 与 {label} 匹配同一协议，每种协议只能有一条路由"
                    ));
                }
            }

            route.knock = route.knock.trim().to_owned();
            if route.protocol == PROTO_SPA {
                if !l4::clean_targets(&route.target_addresses).is_empty()
                    || route.target_port != 0
                    || !route.proxy_protocol.is_empty()
                {
                    return Err(format!(
                        "{label}: 敲门路由把报文交给端口敲门模块处理，不能填写目标"
                    ));
                }
                if !route.knock.is_empty() {
                    return Err(format!("{label}: 敲门路由本身不能要求敲门"));
                }
                route.target_addresses.clear();
                route.target_web.clear();
                continue;
            }
            route.target_web = route.target_web.trim().to_owned();
            if !route.target_web.is_empty() {
                if !l4::clean_targets(&route.target_addresses).is_empty()
                    || route.target_port != 0
                    || !route.proxy_protocol.is_empty()
                {
                    return Err(format!(
                        "{label}: 选择本机 Web 监听时，不能再填写目标地址、目标端口或 PROXY 协议"
                    ));
                }
                route.target_addresses.clear();
                continue;
            }
            let (targets, port) = l4::split_targets(&route.target_addresses)
                .map_err(|error| format!("{label}: {error}"))?;
            route.target_addresses = targets;
            if route.target_addresses.is_empty() {
                return Err(format!("{label}: 至少填写一个目标地址"));
            }
            if route.target_port < 0 || route.target_port > 65535 {
                return Err(format!("{label}: 无效端口 {}", route.target_port));
            }
            route.target_port = l4::merge_target_port(route.target_port as u16, port)
                .map_err(|error| format!("{label}: {error}"))?
                as i32;
            l4::validate_proxy_protocol(&route.proxy_protocol)
                .map_err(|error| format!("{label}: {error}"))?;
        }
        Ok(())
    }

    /// 返回旧配置中可能无法连接的目标写法。
    pub fn target_problems(&self) -> Vec<String> {
        let mut out = l4::target_problems(&self.target_addresses);
        for (index, route) in self.routes.iter().enumerate() {
            if route.disabled || route.protocol == PROTO_SPA {
                continue;
            }
            let label = if route.name.is_empty() {
                format!("第 {} 条路由", index + 1)
            } else {
                route.name.clone()
            };
            for problem in l4::target_problems(&route.target_addresses) {
                out.push(format!("{label}: {problem}"));
            }
        }
        out
    }

    pub fn has_spa_route(&self) -> bool {
        self.routes
            .iter()
            .any(|route| !route.disabled && route.protocol == PROTO_SPA)
    }

    /// 保存规则时检查引用的 IP 列表、敲门规则与敲门端口。
    pub fn check_knocks(&self) -> Result<(), String> {
        self.access().check_sets().map_err(|error| error.0)?;
        if self.enable {
            self.check_spa_ports()?;
        }
        let registry = default_registry();
        for (index, route) in self.routes.iter().enumerate() {
            if route.knock.is_empty() {
                continue;
            }
            if registry.rule_name(&route.knock).is_some() {
                continue;
            }
            let label = if route.name.is_empty() {
                format!("第 {} 条路由", index + 1)
            } else {
                route.name.clone()
            };
            return Err(format!("{label}: 引用的敲门规则 {:?} 不存在", route.knock));
        }
        Ok(())
    }

    pub fn check_spa_ports(&self) -> Result<(), String> {
        if !self.has_spa_route() {
            return Ok(());
        }
        let ports = match l4::parse_ports(&self.listen_ports) {
            Ok(ports) => ports,
            Err(_) => return Ok(()),
        };
        let registry = default_registry();
        for port in ports {
            if registry.protected("tcp", port) {
                return Err(format!("TCP {port} 在端口敲门的防火墙拦截中，经该端口发来的敲门报文会被丢弃，请先在端口敲门规则中取消拦截"));
            }
        }
        Ok(())
    }
}

/// 分流规则中的一条路由。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Route {
    pub name: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disabled: bool,
    pub protocol: String,
    pub domains: Vec<String>,
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<HeaderMatch>,
    pub target_addresses: Vec<String>,
    pub target_port: i32,
    pub proxy_protocol: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_web: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub knock: String,
}

/// HTTP 请求头条件。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HeaderMatch {
    pub name: String,
    pub value: String,
}

/// 模块级设置。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub enable: bool,
    pub default_max_connections: i32,
    pub default_max_conns_per_source: i32,
    pub per_source_exempt: Vec<String>,
    pub dial_timeout: i32,
}

impl Default for Settings {
    fn default() -> Self {
        default_settings()
    }
}

pub fn default_settings() -> Settings {
    Settings {
        enable: true,
        default_max_connections: 256,
        default_max_conns_per_source: 0,
        per_source_exempt: Vec::new(),
        dial_timeout: 5,
    }
}

impl Settings {
    pub fn normalize(&mut self) {
        let defaults = default_settings();
        if self.default_max_connections <= 0 {
            self.default_max_connections = defaults.default_max_connections;
        }
        if self.dial_timeout <= 0 {
            self.dial_timeout = defaults.dial_timeout;
        }
        if self.default_max_conns_per_source < 0 {
            self.default_max_conns_per_source = 0;
        }
        self.per_source_exempt = clean_exempt(&self.per_source_exempt);
    }

    pub fn validate(&self) -> Result<(), String> {
        for value in &self.per_source_exempt {
            if l4::parse_exempt(std::slice::from_ref(value)).is_err() {
                return Err(format!("不受单来源限制的来源 {value:?} 不是 IP 或 CIDR"));
            }
        }
        Ok(())
    }
}

/// protoroute.json 的顶层结构。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileConfig {
    pub settings: Settings,
    pub rules: Vec<Rule>,
}

pub fn clean_exempt(list: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for value in list {
        let value = value.trim();
        if !value.is_empty() && !out.iter().any(|existing| existing == value) {
            out.push(value.to_owned());
        }
    }
    out
}

pub fn normalize_group(group: &mut String) -> Result<(), String> {
    *group = group.trim().to_owned();
    if group.chars().count() > MAX_GROUP_LEN {
        return Err(format!("分组名称不能超过 {MAX_GROUP_LEN} 个字符"));
    }
    Ok(())
}

pub fn clean_route_domains(input: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw in input {
        let (domain, ok) = gately_hostname::normalize(raw, true);
        if !ok {
            return Err(format!(
                "域名 {:?} 格式无效，支持 example.com、*.example.com 或 *",
                raw.trim()
            ));
        }
        if domain.is_empty() || out.iter().any(|existing| existing == &domain) {
            continue;
        }
        out.push(domain);
    }
    Ok(out)
}

pub fn clean_alpn(input: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for raw in input {
        let value = raw.trim();
        if value.is_empty() || out.iter().any(|existing| existing == value) {
            continue;
        }
        if value.len() > 255 || value.contains([' ', ',']) {
            return Err(format!("ALPN {value:?} 格式无效"));
        }
        out.push(value.to_owned());
    }
    Ok(out)
}

pub fn clean_headers(input: &[HeaderMatch]) -> Result<Vec<HeaderMatch>, String> {
    let mut out: Vec<HeaderMatch> = Vec::new();
    for item in input {
        let name = item.name.trim();
        let value = item.value.trim();
        if name.is_empty() && value.is_empty() {
            continue;
        }
        if name.is_empty() || name.len() > 64 || !valid_header_name(name) {
            return Err(format!("请求头名称 {name:?} 格式无效"));
        }
        let name = canonical_header_name(name);
        if name.eq_ignore_ascii_case("host") {
            return Err("Host 请使用域名匹配，不能作为请求头条件".into());
        }
        if value.is_empty() {
            return Err(format!(
                "请求头 {name} 的匹配值不能为空，只要求带有该请求头时填 *"
            ));
        }
        if value.len() > MAX_HEADER_PATTERN_LEN {
            return Err(format!(
                "请求头 {name} 的匹配值最长 {MAX_HEADER_PATTERN_LEN} 个字符"
            ));
        }
        if value.bytes().filter(|byte| *byte == b'*').count() > MAX_HEADER_PATTERN_STARS {
            return Err(format!(
                "请求头 {name} 的匹配值最多包含 {MAX_HEADER_PATTERN_STARS} 个 *"
            ));
        }
        if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err(format!("请求头 {name} 的匹配值含有控制字符"));
        }
        let key = format!("{}:{}", name.to_lowercase(), value.to_lowercase());
        if out.iter().any(|existing| {
            format!(
                "{}:{}",
                existing.name.to_lowercase(),
                existing.value.to_lowercase()
            ) == key
        }) {
            continue;
        }
        out.push(HeaderMatch {
            name,
            value: value.to_owned(),
        });
    }
    if out.len() > MAX_ROUTE_HEADERS {
        return Err(format!("每条路由最多 {MAX_ROUTE_HEADERS} 个请求头条件"));
    }
    Ok(out)
}

fn valid_header_name(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn canonical_header_name(value: &str) -> String {
    value
        .split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => {
                    let mut out = first.to_ascii_uppercase().to_string();
                    out.extend(chars.map(|ch| ch.to_ascii_lowercase()));
                    out
                }
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

pub fn headers_key(headers: &[HeaderMatch]) -> String {
    let mut keys: Vec<String> = headers
        .iter()
        .map(|header| {
            format!(
                "{}:{}",
                header.name.to_lowercase(),
                header.value.to_lowercase()
            )
        })
        .collect();
    keys.sort();
    keys.join("\n")
}

/// `*` 匹配任意长度字符，其余字符逐字比较；只回溯到最近一个 `*`，避免指数级回溯。
pub fn glob_match(pattern: &str, value: &str) -> bool {
    let pattern = pattern.as_bytes();
    let value = value.as_bytes();
    let (mut p, mut i) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while i < value.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some(p);
                mark = i;
                p += 1;
            }
            Some(byte) if *byte == value[i] => {
                p += 1;
                i += 1;
            }
            _ if star.is_some() => {
                mark += 1;
                i = mark;
                p = star.expect("刚刚确认存在 *") + 1;
            }
            _ => return false,
        }
    }
    while pattern.get(p) == Some(&b'*') {
        p += 1;
    }
    p == pattern.len()
}

/// 路由匹配条件标识：协议、域名集合与 ALPN 集合（与书写顺序无关），请求头条件另附。
/// 名称、目标地址、目标端口与 PROXY 协议只决定连接去哪里，热更新时不重置这些路由的计数。
pub fn route_match_key(route: &Route) -> String {
    let mut domains: Vec<String> = route
        .domains
        .iter()
        .map(|domain| domain.to_ascii_lowercase())
        .collect();
    domains.sort();
    let mut alpn = route.alpn.clone();
    alpn.sort();
    let protocol = if route.protocol.is_empty() {
        PROTO_TLS
    } else {
        &route.protocol
    };
    let mut key = format!(
        "{}|{}|{}",
        protocol.to_ascii_lowercase(),
        domains.join(","),
        alpn.join(",")
    );
    if !route.headers.is_empty() {
        key.push('|');
        key.push_str(&headers_key(&route.headers));
    }
    key
}

/// 日志来源与 Go 版 `ruleLabel` 一致：优先规则名称，缺省时用监听端口。
pub fn rule_label(rule: &Rule) -> String {
    if rule.name.is_empty() {
        rule.listen_ports.clone()
    } else {
        rule.name.clone()
    }
}

fn conflict_error(domain: &str, alpn: &str, previous: &str, label: &str) -> String {
    match (domain.is_empty(), alpn.is_empty()) {
        (false, true) => format!("域名 {domain} 同时出现在 {previous} 与 {label}"),
        (false, false) => format!("域名 {domain} 的 ALPN {alpn} 同时出现在 {previous} 与 {label}"),
        (true, true) => format!("{previous} 与 {label} 都未填写域名，同一协议只能有一条"),
        (true, false) => format!("ALPN {alpn} 同时出现在 {previous} 与 {label}"),
    }
}

fn header_conflict_error(domain: &str, previous: &str, label: &str) -> String {
    if domain.is_empty() {
        format!("{previous} 与 {label} 的请求头条件相同且都未填写域名，后一条永远不会命中")
    } else {
        format!("域名 {domain} 下 {previous} 与 {label} 的请求头条件相同，后一条永远不会命中")
    }
}

pub fn prepare_proxy(raw: &str) -> Result<String, String> {
    let value = raw.trim();
    if value.is_empty() || value.eq_ignore_ascii_case("direct") {
        return Ok(String::new());
    }
    if value.eq_ignore_ascii_case("update") {
        return Ok("update".to_owned());
    }
    if value.contains(SECRET_MASK) {
        return Err("代理地址中的密码已隐藏且找不到原密码，请重新填写完整的代理地址".into());
    }
    let (scheme, rest) = value
        .split_once("://")
        .ok_or_else(|| format!("不支持的代理地址 {value:?}"))?;
    if !matches!(
        scheme.to_ascii_lowercase().as_str(),
        "http" | "https" | "socks5" | "socks5h"
    ) {
        return Err(format!("不支持的代理地址 {value:?}"));
    }
    let (auth, host) = match rest.split_once('@') {
        Some((auth, host)) => (Some(auth), host),
        None => (None, rest),
    };
    if host.is_empty() || host.contains('/') {
        return Err(format!("不支持的代理地址 {value:?}"));
    }
    if let Some(auth) = auth {
        if let Some((_, password)) = auth.split_once(':') {
            if password.contains(SECRET_MASK) {
                return Err("密码已隐藏，请重新填写".into());
            }
        }
    }
    Ok(value.to_owned())
}

pub fn mask_proxy(raw: &str) -> String {
    if raw.is_empty() || raw.eq_ignore_ascii_case("update") {
        return raw.to_owned();
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return SECRET_MASK.to_owned();
    };
    let Some((auth, host)) = rest.split_once('@') else {
        return raw.to_owned();
    };
    match auth.split_once(':') {
        Some((user, _)) => format!("{scheme}://{user}:{SECRET_MASK}@{host}"),
        None => raw.to_owned(),
    }
}

/// 提交值仍为掩码时沿用旧密码；找不到原密码时保持掩码，随后的校验会要求重新填写。
pub fn keep_proxy_pass(old: &Rule, updated: &mut Rule) {
    if mask_proxy(&old.upstream_proxy) == updated.upstream_proxy {
        updated.upstream_proxy = old.upstream_proxy.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Rule {
        Rule {
            protocols: vec!["tcp".into()],
            listen_ports: "443".into(),
            routes: vec![Route {
                domains: vec!["a.example.com".into()],
                target_addresses: vec!["127.0.0.1".into()],
                target_port: 8443,
                proxy_protocol: "v2".into(),
                ..Route::default()
            }],
            ..Rule::default()
        }
    }

    #[test]
    fn validates_basic_rule_and_targets() {
        let mut rule = base();
        rule.validate().unwrap();
        assert_eq!(rule.routes[0].protocol, PROTO_TLS);
        assert_eq!(rule.routes[0].domains, ["a.example.com"]);

        rule.target_addresses = vec!["127.0.0.1:9443".into()];
        rule.target_ports = "8443".into();
        assert!(rule.validate().is_err());
        let mut split = base();
        split.target_addresses = vec!["127.0.0.1:9443".into()];
        split.target_ports.clear();
        split.validate().unwrap();
        assert_eq!(split.target_addresses, ["127.0.0.1"]);
        assert_eq!(split.target_ports, "9443");
    }

    #[test]
    fn rejects_conflicts_and_bad_fields() {
        let mut udp = base();
        udp.protocols = vec!["tcp".into(), "udp".into()];
        assert!(udp.validate().is_err());
        let mut duplicate = base();
        duplicate.routes.push(Route {
            domains: vec!["A.example.com".into()],
            target_addresses: vec!["x".into()],
            ..Route::default()
        });
        assert!(duplicate.validate().unwrap_err().contains("a.example.com"));
        let mut bad_domain = base();
        bad_domain.routes[0].domains = vec!["a.*.com".into()];
        assert!(bad_domain.validate().is_err());
        let mut timeout = base();
        timeout.sniff_timeout = 0.05;
        assert!(timeout.validate().unwrap_err().contains("识别超时"));
        let mut headers = base();
        headers.routes[0].headers = vec![HeaderMatch {
            name: "host".into(),
            value: "x".into(),
        }];
        assert!(headers.validate().unwrap_err().contains("Host"));
    }

    #[test]
    fn settings_defaults_and_exempts() {
        let mut settings = Settings {
            default_max_connections: 0,
            dial_timeout: 0,
            default_max_conns_per_source: -1,
            per_source_exempt: vec![" 198.51.100.7 ".into(), "".into(), "198.51.100.7".into()],
            ..Settings::default()
        };
        settings.normalize();
        assert!(settings.enable);
        assert_eq!(settings.default_max_connections, 256);
        assert_eq!(settings.dial_timeout, 5);
        assert_eq!(settings.default_max_conns_per_source, 0);
        assert_eq!(settings.per_source_exempt, ["198.51.100.7"]);
        settings.validate().unwrap();
        settings.per_source_exempt = vec!["example.com".into()];
        assert!(settings.validate().is_err());
    }

    #[test]
    fn glob_match_handles_stars() {
        assert!(glob_match(
            "curl/*",
            "CURL/8.4".to_ascii_lowercase().as_str()
        ));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("a*b*c", "aXbYc"));
        assert!(!glob_match("a*b*c", "aXbY"));
        assert!(!glob_match("curl/*", "wget/8.4"));
    }

    #[test]
    fn masks_and_restores_proxy_password() {
        let mut saved = base();
        saved.upstream_proxy = "socks5://u:secret@127.0.0.1:1080".into();
        let masked = mask_proxy(&saved.upstream_proxy);
        assert_eq!(masked, "socks5://u:********@127.0.0.1:1080");
        let mut updated = saved.clone();
        updated.upstream_proxy = masked;
        keep_proxy_pass(&saved, &mut updated);
        assert_eq!(updated.upstream_proxy, saved.upstream_proxy);
        updated.upstream_proxy = "ftp://1.2.3.4".into();
        assert!(updated.validate().is_err());
    }
}
