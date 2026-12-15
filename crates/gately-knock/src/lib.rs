//! Go `internal/modules/knock` 的 Rust 实现：端口敲门规则、授权状态机与防火墙方案。
//!
//! 加密、UDP 监听与真实防火墙操作由外部设施提供；本 crate 只维护内存状态、持久化和可测试的决策纯函数。

mod config;
mod runtime;

pub use config::{
    keep_secret, mask, normalize_ports, requested_ports_allowed, validate_settings, Counters,
    FileConfig, Identity, Rule, RuleStats, RuleView, Settings, MAX_RULES, SECRET_MASK,
};
pub use runtime::{
    check_spa, firewall_plan, firewall_rules_text, parse_spa_packet, SpaPacket, MAX_AGE_DEFAULT,
    SPA_HEADER,
};

use gately_config::Store;
use gately_iplist::Prefix;
use gately_knockgate::{default_registry, Owner, Rule as GateRule, SOURCE_SPA};
use gately_logbuf::LogBuffer;
use gately_module::{Env, Module as ModuleTrait, ModuleError, Request, Response, Route, Runtime};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

pub const ID: &str = "knock";
pub const TITLE: &str = "端口敲门";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GrantView {
    pub addr: String,
    pub rule: String,
    pub rule_name: String,
    pub until: String,
    pub ports: Vec<String>,
    pub source: String,
    pub identity: String,
    pub user: String,
    pub site: String,
    pub site_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Status {
    pub listening: bool,
    pub port: u16,
    pub listen_error: String,
    pub open_status: String,
    pub firewall: Value,
    pub grants: Vec<GrantView>,
    pub counters: Counters,
    pub os: String,
    pub now: String,
}

impl Default for Status {
    fn default() -> Self {
        Self {
            listening: false,
            port: 0,
            listen_error: String::new(),
            open_status: String::new(),
            firewall: json!({"blocked": [], "allowed": []}),
            grants: Vec::new(),
            counters: Counters::default(),
            os: std::env::consts::OS.to_string(),
            now: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct RevokeRequest {
    addr: String,
    rule: String,
}

#[derive(Debug, Default)]
struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    started: bool,
    listen_port: u16,
    listen_error: String,
    counters: Counters,
    stats: HashMap<String, RuleStats>,
    identity_stats: HashMap<String, HashMap<String, RuleStats>>,
    replay: HashSet<u64>,
    sequence: u64,
}

/// 端口敲门模块。
#[derive(Clone)]
pub struct Module {
    state: Arc<Mutex<State>>,
    key_counter: Arc<AtomicU64>,
}

impl Default for Module {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            key_counter: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl Module {
    /// 供 registry 使用的无参构造。
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn new_key(&self) -> String {
        let nanos = SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        let counter = self.key_counter.fetch_add(1, Ordering::Relaxed);
        format!("kn{nanos:x}{counter:x}")
    }

    fn save_locked(state: &State) -> Result<(), String> {
        let Some(store) = &state.store else {
            return Ok(());
        };
        let mut bytes = serde_json::to_vec_pretty(&state.cfg).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|error| error.0)
    }

    fn log_locked(state: &State, message: impl Into<String>) {
        if let Some(logs) = &state.logs {
            logs.push("info", ID, message.into());
        }
    }

    fn publish_locked(state: &State) {
        let gate = default_registry();
        let rules: Vec<GateRule> = state
            .cfg
            .rules
            .iter()
            .map(|rule| GateRule {
                key: rule.key.clone(),
                name: rule.name.clone(),
                enable: rule.enable,
            })
            .collect();
        gate.set_rules(&rules);
        // 本模块发布的规则不视为“被引用”；只有其他模块的引用才阻止删除。
        gate.set_users(ID, HashMap::new());
        let port = if state.started { state.listen_port } else { 0 };
        let spa_ports = if port == 0 { Vec::new() } else { vec![port] };
        gate.set_spa_ports(ID, &spa_ports);
        let ports = if port == 0 { &[][..] } else { &[port][..] };
        gately_openports::set_ports(ID, ports);
    }

    fn view_locked(state: &State, rule: &Rule) -> RuleView {
        let mut view = RuleView::from_rule(rule);
        view.stats = state.stats.get(&rule.key).cloned().unwrap_or_default();
        view.identity_stats = state
            .identity_stats
            .get(&rule.key)
            .cloned()
            .unwrap_or_default();
        view.used_by = default_registry().users(&rule.key);
        view
    }

    fn check_keys_locked(state: &State, rule: &Rule) -> Result<(), String> {
        let mut mine = HashMap::new();
        mine.insert(rule.hmac_key.clone(), String::new());
        for identity in &rule.identities {
            mine.insert(identity.hmac_key.clone(), identity.name.clone());
        }
        let mut total: usize = rule.identity_keys();
        for other in &state.cfg.rules {
            if other.key == rule.key && !rule.key.is_empty() {
                continue;
            }
            total += other.identity_keys();
            let mut keys = vec![other.hmac_key.clone()];
            keys.extend(other.identities.iter().map(|id| id.hmac_key.clone()));
            for key in keys {
                if let Some(name) = mine.get(&key) {
                    if name.is_empty() {
                        return Err(format!(
                            "共享密钥的 HMAC 密钥与规则「{}」中的密钥相同，请重新生成",
                            other.name
                        ));
                    }
                    return Err(format!(
                        "身份「{name}」的 HMAC 密钥与规则「{}」中的密钥相同，请重新生成",
                        other.name
                    ));
                }
            }
        }
        if total > config::MAX_TOTAL_KEYS {
            return Err(format!(
                "全部启用规则接受敲门的密钥合计不能超过 {} 个",
                config::MAX_TOTAL_KEYS
            ));
        }
        Ok(())
    }

    fn check_rule_locked(state: &State, rule: &Rule) -> Result<(), String> {
        if !rule.firewall {
            return Self::check_keys_locked(state, rule);
        }
        let spa_ports = default_registry().spa_ports();
        if runtime::firewall_conflict(&rule.ports, state.cfg.settings.port, &spa_ports) {
            if state.cfg.settings.port != 0
                && rule
                    .ports
                    .iter()
                    .any(|port| port == &format!("udp/{}", state.cfg.settings.port))
            {
                return Err("不能在防火墙中拦截敲门端口本身".into());
            }
            return Err("TCP 端口是协议分流接收敲门报文的端口，不能在防火墙中拦截".into());
        }
        Self::check_keys_locked(state, rule)
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        let views: Vec<RuleView> = state
            .cfg
            .rules
            .iter()
            .map(|rule| Self::view_locked(&state, rule))
            .collect();
        json_response(json!(views))
    }

    fn handle_create(&self, request: &Request) -> Response {
        let mut rule: Rule = match parse_body(request) {
            Ok(rule) => rule,
            Err(response) => return response,
        };
        if rule.key.is_empty() {
            rule.key = self.new_key();
        }
        if state_has_key(&self.state, &rule.key) {
            return json_error(400, "规则 key 已存在");
        }
        fill_defaults(&mut rule, &self.new_key());
        let state = Self::lock(&self.state);
        if state.cfg.rules.len() >= MAX_RULES {
            return json_error(400, format!("最多 {MAX_RULES} 条规则"));
        }
        if let Err(error) = rule.validate() {
            return json_error(400, error);
        }
        if let Err(error) = Self::check_rule_locked(&state, &rule) {
            return json_error(400, error);
        }
        drop(state);
        let view = {
            let mut state = Self::lock(&self.state);
            state.cfg.rules.push(rule.clone());
            if let Err(error) = Self::save_locked(&state) {
                state.cfg.rules.pop();
                return json_error(500, format!("保存失败: {error}"));
            }
            Self::view_locked(&state, &rule)
        };
        let state = Self::lock(&self.state);
        Self::publish_locked(&state);
        json_response(json!(view))
    }

    fn handle_update(&self, request: &Request, key: &str) -> Response {
        let mut updated: Rule = match parse_body(request) {
            Ok(rule) => rule,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(index) = state.cfg.rules.iter().position(|rule| rule.key == key) else {
            return json_error(404, "规则不存在");
        };
        let old = state.cfg.rules[index].clone();
        updated.key = old.key.clone();
        if updated.enc_key == SECRET_MASK {
            updated.enc_key = old.enc_key.clone();
        }
        if updated.hmac_key == SECRET_MASK {
            updated.hmac_key = old.hmac_key.clone();
        }
        keep_identity_secrets(&old.identities, &mut updated.identities);
        fill_defaults(&mut updated, &self.new_key());
        if let Err(error) = updated.validate() {
            return json_error(400, error);
        }
        if let Err(error) = Self::check_rule_locked(&state, &updated) {
            return json_error(400, error);
        }
        state.cfg.rules[index] = updated.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules[index] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = Self::view_locked(&state, &updated);
        Self::publish_locked(&state);
        json_response(json!(view))
    }

    fn handle_copy(&self, _request: &Request, source_key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(source) = state
            .cfg
            .rules
            .iter()
            .find(|rule| rule.key == source_key)
            .cloned()
        else {
            return json_error(404, "规则不存在");
        };
        if state.cfg.rules.len() >= MAX_RULES {
            return json_error(400, format!("最多 {MAX_RULES} 条规则"));
        }
        let mut copy = source;
        copy.key = self.new_key();
        copy.name = format!("{} 副本", copy.name);
        copy.enc_key.clear();
        copy.hmac_key.clear();
        for identity in &mut copy.identities {
            identity.enc_key.clear();
            identity.hmac_key.clear();
        }
        fill_defaults(&mut copy, &self.new_key());
        if let Err(error) = Self::check_keys_locked(&state, &copy) {
            return json_error(400, error);
        }
        state.cfg.rules.push(copy.clone());
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = Self::view_locked(&state, &copy);
        Self::publish_locked(&state);
        json_response(json!(view))
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(index) = state.cfg.rules.iter().position(|rule| rule.key == key) else {
            return json_error(404, "规则不存在");
        };
        let users = default_registry().users(key);
        if !users.is_empty() {
            return json_error(
                400,
                format!("规则正被 {} 使用，请先取消引用", users.join("、")),
            );
        }
        let removed = state.cfg.rules.remove(index);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules.insert(index, removed);
            return json_error(500, format!("保存失败: {error}"));
        }
        default_registry().revoke_rule(key);
        state.stats.remove(key);
        state.identity_stats.remove(key);
        Self::publish_locked(&state);
        json_response(json!({"ok": true}))
    }

    fn handle_enable(&self, request: &Request, key: &str) -> Response {
        let body: Value = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let Some(enable) = body.get("enable").and_then(Value::as_bool) else {
            return json_error(400, "缺少 enable 字段");
        };
        let mut state = Self::lock(&self.state);
        let Some(rule) = state.cfg.rules.iter_mut().find(|rule| rule.key == key) else {
            return json_error(404, "规则不存在");
        };
        rule.enable = enable;
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        if !enable {
            default_registry().revoke_rule(key);
        }
        Self::publish_locked(&state);
        json_response(json!({"ok": true}))
    }

    fn handle_keys(&self, request: &Request, action: &str) -> Response {
        #[derive(Deserialize)]
        struct KeyBody {
            #[serde(default)]
            keys: Vec<String>,
            #[serde(default)]
            enable: bool,
            #[serde(default)]
            group: String,
        }
        let body: KeyBody = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        if body.keys.is_empty() {
            return json_error(400, "请选择要操作的条目");
        }
        let mut state = Self::lock(&self.state);
        for key in &body.keys {
            let Some(rule) = state.cfg.rules.iter_mut().find(|rule| rule.key == *key) else {
                return json_error(404, "规则不存在");
            };
            match action {
                "enable" => rule.enable = body.enable,
                "delete" => rule.enable = false,
                "group" => rule.group = body.group.clone(),
                _ => {}
            }
        }
        if action == "delete" {
            state
                .cfg
                .rules
                .retain(|rule| !body.keys.contains(&rule.key));
            for key in &body.keys {
                default_registry().revoke_rule(key);
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_locked(&state);
        json_response(json!({"ok": true}))
    }

    fn handle_order(&self, request: &Request) -> Response {
        #[derive(Deserialize)]
        struct OrderBody {
            #[serde(default)]
            keys: Vec<String>,
        }
        let body: OrderBody = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let mut ordered = Vec::new();
        for key in &body.keys {
            if let Some(rule) = state
                .cfg
                .rules
                .iter()
                .find(|rule| rule.key == *key)
                .cloned()
            {
                ordered.push(rule);
            }
        }
        for rule in &state.cfg.rules {
            if !body.keys.contains(&rule.key) {
                ordered.push(rule.clone());
            }
        }
        state.cfg.rules = ordered;
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_secrets(&self, key: &str) -> Response {
        let state = Self::lock(&self.state);
        let Some(rule) = state.cfg.rules.iter().find(|rule| rule.key == key) else {
            return json_error(404, "规则不存在");
        };
        let mut out = serde_json::Map::new();
        out.insert("encKey".into(), json!(rule.enc_key));
        out.insert("hmacKey".into(), json!(rule.hmac_key));
        for identity in &rule.identities {
            out.insert(
                format!("identities.{}.encKey", identity.id),
                json!(identity.enc_key),
            );
            out.insert(
                format!("identities.{}.hmacKey", identity.id),
                json!(identity.hmac_key),
            );
        }
        json_response(Value::Object(out))
    }

    fn handle_settings(&self, request: &Request) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let state = Self::lock(&self.state);
            return json_response(json!(state.cfg.settings));
        }
        let mut settings: Settings = match parse_body(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        if let Err(error) = settings.validate() {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        if let Some(error) = settings_conflicts(&state, &settings) {
            return json_error(400, error);
        }
        let old = state.cfg.settings.clone();
        state.cfg.settings = settings.clone();
        state.listen_port = settings.port;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.settings = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_locked(&state);
        json_response(json!(settings))
    }

    fn handle_status(&self) -> Response {
        let state = Self::lock(&self.state);
        let port = if state.listen_port == 0 {
            state.cfg.settings.port
        } else {
            state.listen_port
        };
        let mut status = Status {
            listening: state.started && port != 0,
            port,
            listen_error: state.listen_error.clone(),
            open_status: String::new(),
            firewall: json!(runtime::firewall_plan(
                &state.cfg.rules,
                &state.cfg.settings
            )),
            grants: Vec::new(),
            counters: state.counters.clone(),
            os: std::env::consts::OS.to_string(),
            now: unix_now(),
        };
        let names: HashMap<&str, &str> = state
            .cfg
            .rules
            .iter()
            .map(|rule| (rule.key.as_str(), rule.name.as_str()))
            .collect();
        for grant in default_registry().list() {
            let identity = if grant.source == SOURCE_SPA {
                grant.owner.user.clone()
            } else {
                String::new()
            };
            status.grants.push(GrantView {
                addr: grant.to_string(),
                rule: grant.rule.clone(),
                rule_name: names.get(grant.rule.as_str()).unwrap_or(&"").to_string(),
                until: format_unix(grant.until),
                ports: Vec::new(),
                source: grant.source.clone(),
                identity,
                user: if grant.source == SOURCE_SPA {
                    String::new()
                } else {
                    grant.owner.user.clone()
                },
                site: grant.owner.site.clone(),
                site_name: grant.owner.site_name.clone(),
            });
        }
        json_response(json!(status))
    }

    fn handle_revoke(&self, request: &Request) -> Response {
        let body: RevokeRequest = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let addr = body.addr.trim();
        let rule = body.rule.trim();
        let revoked = if let Ok(prefix) = Prefix::parse(addr) {
            default_registry().revoke_prefix(prefix, rule)
        } else if let Ok(ip) = addr.parse::<IpAddr>() {
            default_registry().revoke(ip, rule)
        } else {
            return json_error(400, "地址无效");
        };
        Self::log_locked(
            &Self::lock(&self.state),
            format!("撤销 {addr} 的 {revoked} 个授权"),
        );
        json_response(json!({"revoked": revoked}))
    }

    /// 提交一条敲门报文；成功时返回匹配的规则 key。
    pub fn submit(&self, packet: &[u8], src: IpAddr) -> Result<Option<String>, String> {
        let parsed = parse_spa_packet(packet).ok_or_else(|| "敲门报文格式无效".to_string())?;
        let (max_age, replay_max) = {
            let state = Self::lock(&self.state);
            (state.cfg.settings.max_age as u64, config::MAX_REPLAY)
        };
        check_spa(&parsed, unix_now_secs(), max_age).map_err(|error| error.to_string())?;
        let digest = parsed.digest();
        let mut state = Self::lock(&self.state);
        if state.replay.contains(&digest) {
            state.counters.ignored += 1;
            return Ok(None);
        }
        if state.replay.len() >= replay_max {
            state.replay.clear();
        }
        state.replay.insert(digest);
        state.sequence += 1;
        state.counters.rejected += 1;
        let now = SystemTime::now();
        let until = now + Duration::from_secs(parsed.timeout.max(1) as u64);
        for rule in state.cfg.rules.clone() {
            if !rule.enable || !requested_ports_allowed(&parsed.ports, &rule.ports) {
                continue;
            }
            let identity = rule
                .identities
                .iter()
                .find(|id| id.enable && !id.hmac_key.is_empty() && id.hmac_key == parsed.token);
            if parsed.token != rule.hmac_key && identity.is_none() {
                continue;
            }
            let name = identity.map(|id| id.name.clone()).unwrap_or_default();
            let owner = Owner {
                user: name.clone(),
                cred: parsed.token.clone(),
                ..Owner::default()
            };
            if let Err(error) = default_registry().allow_spa(src, &rule.key, until, owner) {
                return Err(error.to_string());
            }
            state.counters.accepted += 1;
            let stats = state.stats.entry(rule.key.clone()).or_default();
            stats.knocks += 1;
            stats.last_at = unix_now();
            stats.last_addr = src.to_string();
            if !name.is_empty() {
                let ids = state.identity_stats.entry(rule.key.clone()).or_default();
                let id_stats = ids.entry(name).or_default();
                id_stats.knocks += 1;
                id_stats.last_at = unix_now();
                id_stats.last_addr = src.to_string();
            }
            return Ok(Some(rule.key.clone()));
        }
        Ok(None)
    }
}

fn state_has_key(state: &Arc<Mutex<State>>, key: &str) -> bool {
    Module::lock(state)
        .cfg
        .rules
        .iter()
        .any(|rule| rule.key == key)
}

fn fill_defaults(rule: &mut Rule, new_key: &str) {
    if rule.hmac_type.is_empty() {
        rule.hmac_type = "hmac-sha256".into();
    }
    if rule.timeout == 0 {
        rule.timeout = config::DEFAULT_TIMEOUT;
    }
    if rule.max_timeout == 0 {
        rule.max_timeout = config::DEFAULT_MAX_TIMEOUT;
    }
    if rule.max_timeout < rule.timeout {
        rule.max_timeout = rule.timeout;
    }
    if rule.enc_key.is_empty() {
        rule.enc_key = new_key.to_string();
    }
    if rule.hmac_key.is_empty() {
        rule.hmac_key = format!("{new_key}hmac");
    }
}

fn keep_identity_secrets(old: &[Identity], updated: &mut [Identity]) {
    for identity in updated {
        let previous = old
            .iter()
            .find(|item| item.id == identity.id && !identity.id.is_empty());
        if identity.enc_key == SECRET_MASK {
            identity.enc_key = previous
                .map(|item| item.enc_key.clone())
                .unwrap_or_default();
        }
        if identity.hmac_key == SECRET_MASK {
            identity.hmac_key = previous
                .map(|item| item.hmac_key.clone())
                .unwrap_or_default();
        }
    }
}

fn settings_conflicts(state: &State, settings: &Settings) -> Option<String> {
    if settings.port == 0 {
        return None;
    }
    let port = format!("udp/{}", settings.port);
    for rule in &state.cfg.rules {
        if rule.enable && rule.firewall && rule.ports.contains(&port) {
            return Some(format!(
                "规则「{}」在防火墙中拦截了 UDP {}，不能用作敲门端口",
                rule.name, settings.port
            ));
        }
    }
    None
}

fn unix_now() -> String {
    format_unix(SystemTime::now())
}

fn format_unix(time: SystemTime) -> String {
    let secs = time
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{secs}")
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn parse_body<T: DeserializeOwned>(request: &Request) -> Result<T, Response> {
    serde_json::from_slice(&request.body)
        .map_err(|error| json_error(400, format!("请求格式错误: {error}")))
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

fn json_error(status: u16, message: impl Into<String>) -> Response {
    Response::json(status, json!({"error": message.into()}).to_string())
}

fn key_or_param<'a>(request: &'a Request, key: &'a str) -> &'a str {
    request
        .param("key")
        .filter(|value| !value.is_empty())
        .unwrap_or(key)
}

impl ModuleTrait for Module {
    fn id(&self) -> &'static str {
        ID
    }

    fn title(&self) -> &'static str {
        TITLE
    }

    fn init(&mut self, env: &Env) -> Result<(), ModuleError> {
        let store = Store::open(&env.config_dir).map_err(|error| ModuleError(error.0))?;
        let bytes = store
            .load_or_empty(ID)
            .map_err(|error| ModuleError(error.0))?;
        let mut cfg: FileConfig = serde_json::from_slice(&bytes).unwrap_or_default();
        cfg.settings.validate().map_err(ModuleError)?;
        for rule in &mut cfg.rules {
            if rule.hmac_type.is_empty() {
                rule.hmac_type = "hmac-sha256".into();
            }
            if rule.timeout == 0 {
                rule.timeout = config::DEFAULT_TIMEOUT;
            }
            if rule.max_timeout == 0 {
                rule.max_timeout = config::DEFAULT_MAX_TIMEOUT;
            }
        }
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        state.listen_port = state.cfg.settings.port;
        Self::publish_locked(&state);
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        let _ = runtime;
        let mut state = Self::lock(&self.state);
        state.started = true;
        state.listen_port = state.cfg.settings.port;
        state.listen_error.clear();
        Self::publish_locked(&state);
        Self::log_locked(
            &state,
            format!("端口敲门状态机已启动（UDP {}）", state.listen_port),
        );
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.started = false;
        Self::publish_locked(&state);
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "rules").scoped("knock:read"),
            Route::new("POST", "rules").scoped("knock:write"),
            Route::new("POST", "rules/{key}/copy").scoped("knock:write"),
            Route::new("PUT", "rules/{key}").scoped("knock:write"),
            Route::new("DELETE", "rules/{key}").scoped("knock:write"),
            Route::new("PUT", "rules/{key}/enable").scoped("knock:write"),
            Route::new("PUT", "rules-order").scoped("knock:write"),
            Route::new("PUT", "rules-enable").scoped("knock:write"),
            Route::new("POST", "rules-delete").scoped("knock:write"),
            Route::new("PUT", "rules-group").scoped("knock:write"),
            Route::new("GET", "rules/{key}/secrets").scoped("knock:write"),
            Route::new("GET", "settings").scoped("knock:read"),
            Route::new("PUT", "settings").scoped("knock:write"),
            Route::new("GET", "status").scoped("knock:read"),
            Route::new("DELETE", "grants").scoped("knock:write"),
            Route::new("GET", "firewall/rules").scoped("knock:read"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/knock")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|part| !part.is_empty())
            .collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["rules"]) => Some(self.handle_list()),
            ("POST", ["rules"]) => Some(self.handle_create(request)),
            ("PUT", ["rules-order"]) => Some(self.handle_order(request)),
            ("PUT", ["rules-enable"]) => Some(self.handle_keys(request, "enable")),
            ("POST", ["rules-delete"]) => Some(self.handle_keys(request, "delete")),
            ("PUT", ["rules-group"]) => Some(self.handle_keys(request, "group")),
            ("GET" | "PUT", ["settings"]) => {
                let mut owned = request.clone();
                owned.method = method.clone();
                Some(self.handle_settings(&owned))
            }
            ("GET", ["status"]) => Some(self.handle_status()),
            ("DELETE", ["grants"]) => Some(self.handle_revoke(request)),
            ("GET", ["firewall", "rules"]) => {
                let state = Self::lock(&self.state);
                Some(json_response(json!({
                    "rules": runtime::firewall_rules_text(&state.cfg.rules, &state.cfg.settings),
                })))
            }
            ("GET", ["rules", key, "secrets"]) => {
                Some(self.handle_secrets(key_or_param(request, key)))
            }
            ("PUT", ["rules", key, "enable"]) => {
                Some(self.handle_enable(request, key_or_param(request, key)))
            }
            ("POST", ["rules", key, "copy"]) => {
                Some(self.handle_copy(request, key_or_param(request, key)))
            }
            ("PUT", ["rules", key]) => {
                Some(self.handle_update(request, key_or_param(request, key)))
            }
            ("DELETE", ["rules", key]) => Some(self.handle_remove(key_or_param(request, key))),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gately_logbuf::LogBuffer;
    use std::net::Ipv4Addr;

    fn request(method: &str, path: &str, body: Value) -> Request {
        let mut request = Request::new(method, path);
        request.body = serde_json::to_vec(&body).unwrap();
        request
    }

    fn key_request(method: &str, path: &str, key: &str, body: Value) -> Request {
        let mut request = request(method, path, body);
        request.params.push(("key".into(), key.to_string()));
        request
    }

    fn module_with_rule() -> Module {
        let module = Module::new();
        let body = json!({
            "name": "ssh",
            "enable": true,
            "firewall": true,
            "ports": ["tcp/22", "udp/22"],
            "hmacKey": "shared-key-one",
            "identities": [{"id": "id1", "name": "alice", "enable": true, "hmacKey": "identity-key-one"}],
        });
        let response = module.handle(&request("POST", "/api/knock/rules", body));
        assert_eq!(response.unwrap().status, 200);
        module
    }

    #[test]
    fn routes_and_titles_match_go_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "knock");
        assert_eq!(module.title(), "端口敲门");
        let routes = module.routes();
        assert_eq!(routes.len(), 16);
        assert!(routes
            .iter()
            .any(|route| route.method == "DELETE" && route.path == "grants"));
        assert!(routes
            .iter()
            .any(|route| route.path == "rules/{key}/secrets"));
        assert!(module
            .handle(&Request::new("GET", "/api/unknown/rules"))
            .is_none());
    }

    #[test]
    fn settings_defaults_and_validation() {
        let settings = Settings::default();
        assert_eq!(settings.port, 62201);
        assert_eq!(settings.max_age, 120);
        assert!(settings.auto_firewall && settings.allow_lan);
        let mut invalid = Settings {
            max_age: 1,
            ..Settings::default()
        };
        assert!(invalid.validate().is_err());
        invalid.max_age = 0;
        assert!(invalid.validate().is_ok());
        assert_eq!(invalid.max_age, 120);
    }

    #[test]
    fn allow_list_uses_prefix_validation() {
        let mut settings = Settings {
            allow_list: vec![" 198.51.100.0/24 ".into(), "".into()],
            ..Settings::default()
        };
        assert!(settings.validate().is_ok());
        assert_eq!(settings.allow_list, vec!["198.51.100.0/24"]);
        settings.allow_list = vec!["0.0.0.0/0".into()];
        assert!(settings.validate().is_err());
        settings.allow_list = vec!["nonsense".into()];
        assert!(settings.validate().is_err());
    }

    #[test]
    fn port_specs_and_firewall_conflicts() {
        let ports = normalize_ports(&[
            " tcp/22 ".to_string(),
            "udp/53".to_string(),
            "tcp/22".to_string(),
            "bad".to_string(),
        ]);
        assert_eq!(ports, vec!["tcp/22", "udp/53"]);
        assert!(requested_ports_allowed(&["tcp/22".into()], &ports));
        assert!(!requested_ports_allowed(&["tcp/80".into()], &ports));
        assert!(runtime::firewall_conflict(&ports, 53, &[]));
        assert!(runtime::firewall_conflict(&ports, 0, &[22]));
        assert!(!runtime::firewall_conflict(&ports, 62201, &[80]));
    }

    #[test]
    fn spa_packet_parsing_and_replay() {
        let body = format!(
            "{SPA_HEADER}\ntime={}\nports=tcp/22\nidentity=alice\ntoken=abc\n",
            unix_now_secs()
        );
        let packet = parse_spa_packet(body.as_bytes()).unwrap();
        assert_eq!(packet.ports, vec!["tcp/22"]);
        assert_eq!(packet.token, "abc");
        assert!(check_spa(&packet, unix_now_secs(), 120).is_ok());
        let stale =
            parse_spa_packet(format!("{SPA_HEADER}\ntime=1\nports=tcp/22\ntoken=abc\n").as_bytes())
                .unwrap();
        assert!(check_spa(&stale, unix_now_secs(), 120).is_err());
        assert_ne!(packet.digest(), stale.digest());
    }

    #[test]
    fn rule_view_masks_secrets_and_secrets_route_returns_plain() {
        let module = module_with_rule();
        let list = module
            .handle(&Request::new("GET", "/api/knock/rules"))
            .unwrap();
        let value: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(value[0]["encKey"], SECRET_MASK);
        assert_eq!(value[0]["identities"][0]["hmacKey"], SECRET_MASK);
        let key = value[0]["key"].as_str().unwrap().to_string();
        let secrets = module
            .handle(&key_request(
                "GET",
                "/api/knock/rules/{key}/secrets",
                &key,
                Value::Null,
            ))
            .unwrap();
        let value: Value = serde_json::from_slice(&secrets.body).unwrap();
        assert_eq!(value["hmacKey"], "shared-key-one");
        assert_eq!(value["identities.id1.hmacKey"], "identity-key-one");
    }

    #[test]
    fn crud_round_trip_and_secret_keep() {
        let module = module_with_rule();
        let list = module
            .handle(&Request::new("GET", "/api/knock/rules"))
            .unwrap();
        let value: Value = serde_json::from_slice(&list.body).unwrap();
        let key = value[0]["key"].as_str().unwrap().to_string();
        let update = json!({
            "key": key,
            "name": "ssh-2",
            "enable": true,
            "ports": ["tcp/22"],
            "encKey": SECRET_MASK,
            "hmacKey": SECRET_MASK,
            "identities": [{"id": "id1", "name": "alice", "enable": true, "hmacKey": SECRET_MASK}],
        });
        let response = module
            .handle(&key_request("PUT", "/api/knock/rules/{key}", &key, update))
            .unwrap();
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let secrets = module
            .handle(&key_request(
                "GET",
                "/api/knock/rules/{key}/secrets",
                &key,
                Value::Null,
            ))
            .unwrap();
        let value: Value = serde_json::from_slice(&secrets.body).unwrap();
        assert_eq!(value["hmacKey"], "shared-key-one");
        assert_eq!(value["identities.id1.hmacKey"], "identity-key-one");
        let copy = module
            .handle(&key_request(
                "POST",
                "/api/knock/rules/{key}/copy",
                &key,
                Value::Null,
            ))
            .unwrap();
        assert_eq!(copy.status, 200);
        let removed = module
            .handle(&key_request(
                "DELETE",
                "/api/knock/rules/{key}",
                &key,
                Value::Null,
            ))
            .unwrap();
        assert_eq!(removed.status, 200);
        let list = module
            .handle(&Request::new("GET", "/api/knock/rules"))
            .unwrap();
        let value: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(value.as_array().unwrap().len(), 1);
    }

    #[test]
    fn submit_registers_and_revokes_grant() {
        let module = module_with_rule();
        let body = format!(
            "{SPA_HEADER}\ntime={}\nports=tcp/22\nidentity=alice\ntoken=identity-key-one\n",
            unix_now_secs()
        );
        let src: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
        assert!(module.submit(body.as_bytes(), src).unwrap().is_some());
        assert!(default_registry()
            .list()
            .iter()
            .any(|grant| grant.addr() == src));
        let revoke = module
            .handle(&request(
                "DELETE",
                "/api/knock/grants",
                json!({"addr": "198.51.100.9", "rule": ""}),
            ))
            .unwrap();
        assert_eq!(revoke.status, 200);
        let value: Value = serde_json::from_slice(&revoke.body).unwrap();
        assert_eq!(value["revoked"], 1);
    }

    #[test]
    fn settings_put_rejects_listen_port_conflict() {
        let module = module_with_rule();
        let response = module
            .handle(&request("PUT", "/api/knock/settings", json!({"port": 22})))
            .unwrap();
        assert_eq!(response.status, 400);
        let response = module
            .handle(&request(
                "PUT",
                "/api/knock/settings",
                json!({"port": 62201}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
    }

    #[test]
    fn config_persists_in_store() {
        let dir = std::env::temp_dir().join(format!("gately-knock-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logs = Arc::new(LogBuffer::new(64));
        let env = Env::new(&dir, Arc::clone(&logs));
        {
            let mut module = Module::new();
            module.init(&env).unwrap();
            let response = module
                .handle(&request(
                    "POST",
                    "/api/knock/rules",
                    json!({"name": "persisted", "enable": true, "ports": ["tcp/443"]}),
                ))
                .unwrap();
            assert_eq!(response.status, 200);
        }
        let bytes = std::fs::read(dir.join("knock.json")).unwrap();
        let cfg: FileConfig = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(cfg.rules[0].name, "persisted");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
