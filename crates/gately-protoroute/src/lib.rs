//! Go `internal/modules/protoroute` 的 Rust 实现：同一 TCP 端口按首包协议、SNI、Host、
//! ALPN 与请求头把连接透传到不同后端。

mod config;
mod migration;
mod proxy;
mod router;
mod runtime;
mod sniff;

pub use config::{FileConfig, HeaderMatch, Route, Rule, Settings, SECRET_MASK};
pub use migration::migrate_from_port_forward;
pub use router::{Router, Target};
pub use runtime::{effective_limits, RuleStats, Runner};
pub use sniff::{
    detect_protocol, http_head, http_host, parse_client_hello, parse_minecraft_handshake,
    peek_client_hello, sniff_conn_headers, ClientHello, Probe, SniffResult,
};

use gately_config::Store;
use gately_fwopen::Group;
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, LogSourcer, Module as ModuleTrait, ModuleError, Request, Response, Route as ModuleRoute,
    Runtime, Summarizer,
};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: &str = "protoroute";
const TITLE: &str = "协议分流";
const MAX_BATCH: usize = 500;

struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    runners: HashMap<String, Runner>,
    errors: HashMap<String, String>,
    fw: Arc<Group>,
    started: bool,
    migrated: usize,
}

impl Default for State {
    fn default() -> Self {
        Self {
            store: None,
            logs: None,
            cfg: FileConfig::default(),
            runners: HashMap::new(),
            errors: HashMap::new(),
            fw: Group::new("pr"),
            started: false,
            migrated: 0,
        }
    }
}

/// 协议分流模块。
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
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn new_key(&self) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let counter = self.key_counter.fetch_add(1, Ordering::Relaxed);
        format!("pr{nanos:x}{counter:x}")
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

    fn find_position(state: &State, key: &str) -> Option<usize> {
        state.cfg.rules.iter().position(|rule| rule.key == key)
    }

    fn publish_locked(state: &State) {
        let mut users: HashMap<String, Vec<String>> = HashMap::new();
        let mut knocks: HashMap<String, Vec<String>> = HashMap::new();
        let mut spa_ports = Vec::new();
        for rule in &state.cfg.rules {
            let label = format!("{ID} / {}", config::rule_label(rule));
            let access = rule.access();
            access.add_users(&mut users, &label);
            if !access.knock.is_empty() {
                knocks
                    .entry(access.knock.clone())
                    .or_default()
                    .push(label.clone());
            }
            for (index, route) in rule.routes.iter().enumerate() {
                if route.knock.is_empty() {
                    continue;
                }
                let name = if route.name.is_empty() {
                    format!("#{}", index + 1)
                } else {
                    route.name.clone()
                };
                knocks
                    .entry(route.knock.clone())
                    .or_default()
                    .push(format!("{label} / {name}"));
            }
            if rule.enable && rule.has_spa_route() {
                if let Ok(ports) = gately_l4proxy::parse_ports(&rule.listen_ports) {
                    spa_ports.extend(ports);
                }
            }
        }
        gately_iplist::default_registry().set_users(ID, users);
        if let Some(gate) = gately_iplist::knock_gate() {
            gate.set_users(ID, knocks.clone());
        }
        let registry = gately_knockgate::default_registry();
        registry.set_users(ID, knocks);
        registry.set_spa_ports(ID, &spa_ports);
    }

    fn set_rule_error_locked(state: &mut State, key: &str, listen_failures: usize) {
        let problems = state
            .cfg
            .rules
            .iter()
            .find(|rule| rule.key == key)
            .map(Rule::target_problems)
            .unwrap_or_default();
        let mut messages = Vec::new();
        if listen_failures > 0 {
            messages.push(format!("{listen_failures} 个监听失败"));
        }
        messages.extend(problems);
        if messages.is_empty() {
            state.errors.remove(key);
        } else {
            state.errors.insert(key.to_owned(), messages.join("；"));
        }
    }

    fn sync_firewall_locked(state: &mut State, key: &str) {
        let rule = state.cfg.rules.iter().find(|rule| rule.key == key).cloned();
        let Some(_rule) = rule.filter(|rule| rule.auto_firewall) else {
            state.fw.want(key, Vec::new(), None);
            return;
        };
        let ports = state
            .runners
            .get(key)
            .map(Runner::firewall_ports)
            .unwrap_or_default();
        state
            .fw
            .want(key, ports, state.logs.as_ref().map(Arc::clone));
    }

    fn sync_openports_locked(state: &mut State) {
        let mut ports = Vec::new();
        for runner in state.runners.values() {
            ports.extend(runner.listening_ports());
        }
        gately_openports::set_ports(ID, &ports);
    }

    fn start_rule_locked(&self, state: &mut State, key: &str) {
        let Some(rule) = state.cfg.rules.iter().find(|rule| rule.key == key).cloned() else {
            return;
        };
        let mut runner = Runner::new(
            rule.clone(),
            state.cfg.settings.clone(),
            state.logs.as_ref().map(Arc::clone),
        );
        if let Err(error) = runner.start() {
            Self::log_locked(state, &config::rule_label(&rule), &error);
            state.errors.insert(key.to_owned(), error);
            state.fw.want(key, Vec::new(), None);
            return;
        }
        Self::set_rule_error_locked(state, key, 0);
        state.runners.insert(key.to_owned(), runner);
        Self::sync_firewall_locked(state, key);
        Self::sync_openports_locked(state);
    }

    fn stop_rule_locked(state: &mut State, key: &str) {
        if let Some(mut runner) = state.runners.remove(key) {
            runner.stop();
            let source = state
                .cfg
                .rules
                .iter()
                .find(|rule| rule.key == key)
                .map(config::rule_label)
                .unwrap_or_else(|| key.to_owned());
            Self::log_locked(state, &source, "已停止");
        }
        state.errors.remove(key);
        state.fw.want(key, Vec::new(), None);
        Self::sync_openports_locked(state);
    }

    fn restart_locked(&self, state: &mut State, key: &str) {
        // 批量修改期间只登记生效动作；配置已经保存，运行中的规则保持不变。
        let this = self.clone();
        let owned = key.to_owned();
        if gately_applyhold::defer(ID, key, move || {
            let mut state = Self::lock(&this.state);
            this.restart_now_locked(&mut state, &owned);
        }) {
            return;
        }
        self.restart_now_locked(state, key);
    }

    fn restart_now_locked(&self, state: &mut State, key: &str) {
        if let Some(rule) = state.cfg.rules.iter().find(|rule| rule.key == key).cloned() {
            if state.started && state.cfg.settings.enable && rule.enable {
                if let Some(runner) = state.runners.get_mut(key) {
                    if runner.can_update(&rule, &state.cfg.settings) {
                        runner.update(rule, state.cfg.settings.clone());
                        Self::set_rule_error_locked(state, key, 0);
                        Self::sync_firewall_locked(state, key);
                        return;
                    }
                }
            }
        }
        Self::stop_rule_locked(state, key);
        if state.started && state.cfg.settings.enable {
            Self::start_rule_locked(self, state, key);
        }
    }

    fn view_locked(state: &State, rule: &Rule) -> Value {
        let mut view = serde_json::to_value(rule).unwrap_or(Value::Null);
        let Some(object) = view.as_object_mut() else {
            return view;
        };
        object.insert(
            "upstreamProxy".into(),
            Value::String(config::mask_proxy(&rule.upstream_proxy)),
        );
        let empty = RuleStats {
            active_conns: 0,
            total_conns: 0,
            bytes_in: 0,
            bytes_out: 0,
            route_conns: vec![0; rule.routes.len()],
            default_conns: 0,
            rejected: 0,
            denied: 0,
            knock_denied: 0,
        };
        let mut stats = serde_json::to_value(&empty).unwrap_or(Value::Null);
        let mut details = Vec::new();
        let mut running = false;
        let mut firewall = String::new();
        let mut firewall_failed = false;
        if let Some(runner) = state.runners.get(&rule.key) {
            running = true;
            details = runner.listen_errors.clone();
            stats = serde_json::to_value(runner.snapshot()).unwrap_or(stats);
            if rule.auto_firewall {
                firewall = state.fw.status(&rule.key);
                firewall_failed = state.fw.failed(&rule.key);
                if firewall.is_empty() && gately_fwopen::is_loopback(&rule.listen_address) {
                    firewall = gately_fwopen::LOOPBACK_NOTE.to_owned();
                }
            }
        }
        object.insert("running".into(), Value::Bool(running));
        object.insert(
            "error".into(),
            Value::String(state.errors.get(&rule.key).cloned().unwrap_or_default()),
        );
        if !details.is_empty() {
            object.insert(
                "details".into(),
                serde_json::to_value(details).unwrap_or(Value::Null),
            );
        }
        object.insert("stats".into(), stats);
        if !firewall.is_empty() {
            object.insert("firewall".into(), Value::String(firewall));
        }
        if firewall_failed {
            object.insert("firewallFailed".into(), Value::Bool(true));
        }
        view
    }

    fn view_for_key(state: &State, key: &str) -> Value {
        state
            .cfg
            .rules
            .iter()
            .find(|rule| rule.key == key)
            .map(|rule| Self::view_locked(state, rule))
            .unwrap_or(Value::Null)
    }

    fn validate_rule(rule: &mut Rule) -> Result<(), String> {
        rule.validate()?;
        rule.check_knocks()
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        let views = state
            .cfg
            .rules
            .iter()
            .map(|rule| Self::view_locked(&state, rule))
            .collect::<Vec<_>>();
        json_response(Value::Array(views))
    }

    fn handle_create(&self, request: &Request) -> Response {
        let mut rule: Rule = match parse_body(request) {
            Ok(rule) => rule,
            Err(response) => return response,
        };
        rule.key.clear();
        if let Err(error) = Self::validate_rule(&mut rule) {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        rule.key = self.new_key();
        let key = rule.key.clone();
        state.cfg.rules.push(rule);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_locked(&state);
        self.restart_locked(&mut state, &key);
        json_response(Self::view_for_key(&state, &key))
    }

    fn handle_update(&self, request: &Request, key: &str) -> Response {
        let mut rule: Rule = match parse_body(request) {
            Ok(rule) => rule,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.cfg.rules[position].clone();
        config::keep_proxy_pass(&old, &mut rule);
        rule.key = key.to_owned();
        if let Err(error) = Self::validate_rule(&mut rule) {
            return json_error(400, error);
        }
        state.cfg.rules[position] = rule;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_locked(&state);
        self.restart_locked(&mut state, key);
        json_response(Self::view_for_key(&state, key))
    }

    fn handle_copy(&self, request: &Request, source_key: &str) -> Response {
        let mut rule: Rule = match parse_body(request) {
            Ok(rule) => rule,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, source_key) else {
            return json_error(404, "条目不存在");
        };
        let source = state.cfg.rules[position].clone();
        config::keep_proxy_pass(&source, &mut rule);
        rule.key.clear();
        if let Err(error) = Self::validate_rule(&mut rule) {
            return json_error(400, error);
        }
        rule.key = self.new_key();
        let key = rule.key.clone();
        state.cfg.rules.insert(position + 1, rule);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules.remove(position + 1);
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_locked(&state);
        self.restart_locked(&mut state, &key);
        json_response(Self::view_for_key(&state, &key))
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "条目不存在");
        };
        let old = state.cfg.rules.remove(position);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules.insert(position, old);
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_locked(&state);
        Self::stop_rule_locked(&mut state, key);
        json_response(json!({"ok": true}))
    }

    fn handle_enable(&self, request: &Request, key: &str) -> Response {
        #[derive(serde::Deserialize)]
        struct Body {
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "条目不存在");
        };
        if body.enable {
            if let Err(error) = state.cfg.rules[position].check_spa_ports() {
                return json_error(400, error);
            }
        }
        state.cfg.rules[position].enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules[position].enable = !body.enable;
            return json_error(500, format!("保存失败: {error}"));
        }
        self.restart_locked(&mut state, key);
        json_response(Self::view_for_key(&state, key))
    }

    fn handle_order(&self, request: &Request) -> Response {
        #[derive(serde::Deserialize)]
        struct Body {
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        if body.keys.len() != state.cfg.rules.len() {
            return json_error(400, "排序列表与条目数量不一致");
        }
        let old = state.cfg.rules.clone();
        let mut ordered = Vec::with_capacity(old.len());
        for key in &body.keys {
            if let Some(rule) = old.iter().find(|rule| &rule.key == key) {
                ordered.push(rule.clone());
            }
        }
        if ordered.len() != old.len() {
            return json_error(400, "排序列表与条目数量不一致");
        }
        state.cfg.rules = ordered;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_batch_enable(&self, request: &Request) -> Response {
        #[derive(serde::Deserialize)]
        struct Body {
            keys: Vec<String>,
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        if let Err(response) = check_batch(&body.keys) {
            return response;
        }
        let mut state = Self::lock(&self.state);
        for key in &body.keys {
            if body.enable {
                if let Some(rule) = state.cfg.rules.iter().find(|rule| &rule.key == key) {
                    if let Err(error) = rule.check_spa_ports() {
                        return json_error(400, error);
                    }
                }
            }
        }
        let mut changed = 0;
        for rule in &mut state.cfg.rules {
            if body.keys.iter().any(|key| key == &rule.key) && rule.enable != body.enable {
                rule.enable = body.enable;
                changed += 1;
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        for key in &body.keys {
            self.restart_locked(&mut state, key);
        }
        json_response(json!({"changed": changed}))
    }

    fn handle_batch_delete(&self, request: &Request) -> Response {
        #[derive(serde::Deserialize)]
        struct Body {
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        if let Err(response) = check_batch(&body.keys) {
            return response;
        }
        let mut state = Self::lock(&self.state);
        let old = state.cfg.rules.clone();
        state
            .cfg
            .rules
            .retain(|rule| !body.keys.iter().any(|key| key == &rule.key));
        let deleted = old.len() - state.cfg.rules.len();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_locked(&state);
        for key in &body.keys {
            Self::stop_rule_locked(&mut state, key);
        }
        json_response(json!({"deleted": deleted}))
    }

    fn handle_group(&self, request: &Request) -> Response {
        #[derive(serde::Deserialize)]
        struct Body {
            keys: Vec<String>,
            group: String,
        }
        let mut body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        body.group = body.group.trim().to_owned();
        if let Err(error) = config::normalize_group(&mut body.group) {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        for rule in &mut state.cfg.rules {
            if body.keys.iter().any(|key| key == &rule.key) {
                rule.group = body.group.clone();
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_settings(&self, request: &Request) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let state = Self::lock(&self.state);
            return json_response(serde_json::to_value(&state.cfg.settings).unwrap_or(Value::Null));
        }
        let mut settings: Settings = match parse_body(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        settings.normalize();
        if let Err(error) = settings.validate() {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        let old = state.cfg.settings.clone();
        state.cfg.settings = settings.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.settings = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        let keys: Vec<String> = state
            .cfg
            .rules
            .iter()
            .map(|rule| rule.key.clone())
            .collect();
        for key in keys {
            self.restart_locked(&mut state, &key);
        }
        json_response(serde_json::to_value(&settings).unwrap_or(Value::Null))
    }
}

fn check_batch(keys: &[String]) -> Result<(), Response> {
    if keys.is_empty() {
        return Err(json_error(400, "请选择要操作的条目"));
    }
    if keys.len() > MAX_BATCH {
        return Err(json_error(400, format!("一次最多操作 {MAX_BATCH} 个条目")));
    }
    Ok(())
}

fn key_or_param<'a>(request: &'a Request, key: &'a str) -> &'a str {
    request
        .param("key")
        .filter(|value| !value.is_empty())
        .unwrap_or(key)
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

impl ModuleTrait for Module {
    fn id(&self) -> &'static str {
        ID
    }

    fn title(&self) -> &'static str {
        TITLE
    }

    fn init(&mut self, env: &Env) -> Result<(), ModuleError> {
        gately_fwopen::setup(&env.config_dir);
        let store = Store::open(&env.config_dir).map_err(|error| ModuleError(error.0))?;
        let bytes = store
            .load_or_empty(ID)
            .map_err(|error| ModuleError(error.0))?;
        let mut cfg: FileConfig = serde_json::from_slice(&bytes).unwrap_or_default();
        cfg.settings.normalize();
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        if state.migrated > 0 {
            Self::log_locked(
                &state,
                "",
                format!("已从端口转发迁移 {} 条 SNI 分流规则", state.migrated),
            );
        }
        Self::publish_locked(&state);
        Ok(())
    }

    fn start(&mut self, _runtime: &Runtime) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        if !state.cfg.settings.enable {
            Self::log_locked(&state, "", "协议分流模块已禁用");
            return Ok(());
        }
        state.started = true;
        let keys: Vec<String> = state
            .cfg
            .rules
            .iter()
            .filter(|rule| rule.enable)
            .map(|rule| rule.key.clone())
            .collect();
        for key in keys {
            Self::start_rule_locked(self, &mut state, &key);
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        let keys: Vec<String> = state.runners.keys().cloned().collect();
        for key in keys {
            Self::stop_rule_locked(&mut state, &key);
        }
        state.fw.clear_all();
        gately_openports::clear(ID);
        state.started = false;
        Ok(())
    }

    fn routes(&self) -> Vec<ModuleRoute> {
        vec![
            ModuleRoute::new("GET", "rules").scoped("protoroute:read"),
            ModuleRoute::new("POST", "rules").scoped("protoroute:write"),
            ModuleRoute::new("PUT", "rules/{key}").scoped("protoroute:write"),
            ModuleRoute::new("DELETE", "rules/{key}").scoped("protoroute:write"),
            ModuleRoute::new("POST", "rules/{key}/copy").scoped("protoroute:write"),
            ModuleRoute::new("PUT", "rules/{key}/enable").scoped("protoroute:write"),
            ModuleRoute::new("PUT", "rules-order").scoped("protoroute:write"),
            ModuleRoute::new("PUT", "rules-enable").scoped("protoroute:write"),
            ModuleRoute::new("POST", "rules-delete").scoped("protoroute:write"),
            ModuleRoute::new("PUT", "rules-group").scoped("protoroute:write"),
            ModuleRoute::new("GET", "settings").scoped("protoroute:read"),
            ModuleRoute::new("PUT", "settings").scoped("protoroute:write"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/protoroute")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["rules"]) => Some(self.handle_list()),
            ("POST", ["rules"]) => Some(self.handle_create(request)),
            ("PUT", ["rules-order"]) => Some(self.handle_order(request)),
            ("PUT", ["rules-enable"]) => Some(self.handle_batch_enable(request)),
            ("POST", ["rules-delete"]) => Some(self.handle_batch_delete(request)),
            ("PUT", ["rules-group"]) => Some(self.handle_group(request)),
            ("GET" | "PUT", ["settings"]) => {
                let mut owned = request.clone();
                owned.method = method.clone();
                Some(self.handle_settings(&owned))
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

    fn as_log_sourcer(&self) -> Option<&dyn LogSourcer> {
        Some(self)
    }
}

impl LogSourcer for Module {
    fn log_sources(&self) -> Vec<String> {
        let state = Self::lock(&self.state);
        let mut out = Vec::new();
        for rule in &state.cfg.rules {
            let label = config::rule_label(rule);
            if !label.is_empty() && !out.contains(&label) {
                out.push(label);
            }
        }
        out
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = Self::lock(&self.state);
        let enabled = state.cfg.rules.iter().filter(|rule| rule.enable).count();
        let running = state.runners.len();
        if state.errors.is_empty() {
            format!("运行中: {running} / {enabled}")
        } else {
            format!(
                "运行中: {running} / {enabled}（{} 条规则有错误）",
                state.errors.len()
            )
        }
    }
}

impl gately_module::Migrator for Module {
    fn migrate(&mut self, env: &Env) -> Result<(), ModuleError> {
        let store = Store::open(&env.config_dir).map_err(|error| ModuleError(error.0))?;
        let migrated = migration::migrate_from_port_forward(&store).map_err(ModuleError)?;
        Self::lock(&self.state).migrated = migrated;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn request(method: impl Into<String>, path: impl Into<String>, body: Value) -> Request {
        Request {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            version: "HTTP/1.1".into(),
            headers: Vec::new(),
            body: serde_json::to_vec(&body).unwrap(),
            params: Vec::new(),
            identity: None,
        }
    }

    fn test_module() -> (Module, std::path::PathBuf) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-protoroute-{nanos}"));
        let mut module = Module::new();
        module
            .init(&Env::new(&dir, Arc::new(LogBuffer::new(128))))
            .unwrap();
        (module, dir)
    }

    fn rule_body() -> Value {
        json!({
            "name": "分流一",
            "enable": false,
            "protocols": ["tcp"],
            "listenPorts": "4443",
            "upstreamProxy": "socks5://u:secret@127.0.0.1:1080",
            "routes": [{
                "name": "tls",
                "protocol": "tls",
                "domains": ["a.example.com"],
                "targetAddresses": ["127.0.0.1"],
                "targetPort": 8443
            }]
        })
    }

    #[test]
    fn exposes_go_module_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "protoroute");
        assert_eq!(module.title(), "协议分流");
        let routes = module.routes();
        assert_eq!(routes.len(), 12);
        assert!(routes.iter().all(|route| route.scope.is_some()));
        assert!(module
            .handle(&Request::new("GET", "/api/protoroute/rules"))
            .is_some());
        assert!(module
            .handle(&Request::new("GET", "/api/other/rules"))
            .is_none());
    }

    #[test]
    fn crud_round_trip_and_masks_proxy() {
        let (module, dir) = test_module();
        let created = module
            .handle(&request("POST", "/api/protoroute/rules", rule_body()))
            .unwrap();
        assert_eq!(created.status, 200);
        let created: Value = serde_json::from_slice(&created.body).unwrap();
        let key = created["key"].as_str().unwrap().to_owned();
        assert!(key.starts_with("pr"));
        assert_eq!(
            created["upstreamProxy"],
            "socks5://u:********@127.0.0.1:1080"
        );
        assert_eq!(created["running"], false);
        assert!(created["stats"]["routeConns"].as_array().unwrap().len() == 1);

        let list = module
            .handle(&Request::new("GET", "/api/protoroute/rules"))
            .unwrap();
        let list: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);

        let mut update = rule_body();
        update["name"] = json!("改名");
        // 掩码密码沿用旧值，不应因重新提交而清空。
        update["upstreamProxy"] = json!("socks5://u:********@127.0.0.1:1080");
        let updated = module
            .handle(&request(
                "PUT",
                format!("/api/protoroute/rules/{key}"),
                update,
            ))
            .unwrap();
        assert_eq!(updated.status, 200);
        let updated: Value = serde_json::from_slice(&updated.body).unwrap();
        assert_eq!(updated["name"], "改名");

        let enabled = module
            .handle(&request(
                "PUT",
                format!("/api/protoroute/rules/{key}/enable"),
                json!({"enable": true}),
            ))
            .unwrap();
        assert_eq!(enabled.status, 200);

        let copied = module
            .handle(&request(
                "POST",
                format!("/api/protoroute/rules/{key}/copy"),
                rule_body(),
            ))
            .unwrap();
        assert_eq!(copied.status, 200);
        let copied: Value = serde_json::from_slice(&copied.body).unwrap();
        assert_ne!(copied["key"].as_str(), Some(key.as_str()));

        let removed = module
            .handle(&Request::new(
                "DELETE",
                format!("/api/protoroute/rules/{key}"),
            ))
            .unwrap();
        assert_eq!(removed.status, 200);
        let list = module
            .handle(&Request::new("GET", "/api/protoroute/rules"))
            .unwrap();
        let list: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert!(!module.summary().is_empty());
        assert!(!module.as_log_sourcer().unwrap().log_sources().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn settings_are_normalized_and_rejected_when_invalid() {
        let (module, dir) = test_module();
        let current = module
            .handle(&Request::new("GET", "/api/protoroute/settings"))
            .unwrap();
        let current: Value = serde_json::from_slice(&current.body).unwrap();
        assert_eq!(current["defaultMaxConnections"], 256);

        let bad = module
            .handle(&request(
                "PUT",
                "/api/protoroute/settings",
                json!({"perSourceExempt": ["example.com"]}),
            ))
            .unwrap();
        assert_eq!(bad.status, 400);
        let _ = std::fs::remove_dir_all(dir);
    }
}
