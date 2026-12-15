//! Go `internal/modules/portforward` 的 Rust 实现：规则 CRUD、TCP/UDP 转发、访问控制与自动放行。

mod config;
mod lucky;
mod proxy;
mod runtime;

pub use config::{AccessView, FileConfig, Rule, Settings};
pub use lucky::{convert_lucky_document, LuckyOptions, LuckyReport};
pub use runtime::{effective_limits, RuleStats, Runner};

use gately_config::Store;
use gately_fwopen::Group;
use gately_iplist::{self, default_registry, knock_gate};
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, LogSourcer, Module as ModuleTrait, ModuleError, Request, Response, Route, Runtime,
    Summarizer,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: &str = "portforward";
const TITLE: &str = "端口转发";
const MAX_GROUP_LEN: usize = 64;
const MAX_BATCH: usize = 500;

struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    runners: HashMap<String, Runner>,
    errors: HashMap<String, String>,
    fw: Arc<Group>,
    started: bool,
    runtime: Option<Arc<Runtime>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            store: None,
            logs: None,
            cfg: FileConfig::default(),
            runners: HashMap::new(),
            errors: HashMap::new(),
            fw: Group::new("pf"),
            started: false,
            runtime: None,
        }
    }
}

/// 端口转发模块。
#[derive(Clone)]
pub struct Module {
    state: Arc<Mutex<State>>,
    key_counter: Arc<AtomicU64>,
}

impl Default for Module {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                fw: Group::new("pf"),
                ..State::default()
            })),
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
        format!("pf{nanos:x}{counter:x}")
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
        for rule in &state.cfg.rules {
            let label = format!("{ID} / {}", rule.label());
            let access = rule.access.to_access();
            access.add_users(&mut users, &label);
            if !access.knock.is_empty() {
                knocks.entry(access.knock.clone()).or_default().push(label);
            }
        }
        default_registry().set_users(ID, users);
        if let Some(gate) = knock_gate() {
            gate.set_users(ID, knocks);
        }
    }

    fn set_rule_error_locked(state: &mut State, key: &str, failures: usize) {
        let problems = state
            .cfg
            .rules
            .iter()
            .find(|rule| rule.key == key)
            .map(|rule| gately_l4proxy::target_problems(&rule.target_addresses))
            .unwrap_or_default();
        let mut messages = Vec::new();
        if failures > 0 {
            messages.push(format!("{failures} 个监听失败"));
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
        let Some(rule) = rule else {
            state.fw.want(key, Vec::new(), None);
            return;
        };
        if !rule.auto_firewall {
            state.fw.want(key, Vec::new(), None);
            return;
        }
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
        if !rule.mode.is_empty() {
            state.errors.insert(
                key.to_owned(),
                "SNI 与协议分流规则已移到「协议分流」模块".into(),
            );
            return;
        }
        let runtime = state.runtime.clone().unwrap_or_default();
        let cancel = Arc::new(AtomicBool::new(false));
        let mut runner = Runner::new(
            rule.clone(),
            state.cfg.settings.clone(),
            state.logs.as_ref().map(Arc::clone),
            runtime,
            cancel,
        );
        let failures = match runner.start() {
            Ok(()) => 0,
            Err(error) => {
                Self::log_locked(state, &rule.label(), &error);
                state.errors.insert(key.to_owned(), error);
                state.fw.want(key, Vec::new(), None);
                1
            }
        };
        if !state.errors.contains_key(key) && failures == 0 {
            Self::set_rule_error_locked(state, key, 0);
            state.runners.insert(key.to_owned(), runner);
            Self::sync_firewall_locked(state, key);
        }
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
                .map(Rule::label)
                .unwrap_or_else(|| key.to_owned());
            Self::log_locked(state, &source, "已停止");
        }
        state.errors.remove(key);
        state.fw.want(key, Vec::new(), None);
        Self::sync_openports_locked(state);
    }

    fn restart_locked(&self, state: &mut State, key: &str) {
        let settings = state.cfg.settings.clone();
        if let Some(rule) = state.cfg.rules.iter().find(|rule| rule.key == key).cloned() {
            if state.started && rule.enable && settings.enable {
                if let Some(runner) = state.runners.get_mut(key) {
                    if runner.can_update(&rule, &settings) {
                        runner.update(rule.clone(), settings);
                        Self::set_rule_error_locked(state, key, 0);
                        Self::sync_firewall_locked(state, key);
                        return;
                    }
                }
            }
        }
        Self::stop_rule_locked(state, key);
        if state.started && settings.enable {
            Self::start_rule_locked(self, state, key);
        }
    }

    fn restart(&self, key: &str) {
        let this = self.clone();
        let owned = key.to_owned();
        if gately_applyhold::defer(ID, key, move || {
            let mut state = Self::lock(&this.state);
            this.restart_locked(&mut state, &owned);
        }) {
            return;
        }
        let mut state = Self::lock(&self.state);
        self.restart_locked(&mut state, key);
    }

    fn view_locked(state: &State, rule: &Rule) -> Value {
        let mut view = serde_json::to_value(rule).unwrap_or(Value::Null);
        if let Some(object) = view.as_object_mut() {
            object.insert(
                "upstreamProxy".into(),
                Value::String(proxy::mask(&rule.upstream_proxy)),
            );
            object.insert(
                "error".into(),
                Value::String(state.errors.get(&rule.key).cloned().unwrap_or_default()),
            );
            let mut running = false;
            let mut stats = json!({
                "activeConns": 0,
                "totalConns": 0,
                "bytesIn": 0,
                "bytesOut": 0,
                "denied": 0,
            });
            let mut details = Vec::new();
            let mut firewall = String::new();
            let mut firewall_failed = false;
            if let Some(runner) = state.runners.get(&rule.key) {
                running = true;
                details = runner.listen_errors.clone();
                stats = serde_json::to_value(runner.stats()).unwrap_or(stats);
                if rule.auto_firewall {
                    firewall = state.fw.status(&rule.key);
                    firewall_failed = state.fw.failed(&rule.key);
                    if firewall.is_empty() && gately_fwopen::is_loopback(&rule.listen_address) {
                        firewall = gately_fwopen::LOOPBACK_NOTE.to_owned();
                    }
                }
            }
            object.insert("running".into(), Value::Bool(running));
            object.insert("error".into(), view_error(state, rule));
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
        if let Err(error) = rule.validate_mut() {
            return json_error(400, error);
        }
        if let Err(error) = rule.access.to_access().check_sets() {
            return json_error(400, error.0);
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
        drop(state);
        self.restart(&key);
        let state = Self::lock(&self.state);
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
        proxy::keep(&old.upstream_proxy, &mut rule.upstream_proxy);
        rule.key = key.to_owned();
        if let Err(error) = rule.validate_mut() {
            return json_error(400, error);
        }
        if let Err(error) = rule.access.to_access().check_sets() {
            return json_error(400, error.0);
        }
        state.cfg.rules[position] = rule;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_locked(&state);
        drop(state);
        self.restart(key);
        let state = Self::lock(&self.state);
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
        proxy::keep(&source.upstream_proxy, &mut rule.upstream_proxy);
        rule.key.clear();
        if let Err(error) = rule.validate_mut() {
            return json_error(400, error);
        }
        if let Err(error) = rule.access.to_access().check_sets() {
            return json_error(400, error.0);
        }
        rule.key = self.new_key();
        let key = rule.key.clone();
        state.cfg.rules.insert(position + 1, rule);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules.remove(position + 1);
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_locked(&state);
        drop(state);
        self.restart(&key);
        let state = Self::lock(&self.state);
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
        #[derive(Deserialize)]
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
        state.cfg.rules[position].enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules[position].enable = !body.enable;
            return json_error(500, format!("保存失败: {error}"));
        }
        drop(state);
        self.restart(key);
        let state = Self::lock(&self.state);
        json_response(Self::view_for_key(&state, key))
    }

    fn handle_order(&self, request: &Request) -> Response {
        #[derive(Deserialize)]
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
        #[derive(Deserialize)]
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
        drop(state);
        for key in &body.keys {
            self.restart(key);
        }
        json_response(json!({"changed": changed}))
    }

    fn handle_batch_delete(&self, request: &Request) -> Response {
        #[derive(Deserialize)]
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
        #[derive(Deserialize)]
        struct Body {
            keys: Vec<String>,
            group: String,
        }
        let mut body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        body.group = body.group.trim().to_owned();
        if body.group.chars().count() > MAX_GROUP_LEN {
            return json_error(400, format!("分组名称不能超过 {MAX_GROUP_LEN} 个字符"));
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
        drop(state);
        for key in keys {
            self.restart(&key);
        }
        json_response(serde_json::to_value(&settings).unwrap_or(Value::Null))
    }
}

fn view_error(state: &State, rule: &Rule) -> Value {
    Value::String(state.errors.get(&rule.key).cloned().unwrap_or_default())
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
        let store = Store::open(&env.config_dir).map_err(|error| ModuleError(error.0))?;
        let bytes = store
            .load_or_empty(ID)
            .map_err(|error| ModuleError(error.0))?;
        let mut cfg: FileConfig = serde_json::from_slice(&bytes).unwrap_or_default();
        if cfg.rules.is_empty() && cfg.settings == Settings::default() {
            cfg.settings = Settings::default();
        }
        cfg.settings.normalize();
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        Self::publish_locked(&state);
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.runtime = Some(Runtime::new());
        let _ = runtime;
        if !state.cfg.settings.enable {
            if let Some(logs) = state.logs.as_ref() {
                logs.push("info", "", "端口转发模块已禁用");
            }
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
        state.started = false;
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "rules").scoped("portforward:read"),
            Route::new("POST", "rules").scoped("portforward:write"),
            Route::new("PUT", "rules/{key}").scoped("portforward:write"),
            Route::new("DELETE", "rules/{key}").scoped("portforward:write"),
            Route::new("POST", "rules/{key}/copy").scoped("portforward:write"),
            Route::new("PUT", "rules/{key}/enable").scoped("portforward:write"),
            Route::new("PUT", "rules-order").scoped("portforward:write"),
            Route::new("PUT", "rules-enable").scoped("portforward:write"),
            Route::new("POST", "rules-delete").scoped("portforward:write"),
            Route::new("PUT", "rules-group").scoped("portforward:write"),
            Route::new("GET", "settings").scoped("portforward:read"),
            Route::new("PUT", "settings").scoped("portforward:write"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/portforward")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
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
            let label = rule.label();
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

#[cfg(test)]
mod tests {
    use super::*;
    use gately_logbuf::LogBuffer;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    fn request(method: &str, path: &str, body: Value) -> Request {
        let mut request = Request::new(method, path);
        request.body = serde_json::to_vec(&body).unwrap();
        request
    }

    fn free_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    #[test]
    fn routes_match_go_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "portforward");
        assert_eq!(module.title(), "端口转发");
        assert_eq!(module.routes().len(), 12);
        assert!(module
            .handle(&Request::new("GET", "/api/portforward/rules"))
            .is_some());
        assert!(module
            .handle(&Request::new("GET", "/api/unknown"))
            .is_none());
    }

    #[test]
    fn settings_normalize_and_validate() {
        let mut settings = Settings {
            first_data_timeout: 99_999,
            per_source_exempt: vec![" 198.51.100.7 ".into(), "198.51.100.7".into()],
            ..Settings::default()
        };
        settings.normalize();
        assert_eq!(settings.first_data_timeout, 3600);
        assert_eq!(settings.per_source_exempt, vec!["198.51.100.7"]);
        assert!(settings.validate().is_ok());
        settings.per_source_exempt = vec!["bad".into()];
        assert!(settings.validate().is_err());
    }

    #[test]
    fn rule_validate_splits_target_port() {
        let mut rule = Rule {
            protocols: vec!["tcp".into()],
            listen_ports: "18080".into(),
            target_addresses: vec!["127.0.0.1:8080".into()],
            ..Rule::default()
        };
        rule.validate_mut().unwrap();
        assert_eq!(rule.target_addresses, vec!["127.0.0.1"]);
        assert_eq!(rule.target_ports, "8080");
        rule.proxy_protocol = "v3".into();
        assert!(rule.validate_mut().is_err());
    }

    #[test]
    fn crud_round_trip() {
        let dir = std::env::temp_dir().join(format!("gately-pf-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let logs = Arc::new(LogBuffer::new(100));
        let mut module = Module::new();
        module.init(&Env::new(&dir, logs)).unwrap();
        let body = json!({
            "name": "ssh", "enable": true, "protocols": ["tcp"],
            "listenAddress": "127.0.0.1", "listenPorts": "22001",
            "targetAddresses": ["127.0.0.1"], "targetPorts": "22002"
        });
        let response = module.handle(&request("POST", "/api/portforward/rules", body));
        assert_eq!(response.unwrap().status, 200);
        let list = module
            .handle(&Request::new("GET", "/api/portforward/rules"))
            .unwrap();
        let rules: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(rules.as_array().unwrap().len(), 1);
        let key = rules[0]["key"].as_str().unwrap().to_owned();
        let response = module.handle(&request(
            "DELETE",
            &format!("/api/portforward/rules/{key}"),
            json!({}),
        ));
        assert_eq!(response.unwrap().status, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn runner_forwards_tcp_and_counts() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stopper = Arc::clone(&stop);
        let server = thread::spawn(move || {
            for stream in echo.incoming() {
                if stopper.load(Ordering::Acquire) {
                    return;
                }
                if let Ok(mut stream) = stream {
                    let mut buffer = [0_u8; 16];
                    if let Ok(size) = stream.read(&mut buffer) {
                        let _ = stream.write_all(&buffer[..size]);
                    }
                }
            }
        });
        let listen_port = free_port();
        let rule = Rule {
            key: "test".into(),
            name: "echo".into(),
            protocols: vec!["tcp".into()],
            listen_address: "127.0.0.1".into(),
            listen_ports: listen_port.to_string(),
            target_addresses: vec!["127.0.0.1".into()],
            target_ports: echo_port.to_string(),
            ..Rule::default()
        };
        let mut runner = Runner::new(
            rule,
            Settings::default(),
            None,
            Runtime::new(),
            Arc::new(AtomicBool::new(false)),
        );
        runner.start().unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", listen_port)).unwrap();
        client.write_all(b"ping").unwrap();
        let mut reply = [0_u8; 4];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(&reply, b"ping");
        assert!(runner.stats().base.total_conns >= 1);
        runner.stop();
        stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(("127.0.0.1", echo_port));
        let _ = server.join();
    }
}
