//! Go `internal/modules/stun` 的 Rust 实现：STUN 穿透规则、RFC5389 协议引擎、通知与事件。

pub mod config;
pub mod notify;
pub mod proto;
pub mod runner;

use gately_config::Store;
use gately_iplist::{self, Access};
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, LogSourcer, Module as ModuleTrait, ModuleError, Request as HttpRequest, Response, Route,
    Runtime, Summarizer,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

pub use config::{
    AccessConfig, Bind, FileConfig, Rule, Settings, WebhookConfig, DEFAULT_KEEP_ALIVE_SERVERS,
    DEFAULT_STUN_SERVERS,
};
pub use notify::{HookResult, HookVar, ScriptTrial, WebhookTrial};
pub use runner::{
    AddrChange, RuleState, Stats, STATUS_CONNECTING, STATUS_FAILED, STATUS_OK, STATUS_RETRYING,
    STATUS_STOPPED,
};

const ID: &str = "stun";
const TITLE: &str = "STUN 穿透";

/// 带运行状态的规则视图，对应 Go 的 `RuleView`。
#[derive(Debug, Clone, Serialize)]
pub struct RuleView {
    #[serde(flatten)]
    pub rule: Rule,
    pub state: RuleState,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MetricSample {
    pub name: String,
    pub help: String,
    pub kind: String,
    pub labels: HashMap<String, String>,
    pub value: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct InterfaceInfo {
    pub name: String,
    pub addrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
struct TestHookReq {
    key: String,
    name: String,
    target: String,
    webhook: WebhookConfig,
    script: String,
}

struct ModuleState {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    runners: HashMap<String, runner::Runner>,
    notified: Arc<notify::NotifiedStore>,
    fw: Option<Arc<gately_fwopen::Group>>,
    started: bool,
    config_dir: PathBuf,
}

/// STUN 穿透模块。
#[derive(Clone)]
pub struct Module {
    state: Arc<Mutex<ModuleState>>,
    key_counter: Arc<AtomicU64>,
}

impl Default for Module {
    fn default() -> Self {
        Self::new()
    }
}

impl Module {
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(ModuleState {
                store: None,
                logs: None,
                cfg: FileConfig::default(),
                runners: HashMap::new(),
                notified: Arc::new(notify::NotifiedStore::load(std::env::temp_dir())),
                fw: None,
                started: false,
                config_dir: PathBuf::from("."),
            })),
            key_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    fn lock(state: &Arc<Mutex<ModuleState>>) -> MutexGuard<'_, ModuleState> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn new_key(&self) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let counter = self.key_counter.fetch_add(1, Ordering::Relaxed);
        format!("st{nanos:x}{counter:x}")
    }

    fn save_locked(state: &ModuleState) -> Result<(), String> {
        let Some(store) = &state.store else {
            return Ok(());
        };
        let mut bytes = serde_json::to_vec_pretty(&state.cfg).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|error| error.0)
    }

    fn log(state: &ModuleState, level: &str, message: impl Into<String>) {
        if let Some(logs) = &state.logs {
            logs.push(level, "", message);
        }
    }

    fn publish_ipset_users_locked(state: &ModuleState) {
        let refs: Vec<(Access, String)> = state
            .cfg
            .rules
            .iter()
            .map(|rule| (rule.access.to_access(), format!("{} / {}", ID, rule.name)))
            .collect();
        gately_iplist::publish_users(ID, &refs, |item| (&item.0, item.1.clone()));
    }

    fn start_locked(&self, state: &mut ModuleState, rule: &Rule) {
        if !state.started || !rule.enable || !rule.load_err.is_empty() {
            return;
        }
        Self::drop_locked(state, &rule.key);
        let runner = runner::Runner::new(
            rule.clone(),
            state.cfg.settings.clone(),
            state.logs.clone(),
            Arc::clone(&state.notified),
            state.fw.clone(),
        );
        runner.start();
        state.runners.insert(rule.key.clone(), runner);
    }

    fn drop_locked(state: &mut ModuleState, key: &str) {
        if let Some(runner) = state.runners.remove(key) {
            runner.stop();
        }
        gately_stunaddr::delete(key);
    }

    fn restart_locked(state: &mut ModuleState, key: &str) {
        Self::drop_locked(state, key);
        if !state.cfg.settings.enable {
            return;
        }
        if let Some(rule) = state.cfg.rules.iter().find(|rule| rule.key == key).cloned() {
            if rule.enable && rule.load_err.is_empty() {
                let runner = runner::Runner::new(
                    rule,
                    state.cfg.settings.clone(),
                    state.logs.clone(),
                    Arc::clone(&state.notified),
                    state.fw.clone(),
                );
                runner.start();
                state.runners.insert(key.to_owned(), runner);
            }
        }
    }

    fn apply_locked(&self, state: &mut ModuleState, key: &str) {
        if gately_applyhold::active() {
            let holder = Arc::clone(&self.state);
            let queue_key = key.to_owned();
            let action_key = key.to_owned();
            gately_applyhold::defer(ID, &queue_key, move || {
                Self::restart_locked(&mut Self::lock(&holder), &action_key);
            });
            return;
        }
        Self::restart_locked(state, key);
    }

    fn view_locked(state: &ModuleState, rule: &Rule) -> Value {
        let mut value = serde_json::to_value(rule).unwrap_or(Value::Null);
        if let Some(object) = value.as_object_mut() {
            if let Some(webhook) = object.get_mut("webhook").and_then(Value::as_object_mut) {
                for field in ["url", "proxy"] {
                    if let Some(text) = webhook.get(field).and_then(Value::as_str) {
                        let masked = notify::mask_secret(text);
                        webhook.insert(field.to_owned(), Value::String(masked));
                    }
                }
            }
            let snapshot = state
                .runners
                .get(&rule.key)
                .map(|runner| runner.snapshot())
                .unwrap_or_else(|| RuleState {
                    status: STATUS_STOPPED.to_owned(),
                    ..RuleState::default()
                });
            object.insert(
                "state".into(),
                serde_json::to_value(snapshot).unwrap_or(Value::Null),
            );
        }
        value
    }

    fn view_for_key(state: &ModuleState, key: &str) -> Value {
        state
            .cfg
            .rules
            .iter()
            .find(|rule| rule.key == key)
            .map(|rule| Self::view_locked(state, rule))
            .unwrap_or(Value::Null)
    }

    fn find_rule(state: &ModuleState, key: &str) -> Option<usize> {
        state.cfg.rules.iter().position(|rule| rule.key == key)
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

    fn handle_create(&self, request: &HttpRequest) -> Response {
        let mut rule: Rule = match parse_body(request) {
            Ok(rule) => rule,
            Err(response) => return response,
        };
        rule.key.clear();
        if let Err(error) = rule.validate() {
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
        Self::publish_ipset_users_locked(&state);
        self.apply_locked(&mut state, &key);
        json_response(Self::view_for_key(&state, &key))
    }

    fn handle_update(&self, request: &HttpRequest, key: &str) -> Response {
        let mut rule: Rule = match parse_body(request) {
            Ok(rule) => rule,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_rule(&state, key) else {
            return json_error(404, "规则不存在");
        };
        rule.key = key.to_owned();
        if let Err(error) = rule.validate() {
            return json_error(400, error);
        }
        state.cfg.rules[position] = rule;
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_ipset_users_locked(&state);
        self.apply_locked(&mut state, key);
        json_response(Self::view_for_key(&state, key))
    }

    fn handle_copy(&self, request: &HttpRequest, source_key: &str) -> Response {
        let mut rule: Rule = match parse_body(request) {
            Ok(rule) => rule,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_rule(&state, source_key) else {
            return json_error(404, "规则不存在");
        };
        rule.key = self.new_key();
        if let Err(error) = rule.validate() {
            return json_error(400, error);
        }
        let key = rule.key.clone();
        state.cfg.rules.insert(position + 1, rule);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules.remove(position + 1);
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_ipset_users_locked(&state);
        self.apply_locked(&mut state, &key);
        json_response(Self::view_for_key(&state, &key))
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_rule(&state, key) else {
            return json_error(404, "规则不存在");
        };
        let old = state.cfg.rules.remove(position);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules.insert(position, old);
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_ipset_users_locked(&state);
        Self::drop_locked(&mut state, key);
        state.notified.prune(
            &state
                .cfg
                .rules
                .iter()
                .map(|r| r.key.clone())
                .collect::<Vec<_>>(),
        );
        json_response(json!({"ok": true}))
    }

    fn handle_enable(&self, request: &HttpRequest, key: &str) -> Response {
        #[derive(Deserialize)]
        struct Body {
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_rule(&state, key) else {
            return json_error(404, "规则不存在");
        };
        if body.enable && !state.cfg.rules[position].load_err.is_empty() {
            return json_error(
                400,
                format!(
                    "规则配置无效，请编辑修正后保存: {}",
                    state.cfg.rules[position].load_err
                ),
            );
        }
        state.cfg.rules[position].enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules[position].enable = !body.enable;
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_locked(&mut state, key);
        json_response(Self::view_for_key(&state, key))
    }

    fn handle_restart(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        if Self::find_rule(&state, key).is_none() {
            return json_error(404, "规则不存在");
        }
        Self::restart_locked(&mut state, key);
        json_response(json!({"ok": true}))
    }

    fn handle_order(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let old = state.cfg.rules.clone();
        let mut ordered = Vec::with_capacity(old.len());
        for key in &body.keys {
            if let Some(rule) = old.iter().find(|rule| &rule.key == key) {
                if !ordered.iter().any(|rule: &Rule| rule.key == *key) {
                    ordered.push(rule.clone());
                }
            }
        }
        for rule in &old {
            if !ordered.iter().any(|current| current.key == rule.key) {
                ordered.push(rule.clone());
            }
        }
        state.cfg.rules = ordered;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_batch_enable(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            keys: Vec<String>,
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let old = state.cfg.rules.clone();
        for rule in &mut state.cfg.rules {
            if body.keys.iter().any(|key| key == &rule.key) {
                rule.enable = body.enable;
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        let keys: Vec<String> = state
            .cfg
            .rules
            .iter()
            .filter(|rule| body.keys.iter().any(|key| key == &rule.key))
            .map(|rule| rule.key.clone())
            .collect();
        for key in keys {
            self.apply_locked(&mut state, &key);
        }
        json_response(json!({"ok": true}))
    }

    fn handle_batch_delete(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let old = state.cfg.rules.clone();
        state
            .cfg
            .rules
            .retain(|rule| !body.keys.iter().any(|key| key == &rule.key));
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::publish_ipset_users_locked(&state);
        for key in &body.keys {
            Self::drop_locked(&mut state, key);
        }
        state.notified.prune(
            &state
                .cfg
                .rules
                .iter()
                .map(|r| r.key.clone())
                .collect::<Vec<_>>(),
        );
        json_response(json!({"ok": true}))
    }

    fn handle_group(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            keys: Vec<String>,
            group: String,
        }
        let mut body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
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

    fn handle_settings(&self, request: &HttpRequest) -> Response {
        if request.method.eq_ignore_ascii_case("PUT") {
            let mut settings: Settings = match parse_body(request) {
                Ok(settings) => settings,
                Err(response) => return response,
            };
            if let Err(error) = settings.webhook.validate() {
                return json_error(400, format!("全局 Webhook: {error}"));
            }
            settings.normalize();
            let mut state = Self::lock(&self.state);
            let old = state.cfg.settings.clone();
            state.cfg.settings = settings.clone();
            if let Err(error) = Self::save_locked(&state) {
                state.cfg.settings = old;
                return json_error(500, format!("保存失败: {error}"));
            }
            let keys: Vec<String> = state.runners.keys().cloned().collect();
            for key in keys {
                Self::drop_locked(&mut state, &key);
            }
            if settings.enable {
                let rules = state.cfg.rules.clone();
                for rule in rules {
                    self.start_locked(&mut state, &rule);
                }
            }
            return json_response(json!(settings));
        }
        let state = Self::lock(&self.state);
        json_response(json!(state.cfg.settings))
    }

    fn handle_netinterfaces(&self) -> Response {
        json_response(serde_json::to_value(list_interfaces()).unwrap_or(Value::Null))
    }

    fn live_addr(state: &ModuleState, key: &str) -> (String, String, bool) {
        for rule in &state.cfg.rules {
            if !key.is_empty() && rule.key != key {
                continue;
            }
            if let Some(runner) = state.runners.get(&rule.key) {
                let addr = runner.public_addr();
                if let Ok(parsed) = addr.parse::<SocketAddr>() {
                    return (rule.name.clone(), parsed.to_string(), true);
                }
            }
        }
        (String::new(), String::new(), false)
    }

    fn handle_test_hook(&self, request: &HttpRequest) -> Response {
        let mut body: TestHookReq = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut samples = Vec::new();
        match body.target.as_str() {
            "webhook" => {
                body.webhook.enable = true;
                if let Err(error) = body.webhook.validate() {
                    return json_error(400, error);
                }
            }
            "script" => {
                if body.script.trim().is_empty() {
                    return json_error(400, "脚本内容为空");
                }
            }
            other => return json_error(400, format!("未知的测试对象 {other:?}")),
        }
        let state = Self::lock(&self.state);
        let (mut name, addr, live) = Self::live_addr(&state, &body.key);
        if !body.name.trim().is_empty() {
            name = body.name.trim().to_owned();
        }
        if name.is_empty() {
            name = "example-rule".to_owned();
        }
        let addr = if live {
            addr
        } else {
            samples = vec!["ipAddr", "ip", "port"];
            notify::SAMPLE_ADDR.to_owned()
        };
        let socket: SocketAddr = match addr.parse() {
            Ok(socket) => socket,
            Err(error) => return json_error(400, format!("无效地址 {addr}: {error}")),
        };
        let vars = notify::notify_vars(&name, socket);
        let mut result = HookResult {
            vars: notify::hook_vars(&vars, &samples),
            ..HookResult::default()
        };
        if body.target == "webhook" {
            result.webhook = Some(notify::try_webhook(&body.webhook, &vars));
        } else {
            result.script = Some(notify::try_script(&body.script, &vars));
        }
        json_response(serde_json::to_value(result).unwrap_or(Value::Null))
    }

    /// Prometheus 风格样本，供上层指标聚合；`gately_module` 尚未定义 Metricer trait。
    pub fn metrics(&self) -> Vec<MetricSample> {
        let state = Self::lock(&self.state);
        let mut keys: Vec<&String> = state.runners.keys().collect();
        keys.sort_unstable();
        let mut out = Vec::new();
        for key in &keys {
            let runner = &state.runners[*key];
            let snapshot = runner.snapshot();
            let rule = state.cfg.rules.iter().find(|rule| rule.key == **key);
            let name = rule.map(|rule| rule.name.clone()).unwrap_or_default();
            let mut labels = HashMap::new();
            labels.insert("rule".into(), name);
            out.push(MetricSample {
                name: "gately_stun_up".into(),
                help: "Whether the STUN rule currently has a working public mapping (1) or not (0)"
                    .into(),
                kind: "gauge".into(),
                labels: labels.clone(),
                value: if snapshot.status == STATUS_OK {
                    1.0
                } else {
                    0.0
                },
            });
            out.push(MetricSample {
                name: "gately_stun_connections_total".into(),
                help: "Connections handled by the STUN rule's built-in forwarder".into(),
                kind: "counter".into(),
                labels,
                value: snapshot.stats.total_conns as f64,
            });
        }
        out
    }
}

fn list_interfaces() -> Vec<InterfaceInfo> {
    let mut out = Vec::new();
    let local = UdpSocket::bind("0.0.0.0:0")
        .and_then(|socket| {
            socket.connect("203.0.113.1:80")?;
            socket.local_addr()
        })
        .map(|addr| addr.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_owned());
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/net/dev") {
            for line in text.lines().skip(2) {
                let Some((name, _)) = line.split_once(':') else {
                    continue;
                };
                let name = name.trim();
                if name.is_empty() {
                    continue;
                }
                out.push(InterfaceInfo {
                    name: name.to_owned(),
                    addrs: if name == "lo" {
                        vec!["127.0.0.1/8".to_owned()]
                    } else {
                        vec![format!("{local}/32")]
                    },
                });
            }
        }
    }
    if out.is_empty() {
        out.push(InterfaceInfo {
            name: "default".into(),
            addrs: vec![format!("{local}/32")],
        });
    }
    out
}

fn key_or_param<'a>(request: &'a HttpRequest, key: &'a str) -> &'a str {
    request
        .param("key")
        .filter(|value| !value.is_empty())
        .unwrap_or(key)
}

fn parse_body<T: DeserializeOwned>(request: &HttpRequest) -> Result<T, Response> {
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
        let store = Store::open(&env.config_dir)
            .map_err(|error| ModuleError(error.0))?
            .with_history(30);
        let bytes = store
            .load_or_empty(ID)
            .map_err(|error| ModuleError(error.0))?;
        let mut cfg: FileConfig = serde_json::from_slice(&bytes).unwrap_or_default();
        cfg.settings.normalize();
        let notified = Arc::new(notify::NotifiedStore::load(store.dir()));
        let keys: Vec<String> = cfg.rules.iter().map(|rule| rule.key.clone()).collect();
        notified.prune(&keys);
        cfg.migrate_webhook_both();
        for message in config::normalize_loaded(&mut cfg.rules) {
            env.logs.push(
                "error",
                "",
                format!("规则配置无效，已跳过（在界面中修改并保存后恢复）: {message}"),
            );
        }
        let mut state = Self::lock(&self.state);
        state.store = Some(store.clone());
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        state.notified = notified;
        state.config_dir = store.dir().to_path_buf();
        gately_fwopen::setup(store.dir());
        state.fw = Some(gately_fwopen::Group::new(ID));
        Self::publish_ipset_users_locked(&state);
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        let mut state = Self::lock(&self.state);
        state.started = true;
        if !state.cfg.settings.enable {
            Self::log(&state, "info", "STUN 穿透模块已禁用");
            return Ok(());
        }
        let rules = state.cfg.rules.clone();
        for rule in rules {
            self.start_locked(&mut state, &rule);
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.started = false;
        let keys: Vec<String> = state.runners.keys().cloned().collect();
        for key in keys {
            Self::drop_locked(&mut state, &key);
        }
        if let Some(fw) = &state.fw {
            fw.clear_all();
        }
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "rules").scoped("stun:read"),
            Route::new("POST", "rules").scoped("stun:write"),
            Route::new("PUT", "rules/{key}").scoped("stun:write"),
            Route::new("DELETE", "rules/{key}").scoped("stun:write"),
            Route::new("POST", "rules/{key}/copy").scoped("stun:write"),
            Route::new("PUT", "rules/{key}/enable").scoped("stun:write"),
            Route::new("POST", "rules/{key}/restart").scoped("stun:write"),
            Route::new("PUT", "rules-order").scoped("stun:write"),
            Route::new("PUT", "rules-enable").scoped("stun:write"),
            Route::new("POST", "rules-delete").scoped("stun:write"),
            Route::new("PUT", "rules-group").scoped("stun:write"),
            Route::new("GET", "settings").scoped("stun:read"),
            Route::new("PUT", "settings").scoped("stun:write"),
            Route::new("GET", "netinterfaces").scoped("stun:read"),
            Route::new("POST", "test-hook").scoped("stun:write"),
        ]
    }

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        let path = request.path.strip_prefix("/api/stun")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["rules"]) => Some(self.handle_list()),
            ("POST", ["rules"]) => Some(self.handle_create(request)),
            ("PUT", ["rules-order"]) => Some(self.handle_order(request)),
            ("PUT", ["rules-enable"]) => Some(self.handle_batch_enable(request)),
            ("POST", ["rules-delete"]) => Some(self.handle_batch_delete(request)),
            ("PUT", ["rules-group"]) => Some(self.handle_group(request)),
            ("GET", ["settings"]) | ("PUT", ["settings"]) => Some(self.handle_settings(request)),
            ("GET", ["netinterfaces"]) => Some(self.handle_netinterfaces()),
            ("POST", ["test-hook"]) => Some(self.handle_test_hook(request)),
            ("POST", ["rules", key, "copy"]) => {
                Some(self.handle_copy(request, key_or_param(request, key)))
            }
            ("PUT", ["rules", key, "enable"]) => {
                Some(self.handle_enable(request, key_or_param(request, key)))
            }
            ("POST", ["rules", key, "restart"]) => {
                Some(self.handle_restart(key_or_param(request, key)))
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
        state
            .cfg
            .rules
            .iter()
            .map(|rule| rule.name.clone())
            .filter(|name| !name.is_empty())
            .collect()
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = Self::lock(&self.state);
        let mut ok = 0;
        let mut bad = 0;
        for runner in state.runners.values() {
            match runner.snapshot().status.as_str() {
                STATUS_OK => ok += 1,
                STATUS_FAILED | STATUS_RETRYING => bad += 1,
                _ => {}
            }
        }
        format!("已穿透 {} / {}（异常 {bad}）", ok, state.runners.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gately_logbuf::LogBuffer;
    use std::net::TcpListener;

    fn init_module(dir: &std::path::Path) -> Module {
        gately_fwopen::for_testing();
        let mut module = Module::new();
        module
            .init(&Env::new(dir, Arc::new(LogBuffer::new(100))))
            .unwrap();
        module
    }

    fn body(method: &str, path: &str, value: Value) -> HttpRequest {
        let mut request = HttpRequest::new(method, path);
        request.body = value.to_string().into_bytes();
        request
    }

    fn ok(response: Response) -> Value {
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        serde_json::from_slice(&response.body).unwrap()
    }

    #[test]
    fn routes_match_go_contract() {
        let routes = Module::new().routes();
        assert_eq!(routes.len(), 15);
        for route in [
            Route::new("GET", "rules").scoped("stun:read"),
            Route::new("PUT", "rules/{key}/enable").scoped("stun:write"),
            Route::new("POST", "rules/{key}/restart").scoped("stun:write"),
            Route::new("PUT", "rules-group").scoped("stun:write"),
            Route::new("GET", "netinterfaces").scoped("stun:read"),
            Route::new("POST", "test-hook").scoped("stun:write"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {route:?}");
        }
    }

    #[test]
    fn rule_crud_and_delete_clears_stunaddr() {
        let dir = std::env::temp_dir().join(format!("gately-stun-crud-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let create = body(
            "POST",
            "/api/stun/rules",
            json!({
                "name": "ssh", "useGlobalServers": true,
                "targetAddresses": ["127.0.0.1:22"], "enable": false,
                "webhook": {"enable": true, "url": "http://user:pass@example.invalid/hook"}
            }),
        );
        let view = ok(module.handle(&create).unwrap());
        assert_eq!(
            view["webhook"]["url"],
            "http://user:********@example.invalid/hook"
        );
        assert_eq!(view["state"]["status"], STATUS_STOPPED);
        let key = view["key"].as_str().unwrap().to_owned();
        assert_eq!(view["targetPort"], 22);

        let list = ok(module
            .handle(&HttpRequest::new("GET", "/api/stun/rules"))
            .unwrap());
        assert_eq!(list.as_array().unwrap().len(), 1);

        let mut copy = body(
            "POST",
            &format!("/api/stun/rules/{key}/copy"),
            json!({"name": "ssh-copy", "useGlobalServers": true, "targetAddresses": ["127.0.0.1:22"]}),
        );
        copy.params.push(("key".into(), key.clone()));
        let copied = ok(module.handle(&copy).unwrap());
        assert_eq!(copied["name"], "ssh-copy");

        ok(module
            .handle(&body(
                "PUT",
                "/api/stun/rules-order",
                json!({"keys": [copied["key"], key]}),
            ))
            .unwrap());
        let list = ok(module
            .handle(&HttpRequest::new("GET", "/api/stun/rules"))
            .unwrap());
        assert_eq!(list[0]["name"], "ssh-copy");

        ok(module
            .handle(&body(
                "PUT",
                "/api/stun/rules-group",
                json!({"keys": [key.clone()], "group": " home "}),
            ))
            .unwrap());
        let list = ok(module
            .handle(&HttpRequest::new("GET", "/api/stun/rules"))
            .unwrap());
        let grouped = list
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["key"] == key)
            .unwrap();
        assert_eq!(grouped["group"], "home");

        gately_stunaddr::set(
            &key,
            "ssh",
            "203.0.113.5:40000".parse::<SocketAddr>().unwrap(),
        );
        assert!(gately_stunaddr::lookup("ssh").is_some());
        let mut delete = HttpRequest::new("DELETE", "/api/stun/rules/{key}");
        delete.params.push(("key".into(), key.clone()));
        ok(module.handle(&delete).unwrap());
        assert!(gately_stunaddr::lookup("ssh").is_none());
        let list = ok(module
            .handle(&HttpRequest::new("GET", "/api/stun/rules"))
            .unwrap());
        assert_eq!(list.as_array().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_and_invalid_rule_enable() {
        let dir = std::env::temp_dir().join(format!("gately-stun-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("stun.json"),
            r#"{"settings":{"enable":true},"rules":[{"key":"bad","name":"bad","enable":true,"useGlobalServers":true,"heartbeatInterval":100,"stunTimeout":100,"retryInterval":100,"targetAddresses":["127.0.0.1"],"targetPort":22}]}"#,
        )
        .unwrap();
        let module = init_module(&dir);
        let mut enable = HttpRequest::new("PUT", "/api/stun/rules/bad/enable");
        enable.params.push(("key".into(), "bad".into()));
        enable.body = br#"{"enable":true}"#.to_vec();
        assert_eq!(module.handle(&enable).unwrap().status, 400);

        let settings = ok(module
            .handle(&HttpRequest::new("GET", "/api/stun/settings"))
            .unwrap());
        assert_eq!(settings["addrCheckInterval"], 60);
        assert_eq!(settings["stunServers"].as_array().unwrap().len(), 5);
        ok(module.handle(&body(
            "PUT",
            "/api/stun/settings",
            json!({"enable": false, "stunServers": [], "keepAliveServers": [], "addrCheckInterval": 1}),
        )).unwrap());
        let settings = ok(module
            .handle(&HttpRequest::new("GET", "/api/stun/settings"))
            .unwrap());
        assert!(!settings["enable"].as_bool().unwrap());
        assert_eq!(settings["addrCheckInterval"], 60);
        assert_eq!(settings["stunServers"].as_array().unwrap().len(), 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn netinterfaces_and_test_hook() {
        let dir = std::env::temp_dir().join(format!("gately-stun-hook-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let interfaces = ok(module
            .handle(&HttpRequest::new("GET", "/api/stun/netinterfaces"))
            .unwrap());
        assert!(!interfaces.as_array().unwrap().is_empty());

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        });
        let result = ok(module.handle(&body(
            "POST",
            "/api/stun/test-hook",
            json!({
                "key": "missing", "name": "nas-edit", "target": "webhook",
                "webhook": {"url": format!("http://{address}/?a={{ipAddr}}&n={{ruleName}}"), "method": "GET"}
            }),
        )).unwrap());
        let vars: HashMap<&str, &Value> = result["vars"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| (item["name"].as_str().unwrap(), item))
            .collect();
        assert_eq!(vars["ipAddr"]["value"], notify::SAMPLE_ADDR);
        assert_eq!(vars["ipAddr"]["sample"], true);
        assert_eq!(vars["ruleName"]["value"], "nas-edit");
        assert_eq!(result["webhook"]["ok"], true);
        server.join().unwrap();

        assert_eq!(
            module
                .handle(&body("POST", "/api/stun/test-hook", json!({"target": "x"})))
                .unwrap()
                .status,
            400
        );
        assert_eq!(
            module
                .handle(&body(
                    "POST",
                    "/api/stun/test-hook",
                    json!({"target": "script", "script": "  "})
                ))
                .unwrap()
                .status,
            400
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn summary_and_log_sources() {
        let dir = std::env::temp_dir().join(format!("gately-stun-summary-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        ok(module.handle(&body(
            "POST",
            "/api/stun/rules",
            json!({"name": "web", "useGlobalServers": true, "targetAddresses": ["127.0.0.1:80"]}),
        )).unwrap());
        assert_eq!(module.log_sources(), vec!["web".to_owned()]);
        assert_eq!(module.summary(), "已穿透 0 / 0（异常 0）");
        assert!(module.metrics().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    use std::io::{Read, Write};
}
