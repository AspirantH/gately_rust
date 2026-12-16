//! Go `internal/modules/perf` 的 Rust 实现：采样、环形历史、告警规则 CRUD 与状态输出。
//!
//! 采样源通过 [`HostSource`] 抽象注入；默认实现返回占位数据，不读取 `/proc` 或执行命令，
//! 生产装配改用读取 `/proc` 的 [`SystemSource`]，并按 Go 的 5 秒周期持续采样。

mod config;
mod proc_source;
mod runtime;

pub use config::{
    metric_by_id, percent, percentile, throughput, to_host_sample, FileConfig, HostSample,
    HostSnapshot, MetricDef, ProcessSample, Rule, SiteSample, MAX_RULES, METRICS, METRIC_HOST_CPU,
    METRIC_HOST_MEM, METRIC_PROC_CPU, METRIC_SITE_5XX, OP_GE, OP_GT, OP_LE, OP_LT, UNKNOWN,
};
pub use proc_source::SystemSource;
pub use runtime::{
    metric_value, overview, prometheus_samples, AlertState, Engine, Overview, Point, Ring, Sample,
};

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, Module as ModuleTrait, ModuleError, Request, Response, Route, Runtime, Summarizer,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const ID: &str = "perf";
pub const TITLE: &str = "性能监控";
const HISTORY_CAPACITY: usize = 12_000;
/// Go perf `sampleInterval`：每 5 秒采样一次。
const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);

/// 主机采样源；真实实现可读取 /proc 或执行系统命令。
pub trait HostSource: Send + Sync {
    fn snapshot(&self) -> HostSnapshot;
}

/// 默认采样源：只提供确定的占位值，避免测试触碰宿主机。
#[derive(Debug, Default)]
pub struct StaticSource;

impl HostSource for StaticSource {
    fn snapshot(&self) -> HostSnapshot {
        HostSnapshot {
            hostname: "gately".into(),
            cpu_usage: Some(0.0),
            ..HostSnapshot::default()
        }
    }
}

struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    source: Arc<dyn HostSource>,
    history: Ring<HostSample>,
    engine: Engine,
    alerts: Vec<AlertState>,
    sites: Vec<SiteSample>,
    procs: Vec<ProcessSample>,
    started: bool,
    stop: Arc<AtomicBool>,
    sampler: Option<JoinHandle<()>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            store: None,
            logs: None,
            cfg: FileConfig::default(),
            source: Arc::new(StaticSource),
            history: Ring::new(HISTORY_CAPACITY),
            engine: Engine::new(),
            alerts: Vec::new(),
            sites: Vec::new(),
            procs: Vec::new(),
            started: false,
            stop: Arc::new(AtomicBool::new(false)),
            sampler: None,
        }
    }
}

/// 性能监控模块。
#[derive(Clone)]
pub struct Module {
    state: Arc<Mutex<State>>,
}

impl Default for Module {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
        }
    }
}

impl Module {
    /// 供 registry 使用的无参构造。
    pub fn new() -> Self {
        Self::default()
    }

    /// 注入采样源（测试或真实系统采集器）。
    pub fn with_source(source: Arc<dyn HostSource>) -> Self {
        let module = Self::default();
        module
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .source = source;
        module
    }

    fn lock(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn save_locked(state: &State) -> Result<(), String> {
        let Some(store) = &state.store else {
            return Ok(());
        };
        let mut bytes = serde_json::to_vec_pretty(&state.cfg).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|error| error.0)
    }

    /// 采样一次、更新环形历史并评估告警。
    pub fn sample_once(&self) -> Vec<AlertState> {
        let now = now_secs();
        let (snapshot, rules) = {
            let state = Self::lock(&self.state);
            (state.source.snapshot(), state.cfg.rules.clone())
        };
        let sample = to_host_sample(&snapshot, now);
        let mut state = Self::lock(&self.state);
        state.history.push(sample.clone());
        let events = state.engine.tick(now, &sample, &rules);
        state.alerts = state.engine.alerts(&rules);
        for event in &events {
            if let Some(logs) = &state.logs {
                logs.push("warn", ID, format!("{}：{}", event.name, event.message));
            }
        }
        events
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        json_response(json!(state.cfg.rules))
    }

    fn handle_create(&self, request: &Request, new_key: impl FnOnce() -> String) -> Response {
        let mut rule: Rule = match parse_body(request) {
            Ok(rule) => rule,
            Err(response) => return response,
        };
        if rule.key.is_empty() {
            rule.key = new_key();
        }
        let mut state = Self::lock(&self.state);
        if state.cfg.rules.iter().any(|item| item.key == rule.key) {
            return json_error(400, "规则 key 已存在");
        }
        if state.cfg.rules.len() >= MAX_RULES {
            return json_error(400, format!("最多 {MAX_RULES} 条规则"));
        }
        if let Err(error) = rule.validate() {
            return json_error(400, error);
        }
        state.cfg.rules.push(rule.clone());
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!(rule))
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
        updated.key = key.to_string();
        if let Err(error) = updated.validate() {
            return json_error(400, error);
        }
        let old = state.cfg.rules[index].clone();
        state.cfg.rules[index] = updated.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules[index] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!(updated))
    }

    fn handle_copy(
        &self,
        request: &Request,
        source_key: &str,
        new_key: impl FnOnce() -> String,
    ) -> Response {
        let _ = request;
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
        let mut copy = source;
        copy.key = new_key();
        copy.name = format!("{} 副本", copy.name);
        if let Err(error) = copy.validate() {
            return json_error(400, error);
        }
        state.cfg.rules.push(copy.clone());
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.rules.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!(copy))
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(index) = state.cfg.rules.iter().position(|rule| rule.key == key) else {
            return json_error(404, "规则不存在");
        };
        state.cfg.rules.remove(index);
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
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
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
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

    fn handle_overview(&self, request: &Request) -> Response {
        let range = request
            .query
            .split('&')
            .find_map(|pair| pair.strip_prefix("range="))
            .unwrap_or("");
        let state = Self::lock(&self.state);
        match overview(range, &state.history) {
            Ok(value) => json_response(json!(value)),
            Err(error) => json_error(400, error),
        }
    }

    fn handle_metrics(&self) -> Response {
        let state = Self::lock(&self.state);
        let samples = prometheus_samples(
            state.history.latest(),
            &state.cfg.rules,
            &state.engine.firing_counts(),
        );
        json_response(json!(samples))
    }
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

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn module_new_key() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("pf{nanos:x}")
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
        for rule in &mut cfg.rules {
            rule.fill_defaults();
        }
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        let _ = runtime;
        let stop = {
            let mut state = Self::lock(&self.state);
            if state.started {
                return Ok(());
            }
            state.started = true;
            state.stop.store(false, Ordering::Relaxed);
            Arc::clone(&state.stop)
        };
        // 首屏立即有一条采样，之后按 Go 的 5 秒周期持续更新差值与告警。
        self.sample_once();
        let worker = Module {
            state: Arc::clone(&self.state),
        };
        let handle = thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                thread::sleep(SAMPLE_INTERVAL);
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                worker.sample_once();
            }
        });
        Self::lock(&self.state).sampler = Some(handle);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let handle = {
            let mut state = Self::lock(&self.state);
            state.started = false;
            state.stop.store(true, Ordering::Relaxed);
            state.sampler.take()
        };
        if let Some(handle) = handle {
            let _ = handle.join();
        }
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "rules").scoped("perf:read"),
            Route::new("POST", "rules").scoped("perf:write"),
            Route::new("POST", "rules/{key}/copy").scoped("perf:write"),
            Route::new("PUT", "rules/{key}").scoped("perf:write"),
            Route::new("DELETE", "rules/{key}").scoped("perf:write"),
            Route::new("PUT", "rules/{key}/enable").scoped("perf:write"),
            Route::new("PUT", "rules-order").scoped("perf:write"),
            Route::new("PUT", "rules-enable").scoped("perf:write"),
            Route::new("POST", "rules-delete").scoped("perf:write"),
            Route::new("PUT", "rules-group").scoped("perf:write"),
            Route::new("GET", "metrics").scoped("perf:read"),
            Route::new("GET", "overview").scoped("perf:read"),
            Route::new("GET", "sites").scoped("perf:read"),
            Route::new("GET", "alerts").scoped("perf:read"),
            Route::new("GET", "processes").scoped("perf:read"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/perf")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|part| !part.is_empty())
            .collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["rules"]) => Some(self.handle_list()),
            ("POST", ["rules"]) => Some(self.handle_create(request, module_new_key)),
            ("PUT", ["rules-order"]) => Some(self.handle_order(request)),
            ("PUT", ["rules-enable"]) => Some(self.handle_keys(request, "enable")),
            ("POST", ["rules-delete"]) => Some(self.handle_keys(request, "delete")),
            ("PUT", ["rules-group"]) => Some(self.handle_keys(request, "group")),
            ("GET", ["metrics"]) => Some(self.handle_metrics()),
            ("GET", ["overview"]) => Some(self.handle_overview(request)),
            ("GET", ["sites"]) => {
                let state = Self::lock(&self.state);
                Some(json_response(json!(state.sites)))
            }
            ("GET", ["alerts"]) => {
                let state = Self::lock(&self.state);
                Some(json_response(json!(state.alerts)))
            }
            ("GET", ["processes"]) => {
                let state = Self::lock(&self.state);
                Some(json_response(json!(state.procs)))
            }
            ("PUT", ["rules", key, "enable"]) => {
                Some(self.handle_enable(request, key_or_param(request, key)))
            }
            ("POST", ["rules", key, "copy"]) => {
                Some(self.handle_copy(request, key_or_param(request, key), module_new_key))
            }
            ("PUT", ["rules", key]) => {
                Some(self.handle_update(request, key_or_param(request, key)))
            }
            ("DELETE", ["rules", key]) => Some(self.handle_remove(key_or_param(request, key))),
            _ => None,
        }
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = Self::lock(&self.state);
        let enabled = state.cfg.rules.iter().filter(|rule| rule.enable).count();
        let firing = state
            .alerts
            .iter()
            .filter(|alert| alert.state == "firing")
            .count();
        format!("告警规则: {enabled}; 触发中的告警: {firing}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gately_logbuf::LogBuffer;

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

    fn rule_body(name: &str) -> Value {
        json!({
            "name": name,
            "enable": true,
            "metric": "host.cpu",
            "op": ">",
            "threshold": 80.0,
            "duration": 1,
            "level": "warn",
        })
    }

    fn module_with_rule() -> (Module, String) {
        let module = Module::new();
        let response = module
            .handle(&request("POST", "/api/perf/rules", rule_body("cpu")))
            .unwrap();
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let list = module
            .handle(&Request::new("GET", "/api/perf/rules"))
            .unwrap();
        let value: Value = serde_json::from_slice(&list.body).unwrap();
        (module, value[0]["key"].as_str().unwrap().to_string())
    }

    #[test]
    fn routes_and_title_match_go_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "perf");
        assert_eq!(module.title(), "性能监控");
        assert_eq!(module.routes().len(), 15);
        assert!(module.routes().iter().any(|route| route.path == "overview"));
        assert!(module
            .handle(&Request::new("GET", "/api/unknown/rules"))
            .is_none());
    }

    #[test]
    fn metric_definitions_follow_go_order() {
        assert_eq!(METRICS.len(), 10);
        assert_eq!(METRICS[0].id, "host.cpu");
        assert_eq!(METRICS[9].id, "upstream.conns");
        assert_eq!(metric_by_id("site.qps").unwrap().unit, "req/s");
        assert!(metric_by_id("missing").is_none());
    }

    #[test]
    fn rule_defaults_and_validation() {
        let mut rule = Rule {
            name: "cpu".into(),
            metric: METRIC_SITE_5XX.into(),
            op: OP_GT.into(),
            threshold: 5.0,
            duration: 1,
            ..Rule::default()
        };
        rule.validate().unwrap();
        assert_eq!(rule.level, "warn");
        assert_eq!(rule.min_requests, 20);
        rule.threshold = 200.0;
        assert!(rule.validate().is_err());
        rule.threshold = 5.0;
        rule.op = "==".into();
        assert!(rule.validate().is_err());
    }

    #[test]
    fn compare_and_signature() {
        let rule = Rule {
            metric: METRIC_HOST_CPU.into(),
            op: OP_GE.into(),
            threshold: 80.0,
            duration: 3,
            min_requests: 0,
            ..Rule::default()
        };
        assert!(rule.compare(80.0));
        assert!(!rule.compare(79.0));
        let mut renamed = rule.clone();
        renamed.name = "renamed".into();
        assert_eq!(rule.signature(), renamed.signature());
        renamed.duration = 4;
        assert_ne!(rule.signature(), renamed.signature());
    }

    #[test]
    fn sampling_math() {
        assert_eq!(percent(1, 4), Some(25.0));
        assert_eq!(percent(1, 0), None);
        assert_eq!(throughput(1_000, 2.0), Some(500.0));
        assert_eq!(throughput(1_000, 0.0), None);
        assert_eq!(percentile(&[5.0, 1.0, 3.0], 1.0), Some(5.0));
        assert_eq!(percentile(&[], 0.5), None);
    }

    #[test]
    fn host_snapshot_conversion() {
        let snapshot = HostSnapshot {
            hostname: "host".into(),
            cpu_usage: Some(12.5),
            memory_used: 50,
            memory_total: 200,
            disk_used: 1,
            disk_total: 4,
            process_rss_bytes: 2 * 1024 * 1024,
            network_bytes: Some(123),
            managed_cpu: vec![1.0, 2.0],
            ..HostSnapshot::default()
        };
        let sample = to_host_sample(&snapshot, 42);
        assert_eq!(sample.at, 42);
        assert_eq!(sample.cpu, Some(12.5));
        assert_eq!(sample.mem, Some(25.0));
        assert_eq!(sample.disk, Some(25.0));
        assert_eq!(sample.proc_rss, Some(2.0));
        assert_eq!(sample.child_cpu, Some(3.0));
        assert_eq!(sample.network_bytes, Some(123));
    }

    #[test]
    fn sample_once_updates_history_and_prometheus() {
        let module = Module::new();
        module.sample_once();
        let state = Module::lock(&module.state);
        assert_eq!(state.history.len(), 1);
        let samples = prometheus_samples(
            state.history.latest(),
            &state.cfg.rules,
            &state.engine.firing_counts(),
        );
        assert!(samples
            .iter()
            .any(|sample| sample.name == "gately_host_cpu_usage_percent"));
    }

    #[test]
    fn start_spawns_sampler_and_stop_joins_it() {
        let mut module = Module::new();
        let runtime = Runtime::new();
        module.start(&runtime).unwrap();
        assert!(Module::lock(&module.state).started);
        assert!(Module::lock(&module.state).sampler.is_some());
        module.stop().unwrap();
        let state = Module::lock(&module.state);
        assert!(!state.started);
        assert!(state.sampler.is_none());
    }

    #[test]
    fn crud_round_trip_and_overview_validation() {
        let (module, key) = module_with_rule();
        let response = module
            .handle(&key_request(
                "PUT",
                "/api/perf/rules/{key}",
                &key,
                json!({
                    "key": key,
                    "name": "cpu-2",
                    "enable": false,
                    "metric": "host.cpu",
                    "op": ">",
                    "threshold": 90.0,
                    "duration": 2,
                }),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let copy = module
            .handle(&key_request(
                "POST",
                "/api/perf/rules/{key}/copy",
                &key,
                Value::Null,
            ))
            .unwrap();
        assert_eq!(copy.status, 200);
        let invalid = module
            .handle(&{
                let mut request = Request::new("GET", "/api/perf/overview");
                request.query = "range=7d".into();
                request
            })
            .unwrap();
        assert_eq!(invalid.status, 400);
        let removed = module
            .handle(&key_request(
                "DELETE",
                "/api/perf/rules/{key}",
                &key,
                Value::Null,
            ))
            .unwrap();
        assert_eq!(removed.status, 200);
    }

    #[test]
    fn view_endpoints_and_summary() {
        let (module, _) = module_with_rule();
        for path in ["metrics", "overview", "sites", "alerts", "processes"] {
            let response = module
                .handle(&Request::new("GET", format!("/api/perf/{path}")))
                .unwrap();
            assert_eq!(response.status, 200, "{path}");
        }
        assert!(module.summary().contains("告警规则: 1"));
    }

    #[test]
    fn config_persists_in_store() {
        let dir = std::env::temp_dir().join(format!("gately-perf-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let env = Env::new(&dir, Arc::new(LogBuffer::new(64)));
        {
            let mut module = Module::new();
            module.init(&env).unwrap();
            let response = module
                .handle(&request("POST", "/api/perf/rules", rule_body("persisted")))
                .unwrap();
            assert_eq!(response.status, 200);
        }
        let bytes = std::fs::read(dir.join("perf.json")).unwrap();
        let cfg: FileConfig = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(cfg.rules[0].name, "persisted");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
