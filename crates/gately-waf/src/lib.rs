//! Go `internal/modules/waf` 的 Rust 实现：实例配置 CRUD、规则判定纯函数与 CRS 文件视图。
//! Coraza 引擎与雷池送检为占位；重点保证路由、配置、校验与判定语义与 Go 一致。

mod config;

pub use config::{
    crs_file_content, decide_block, host_only, safeline_blocked, validate_safeline_addr,
    FileConfig, Instance, InstanceView, RuleSet, SafeLine, SafeLineTestResult, BODY_LIMIT_PARTIAL,
    BODY_LIMIT_REJECT, CRS_FILES, MODE_BLOCK, MODE_DETECT, RULE_CRS, RULE_CUSTOM,
};

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, HasInstance, Module as ModuleTrait, ModuleError, Request, Response, Route, Runtime,
    Summarizer,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: &str = "waf";
const TITLE: &str = "WAF 防火墙";
const MAX_GROUP_LEN: usize = 64;
const MAX_BATCH: usize = 500;

/// 运行态统计，对齐 Go `compiled` 的启用状态与计数。
#[derive(Debug, Clone, Default)]
pub struct CompiledState {
    pub enabled: bool,
    pub name: String,
    pub blocked: u64,
    pub matched: u64,
}

#[derive(Default)]
struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    states: HashMap<String, CompiledState>,
    errors: HashMap<String, String>,
}

/// WAF 配置状态句柄，供注册表在装配时与 WAF 模块共享同一份实例配置。
#[derive(Clone, Default)]
pub struct StateHandle {
    inner: Arc<Mutex<State>>,
}

impl fmt::Debug for StateHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StateHandle").finish_non_exhaustive()
    }
}

impl HasInstance for StateHandle {
    fn has_instance(&self, key: &str) -> bool {
        let state = Module::lock(self);
        Module::find_position(&state, key).is_some()
    }
}

/// WAF 防火墙模块。
#[derive(Clone)]
pub struct Module {
    state: StateHandle,
    key_counter: Arc<AtomicU64>,
}

impl Default for Module {
    fn default() -> Self {
        Self {
            state: StateHandle::default(),
            key_counter: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl Module {
    pub fn new() -> Self {
        Self::default()
    }

    /// 使用外部提供的共享状态创建模块，使其他模块可以查询同一份实例配置。
    pub fn from_state(state: StateHandle) -> Self {
        Self {
            state,
            key_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    fn lock(state: &StateHandle) -> MutexGuard<'_, State> {
        state
            .inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn new_key(&self) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let counter = self.key_counter.fetch_add(1, Ordering::Relaxed);
        format!("waf{nanos:x}{counter:x}")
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
            logs.push("warn", source, message.into());
        }
    }

    fn find_position(state: &State, key: &str) -> Option<usize> {
        state.cfg.instances.iter().position(|inst| inst.key == key)
    }

    /// 重新编译实例（占位）：保留累计计数，捕获校验错误。
    fn build_locked(state: &mut State, key: &str) {
        let Some(position) = Self::find_position(state, key) else {
            state.states.remove(key);
            state.errors.remove(key);
            return;
        };
        let inst = state.cfg.instances[position].clone();
        let mut compiled = state.states.remove(key).unwrap_or_default();
        compiled.enabled = inst.enable;
        compiled.name = inst.name.clone();
        match config::directives(&inst) {
            Ok(_) => {
                state.errors.remove(key);
            }
            Err(error) => {
                state.errors.insert(key.to_owned(), error.clone());
                Self::log_locked(state, &inst.name, error);
            }
        }
        state.states.insert(key.to_owned(), compiled);
    }

    fn view_locked(state: &State, inst: &Instance) -> Value {
        let compiled = state.states.get(&inst.key).cloned().unwrap_or_default();
        let view = InstanceView {
            instance: inst.clone(),
            error: state.errors.get(&inst.key).cloned().unwrap_or_default(),
            blocked: compiled.blocked,
            matched: compiled.matched,
            safeline_error: String::new(),
            safeline_errors: 0,
        };
        serde_json::to_value(view).unwrap_or(Value::Null)
    }

    fn view_for_key(state: &State, key: &str) -> Value {
        state
            .cfg
            .instances
            .iter()
            .find(|inst| inst.key == key)
            .map(|inst| Self::view_locked(state, inst))
            .unwrap_or(Value::Null)
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        let views = state
            .cfg
            .instances
            .iter()
            .map(|inst| Self::view_locked(&state, inst))
            .collect::<Vec<_>>();
        json_response(Value::Array(views))
    }

    fn handle_create(&self, request: &Request) -> Response {
        let mut inst: Instance = match parse_body(request) {
            Ok(inst) => inst,
            Err(response) => return response,
        };
        inst.key.clear();
        if let Err(error) = inst.validate() {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        inst.key = self.new_key();
        let key = inst.key.clone();
        state.cfg.instances.push(inst);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::build_locked(&mut state, &key);
        json_response(Self::view_for_key(&state, &key))
    }

    fn handle_update(&self, request: &Request, key: &str) -> Response {
        let mut inst: Instance = match parse_body(request) {
            Ok(inst) => inst,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "实例不存在");
        };
        let old = state.cfg.instances[position].clone();
        inst.key = key.to_owned();
        if let Err(error) = inst.validate() {
            return json_error(400, error);
        }
        state.cfg.instances[position] = inst;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::build_locked(&mut state, key);
        json_response(Self::view_for_key(&state, key))
    }

    fn handle_copy(&self, request: &Request, key: &str) -> Response {
        let mut inst: Instance = match parse_body(request) {
            Ok(inst) => inst,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        if Self::find_position(&state, key).is_none() {
            return json_error(404, "实例不存在");
        }
        inst.key.clear();
        if let Err(error) = inst.validate() {
            return json_error(400, error);
        }
        inst.key = self.new_key();
        let new_key = inst.key.clone();
        let position = Self::find_position(&state, key).unwrap_or(0);
        state.cfg.instances.insert(position + 1, inst);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances.remove(position + 1);
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::build_locked(&mut state, &new_key);
        json_response(Self::view_for_key(&state, &new_key))
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "实例不存在");
        };
        let old = state.cfg.instances.remove(position);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances.insert(position, old);
            return json_error(500, format!("保存失败: {error}"));
        }
        state.states.remove(key);
        state.errors.remove(key);
        json_response(json!({"ok": true}))
    }

    fn handle_enable(&self, request: &Request, key: &str) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "实例不存在");
        };
        state.cfg.instances[position].enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances[position].enable = !body.enable;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::build_locked(&mut state, key);
        json_response(json!({"ok": true}))
    }

    fn handle_order(&self, request: &Request) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        if body.keys.len() != state.cfg.instances.len() {
            return json_error(400, "排序列表与条目数量不一致");
        }
        let old = state.cfg.instances.clone();
        let mut ordered = Vec::with_capacity(old.len());
        for key in &body.keys {
            if let Some(inst) = old.iter().find(|inst| &inst.key == key) {
                ordered.push(inst.clone());
            }
        }
        if ordered.len() != old.len() {
            return json_error(400, "排序列表与条目数量不一致");
        }
        state.cfg.instances = ordered;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_batch_enable(&self, request: &Request) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
            #[serde(default)]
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
        for inst in &mut state.cfg.instances {
            if body.keys.iter().any(|key| key == &inst.key) && inst.enable != body.enable {
                inst.enable = body.enable;
                changed += 1;
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        let keys = body.keys.clone();
        for key in keys {
            Self::build_locked(&mut state, &key);
        }
        json_response(json!({"changed": changed}))
    }

    fn handle_batch_delete(&self, request: &Request) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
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
        let old = state.cfg.instances.clone();
        state
            .cfg
            .instances
            .retain(|inst| !body.keys.iter().any(|key| key == &inst.key));
        let deleted = old.len() - state.cfg.instances.len();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        for key in &body.keys {
            state.states.remove(key);
            state.errors.remove(key);
        }
        json_response(json!({"deleted": deleted}))
    }

    fn handle_group(&self, request: &Request) -> Response {
        #[derive(Deserialize)]
        struct Body {
            #[serde(default)]
            keys: Vec<String>,
            #[serde(default)]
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
        for inst in &mut state.cfg.instances {
            if body.keys.iter().any(|key| key == &inst.key) {
                inst.group = body.group.clone();
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_safeline_test(&self, request: &Request) -> Response {
        let mut safe: SafeLine = match parse_body(request) {
            Ok(safe) => safe,
            Err(response) => return response,
        };
        if let Err(error) = safe.validate() {
            return json_error(400, error);
        }
        // 真实检测需连接雷池引擎；此处返回可测试的占位结果。
        let result = SafeLineTestResult {
            code: 200,
            blocked: false,
            message: "safeline test placeholder".into(),
            body: String::new(),
        };
        json_response(serde_json::to_value(result).unwrap_or(Value::Null))
    }

    fn handle_crs_list(&self) -> Response {
        json_response(json!(CRS_FILES))
    }

    fn handle_crs_file(&self, file: &str) -> Response {
        let name = file.rsplit('/').next().unwrap_or(file);
        match config::crs_file_content(name) {
            Some(content) => Response::text(200, content),
            None => json_error(404, "规则文件不存在"),
        }
    }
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
        for inst in &mut cfg.instances {
            inst.fill_defaults();
        }
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        let keys: Vec<String> = state
            .cfg
            .instances
            .iter()
            .map(|inst| inst.key.clone())
            .collect();
        for key in keys {
            Self::build_locked(&mut state, &key);
        }
        Ok(())
    }

    fn start(&mut self, _runtime: &Runtime) -> Result<(), ModuleError> {
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        routes()
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/waf")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["instances"]) => Some(self.handle_list()),
            ("POST", ["instances"]) => Some(self.handle_create(request)),
            ("PUT", ["instances-order"]) => Some(self.handle_order(request)),
            ("PUT", ["instances-enable"]) => Some(self.handle_batch_enable(request)),
            ("POST", ["instances-delete"]) => Some(self.handle_batch_delete(request)),
            ("PUT", ["instances-group"]) => Some(self.handle_group(request)),
            ("POST", ["safeline", "test"]) => Some(self.handle_safeline_test(request)),
            ("GET", ["crs"]) => Some(self.handle_crs_list()),
            ("GET", ["crs", file]) => Some(self.handle_crs_file(file)),
            ("POST", ["instances", key, "copy"]) => {
                Some(self.handle_copy(request, key_or_param(request, key)))
            }
            ("PUT", ["instances", key, "enable"]) => {
                Some(self.handle_enable(request, key_or_param(request, key)))
            }
            ("PUT", ["instances", key]) => {
                Some(self.handle_update(request, key_or_param(request, key)))
            }
            ("DELETE", ["instances", key]) => Some(self.handle_remove(key_or_param(request, key))),
            _ => None,
        }
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = Self::lock(&self.state);
        let count = state.cfg.instances.len();
        let blocked: u64 = state.states.values().map(|compiled| compiled.blocked).sum();
        let level = if blocked > 0 { "（有拦截）" } else { "" };
        format!("实例: {count}（已拦截: {blocked}）{level}")
    }
}

/// 路由表：与 Go `Routes()` 全文逐条对应。
/// `crud.Collection.Register("/instances")` 展开为 9 条标准路由 + Group 共 10 条，
/// 再加 `safeline/test`、`crs`、`crs/{file}` 3 条，共 13 条。
pub fn routes() -> Vec<Route> {
    vec![
        Route::new("GET", "instances").scoped("waf:read"),
        Route::new("POST", "instances").scoped("waf:write"),
        Route::new("POST", "instances/{key}/copy").scoped("waf:write"),
        Route::new("PUT", "instances/{key}").scoped("waf:write"),
        Route::new("DELETE", "instances/{key}").scoped("waf:write"),
        Route::new("PUT", "instances/{key}/enable").scoped("waf:write"),
        Route::new("PUT", "instances-order").scoped("waf:write"),
        Route::new("PUT", "instances-enable").scoped("waf:write"),
        Route::new("POST", "instances-delete").scoped("waf:write"),
        Route::new("PUT", "instances-group").scoped("waf:write"),
        Route::new("POST", "safeline/test").scoped("waf:write"),
        Route::new("GET", "crs").scoped("waf:read"),
        Route::new("GET", "crs/{file}").scoped("waf:read"),
    ]
}

fn key_or_param<'a>(request: &'a Request, key: &'a str) -> &'a str {
    request
        .param("key")
        .filter(|value| !value.is_empty())
        .unwrap_or(key)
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

#[cfg(test)]
mod tests {
    use super::*;
    use gately_logbuf::LogBuffer;

    fn request(method: &str, path: impl Into<String>, body: Value) -> Request {
        let mut request = Request::new(method, path);
        request.body = serde_json::to_vec(&body).unwrap();
        request
    }

    fn init_module(tag: &str) -> (Module, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("gately-waf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut module = Module::new();
        module
            .init(&Env::new(&dir, Arc::new(LogBuffer::new(100))))
            .unwrap();
        (module, dir)
    }

    #[test]
    fn metadata_and_routes_match_go_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "waf");
        assert_eq!(module.title(), "WAF 防火墙");
        assert_eq!(module.routes().len(), 13);
        assert!(module
            .handle(&Request::new("GET", "/api/waf/instances"))
            .is_some());
        assert!(module
            .handle(&Request::new("GET", "/api/unknown"))
            .is_none());
        let all_routes = module.routes();
        let write = all_routes
            .iter()
            .find(|r| r.method == "GET" && r.path == "crs")
            .unwrap();
        assert_eq!(write.scope, Some("waf:read"));
    }

    #[test]
    fn json_field_names_camel_case() {
        let inst = Instance {
            body_limit_mb: 12,
            safe_line: SafeLine {
                timeout_ms: 1500,
                ..SafeLine::default()
            },
            ..Instance::default()
        };
        let value = serde_json::to_value(&inst).unwrap();
        assert!(value.get("bodyLimitMB").is_some());
        assert!(value.get("bodyLimitMb").is_none());
        assert!(value.get("safeline").is_some());
        assert_eq!(value["safeline"]["timeoutMs"], 1500);
    }

    #[test]
    fn crud_create_copy_update_delete() {
        let (module, dir) = init_module("crud");
        let base = json!({
            "name": "default", "enable": true,
            "ruleSets": [{"enable": true, "type": "crs", "param": "REQUEST-942-APPLICATION-ATTACK-SQLI.conf"}]
        });
        let created = module
            .handle(&request("POST", "/api/waf/instances", base))
            .unwrap();
        assert_eq!(created.status, 200);
        let list = module
            .handle(&Request::new("GET", "/api/waf/instances"))
            .unwrap();
        let instances: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(instances.as_array().unwrap().len(), 1);
        assert_eq!(instances[0]["mode"], "block");
        let key = instances[0]["key"].as_str().unwrap().to_owned();
        let copied = module
            .handle(&request(
                "POST",
                format!("/api/waf/instances/{key}/copy"),
                json!({"name": "copy", "enable": false, "ruleSets": []}),
            ))
            .unwrap();
        assert_eq!(copied.status, 200);
        let updated = module
            .handle(&request(
                "PUT",
                format!("/api/waf/instances/{key}"),
                json!({"name": "renamed", "enable": true, "mode": "detect", "ruleSets": []}),
            ))
            .unwrap();
        assert_eq!(updated.status, 200);
        let after: Value = serde_json::from_slice(&updated.body).unwrap();
        assert_eq!(after["name"], "renamed");
        assert_eq!(after["mode"], "detect");
        let removed = module
            .handle(&request(
                "DELETE",
                format!("/api/waf/instances/{key}"),
                json!({}),
            ))
            .unwrap();
        assert_eq!(removed.status, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn group_order_enable_and_batch() {
        let (module, dir) = init_module("batch");
        let mk = |name: &str| json!({"name": name, "enable": true, "ruleSets": []});
        assert_eq!(
            module
                .handle(&request("POST", "/api/waf/instances", mk("a")))
                .unwrap()
                .status,
            200
        );
        assert_eq!(
            module
                .handle(&request("POST", "/api/waf/instances", mk("b")))
                .unwrap()
                .status,
            200
        );
        let list = module
            .handle(&Request::new("GET", "/api/waf/instances"))
            .unwrap();
        let instances: Value = serde_json::from_slice(&list.body).unwrap();
        let keys: Vec<String> = instances
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["key"].as_str().unwrap().to_owned())
            .collect();
        let reversed: Vec<&String> = keys.iter().rev().collect();
        assert_eq!(
            module
                .handle(&request(
                    "PUT",
                    "/api/waf/instances-order",
                    json!({"keys": reversed})
                ))
                .unwrap()
                .status,
            200
        );
        assert_eq!(
            module
                .handle(&request(
                    "PUT",
                    "/api/waf/instances-group",
                    json!({"keys": [&keys[0]], "group": " core "})
                ))
                .unwrap()
                .status,
            200
        );
        let enable = module
            .handle(&request(
                "PUT",
                "/api/waf/instances-enable",
                json!({"keys": &keys, "enable": false}),
            ))
            .unwrap();
        assert_eq!(enable.status, 200);
        let body: Value = serde_json::from_slice(&enable.body).unwrap();
        assert_eq!(body["changed"], 2);
        let deleted = module
            .handle(&request(
                "POST",
                "/api/waf/instances-delete",
                json!({"keys": &keys}),
            ))
            .unwrap();
        assert_eq!(deleted.status, 200);
        let body: Value = serde_json::from_slice(&deleted.body).unwrap();
        assert_eq!(body["deleted"], 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crs_and_safeline_test_routes() {
        let (module, dir) = init_module("crs");
        let crs = module.handle(&Request::new("GET", "/api/waf/crs")).unwrap();
        assert_eq!(crs.status, 200);
        let files: Value = serde_json::from_slice(&crs.body).unwrap();
        assert!(files.as_array().unwrap().len() >= 20);
        let file = module
            .handle(&Request::new(
                "GET",
                "/api/waf/crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
            ))
            .unwrap();
        assert_eq!(file.status, 200);
        let missing = module
            .handle(&Request::new("GET", "/api/waf/crs/unknown.conf"))
            .unwrap();
        assert_eq!(missing.status, 404);
        let test = module
            .handle(&request(
                "POST",
                "/api/waf/safeline/test",
                json!({"enable": true, "addr": "127.0.0.1:8000"}),
            ))
            .unwrap();
        assert_eq!(test.status, 200);
        let result: Value = serde_json::from_slice(&test.body).unwrap();
        assert_eq!(result["blocked"], false);
        let bad = module
            .handle(&request(
                "POST",
                "/api/waf/safeline/test",
                json!({"enable": true, "addr": "bad"}),
            ))
            .unwrap();
        assert_eq!(bad.status, 400);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn summarizer_reports_instances() {
        let (module, dir) = init_module("summary");
        let summary = module.summary();
        assert!(summary.contains("实例: 0"));
        module
            .handle(&request(
                "POST",
                "/api/waf/instances",
                json!({"name": "w", "enable": true, "ruleSets": []}),
            ))
            .unwrap();
        let summary = module.summary();
        assert!(summary.contains("实例: 1"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
