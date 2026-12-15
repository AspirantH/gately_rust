//! Go `internal/modules/wol` 的 Rust 实现：设备 CRUD、魔术包唤醒、远程关机与客户端轮询。
//!
//! 真实网络发送抽象为 [`PacketSender`]；关闭命令只生成结果描述，不执行宿主机命令。

mod config;
mod runtime;

pub use config::{
    keep_secret, magic_packet, mask, new_agent_token, parse_mac, valid_agent_token, BemfaSettings,
    Device, FileConfig, HttpAction, MODE_AGENT, MODE_HTTP, MODE_SSH, SECRET_MASK,
};
pub use runtime::{
    agent_script, agent_script as public_agent_script, form_value, script_digest, wake, AgentHub,
    AgentInfo, PacketSender, RecordingSender, UdpSender, AGENT_SCRIPTS,
};

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, Module as ModuleTrait, ModuleError, PublicRouter, Request, Response, Route, Runtime,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, MutexGuard};

pub const ID: &str = "wol";
pub const TITLE: &str = "网络唤醒";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct PowerRequest {
    #[serde(default)]
    action: String,
}

impl Default for PowerRequest {
    fn default() -> Self {
        Self {
            action: "shutdown".into(),
        }
    }
}

struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    sender: Arc<dyn PacketSender>,
    hub: AgentHub,
    started: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            store: None,
            logs: None,
            cfg: FileConfig::default(),
            sender: Arc::new(UdpSender),
            hub: AgentHub::new(),
            started: false,
        }
    }
}

/// 网络唤醒模块。
#[derive(Clone)]
pub struct Module {
    state: Arc<Mutex<State>>,
}

impl Default for Module {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                sender: Arc::new(UdpSender),
                ..State::default()
            })),
        }
    }
}

impl Module {
    /// 供 registry 使用的无参构造。
    pub fn new() -> Self {
        Self::default()
    }

    /// 注入发送器；测试可用 [`RecordingSender`] 截获数据包。
    pub fn with_sender(sender: Arc<dyn PacketSender>) -> Self {
        let module = Self::default();
        module
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .sender = sender;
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

    fn log_locked(state: &State, source: &str, message: impl Into<String>) {
        if let Some(logs) = &state.logs {
            logs.push("info", source, message.into());
        }
    }

    fn view(device: &Device) -> Value {
        serde_json::to_value(device)
            .map(|mut value| {
                value["agentToken"] = json!(mask(&device.agent_token));
                value
            })
            .unwrap_or(Value::Null)
    }

    fn find(state: &State, key: &str) -> Option<Device> {
        state
            .cfg
            .devices
            .iter()
            .find(|device| device.key == key)
            .cloned()
    }

    fn check_locked(state: &State, device: &Device) -> Result<(), String> {
        if device.bemfa_topic.is_empty() {
            return Ok(());
        }
        for other in &state.cfg.devices {
            if other.key != device.key
                && other.bemfa_topic.eq_ignore_ascii_case(&device.bemfa_topic)
            {
                return Err(format!(
                    "巴法云主题 {} 已被设备「{}」使用",
                    device.bemfa_topic, other.name
                ));
            }
        }
        Ok(())
    }

    fn token_from_request(request: &Request) -> String {
        if let Some(header) = request.header("authorization") {
            if let Some(token) = header.strip_prefix("Bearer ") {
                return token.trim().to_string();
            }
        }
        form_value(&request.body, "token").unwrap_or_default()
    }

    fn agent_device(&self, token: &str) -> Option<Device> {
        if !valid_agent_token(token) {
            return None;
        }
        let state = Self::lock(&self.state);
        state
            .cfg
            .devices
            .iter()
            .find(|device| {
                device.shutdown_mode == MODE_AGENT
                    && valid_agent_token(&device.agent_token)
                    && tokens_equal(token, &device.agent_token)
            })
            .cloned()
    }

    /// 免登录客户端凭据校验，对应 Go 的 `PublicAuth`。
    pub fn public_auth(&self, request: &Request) -> bool {
        self.agent_device(&Self::token_from_request(request))
            .is_some()
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        let views: Vec<Value> = state.cfg.devices.iter().map(Self::view).collect();
        json_response(json!(views))
    }

    fn handle_create(&self, request: &Request, new_key: impl FnOnce() -> String) -> Response {
        let mut device: Device = match parse_body(request) {
            Ok(device) => device,
            Err(response) => return response,
        };
        if device.key.is_empty() {
            device.key = new_key();
        }
        let mut state = Self::lock(&self.state);
        if Self::find(&state, &device.key).is_some() {
            return json_error(400, "设备 key 已存在");
        }
        if let Err(error) = device.validate() {
            return json_error(400, error);
        }
        if let Err(error) = Self::check_locked(&state, &device) {
            return json_error(400, error);
        }
        let view = Self::view(&device);
        state.cfg.devices.push(device);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.devices.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(view)
    }

    fn handle_update(&self, request: &Request, key: &str) -> Response {
        let mut updated: Device = match parse_body(request) {
            Ok(device) => device,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(index) = state
            .cfg
            .devices
            .iter()
            .position(|device| device.key == key)
        else {
            return json_error(404, "设备不存在");
        };
        let old = state.cfg.devices[index].clone();
        updated.key = old.key.clone();
        keep_secret(&old.agent_token, &mut updated.agent_token);
        if let Err(error) = updated.validate() {
            return json_error(400, error);
        }
        if let Err(error) = Self::check_locked(&state, &updated) {
            return json_error(400, error);
        }
        state.cfg.devices[index] = updated.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.devices[index] = old.clone();
            return json_error(500, format!("保存失败: {error}"));
        }
        if old.shutdown_mode != MODE_AGENT || old.agent_token != updated.agent_token {
            state.hub.drop(key);
        }
        json_response(Self::view(&updated))
    }

    fn handle_copy(
        &self,
        request: &Request,
        source_key: &str,
        new_key: impl FnOnce() -> String,
    ) -> Response {
        let _ = request;
        let mut state = Self::lock(&self.state);
        let Some(source) = Self::find(&state, source_key) else {
            return json_error(404, "设备不存在");
        };
        let mut copy = source;
        copy.key = new_key();
        copy.name = format!("{} 副本", copy.name);
        copy.agent_token.clear();
        copy.bemfa_topic.clear();
        if let Err(error) = copy.validate() {
            return json_error(400, error);
        }
        let view = Self::view(&copy);
        state.cfg.devices.push(copy);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.devices.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(view)
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(index) = state
            .cfg
            .devices
            .iter()
            .position(|device| device.key == key)
        else {
            return json_error(404, "设备不存在");
        };
        state.cfg.devices.remove(index);
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        state.hub.drop(key);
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
        let Some(device) = state
            .cfg
            .devices
            .iter_mut()
            .find(|device| device.key == key)
        else {
            return json_error(404, "设备不存在");
        };
        device.enable = enable;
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
            let Some(device) = state
                .cfg
                .devices
                .iter_mut()
                .find(|device| device.key == *key)
            else {
                return json_error(404, "设备不存在");
            };
            match action {
                "enable" => device.enable = body.enable,
                "delete" => device.enable = false,
                "group" => device.group = body.group.clone(),
                _ => {}
            }
        }
        if action == "delete" {
            state
                .cfg
                .devices
                .retain(|device| !body.keys.contains(&device.key));
            for key in &body.keys {
                state.hub.drop(key);
            }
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
            if let Some(device) = Self::find(&state, key) {
                ordered.push(device);
            }
        }
        for device in &state.cfg.devices {
            if !body.keys.contains(&device.key) {
                ordered.push(device.clone());
            }
        }
        state.cfg.devices = ordered;
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_secrets(&self, key: &str) -> Response {
        let state = Self::lock(&self.state);
        let Some(device) = Self::find(&state, key) else {
            return json_error(404, "设备不存在");
        };
        json_response(json!({"agentToken": device.agent_token}))
    }

    fn handle_wake(&self, key: &str) -> Response {
        let (device, sender) = {
            let state = Self::lock(&self.state);
            match Self::find(&state, key) {
                Some(device) => (device, Arc::clone(&state.sender)),
                None => return json_error(404, "设备不存在"),
            }
        };
        match wake(&device, sender.as_ref()) {
            Ok(sent) => {
                let state = Self::lock(&self.state);
                Self::log_locked(
                    &state,
                    &device.name,
                    format!("已发送 {sent} 个唤醒包（{}）", device.macs.join(", ")),
                );
                json_response(json!({"sent": sent}))
            }
            Err(error) => json_error(500, format!("发送失败: {error}")),
        }
    }

    fn handle_shutdown(&self, request: &Request, key: &str) -> Response {
        let body: PowerRequest = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let action = if body.action.is_empty() {
            "shutdown".to_string()
        } else {
            body.action
        };
        if !matches!(action.as_str(), "shutdown" | "reboot" | "sleep") {
            return json_error(400, "不支持的关机动作");
        }
        let state = Self::lock(&self.state);
        let Some(device) = Self::find(&state, key) else {
            return json_error(404, "设备不存在");
        };
        let output = match device.shutdown_mode.as_str() {
            "" => return json_error(400, "设备未配置关机方式"),
            MODE_SSH => format!("ssh {} {}", device.shutdown_conn, device.shutdown_command),
            MODE_HTTP => format!(
                "{} {}",
                device.shutdown_http.method, device.shutdown_http.url
            ),
            MODE_AGENT => match state.hub.command(key, &action) {
                Some(id) => format!("cmd {id} {action}"),
                None => return json_error(500, err_agent_offline()),
            },
            other => return json_error(400, format!("不支持的关机方式 {other}")),
        };
        Self::log_locked(&state, &device.name, format!("关机指令: {output}"));
        json_response(json!({"output": output}))
    }

    fn handle_status(&self) -> Response {
        let state = Self::lock(&self.state);
        let mut out = serde_json::Map::new();
        for device in &state.cfg.devices {
            let online = device.shutdown_mode == MODE_AGENT && state.hub.online(&device.key);
            out.insert(
                device.key.clone(),
                json!(if online { "online" } else { "offline" }),
            );
        }
        json_response(Value::Object(out))
    }

    fn handle_bemfa(&self, request: &Request) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let state = Self::lock(&self.state);
            let mut settings = state.cfg.bemfa.clone();
            settings.uid = mask(&settings.uid);
            return json_response(json!({
                "settings": settings,
                "status": {"connected": state.started && state.cfg.bemfa.enable},
            }));
        }
        let mut settings: BemfaSettings = match parse_body(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        keep_secret(&state.cfg.bemfa.uid, &mut settings.uid);
        let old = state.cfg.bemfa.clone();
        state.cfg.bemfa = settings.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.bemfa = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        settings.uid = mask(&settings.uid);
        json_response(json!({"settings": settings}))
    }

    fn handle_agent_token(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(device) = state
            .cfg
            .devices
            .iter_mut()
            .find(|device| device.key == key)
        else {
            return json_error(404, "设备不存在");
        };
        device.shutdown_mode = MODE_AGENT.into();
        device.agent_token = new_agent_token();
        let token = device.agent_token.clone();
        state.hub.drop(key);
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"agentToken": token}))
    }

    fn handle_public(&self, request: &Request, path: &str) -> Option<Response> {
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|part| !part.is_empty())
            .collect();
        match (method.as_str(), segments.as_slice()) {
            ("POST", ["agent", "poll"]) => {
                if !self.public_auth(request) {
                    return Some(Response::text(401, "401 Unauthorized"));
                }
                let device = self.agent_device(&Self::token_from_request(request))?;
                let value = |name: &str| form_value(&request.body, name).unwrap_or_default();
                let reply = self
                    .state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .hub
                    .poll(
                        &device.key,
                        &value("instance"),
                        &value("host"),
                        &value("os"),
                        &value("version"),
                    );
                Some(Response::text(200, reply))
            }
            ("POST", ["agent", "ack"]) => {
                if !self.public_auth(request) {
                    return Some(Response::text(401, "401 Unauthorized"));
                }
                let device = self.agent_device(&Self::token_from_request(request))?;
                let id = form_value(&request.body, "id").unwrap_or_default();
                let result = form_value(&request.body, "result").unwrap_or_default();
                self.state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .hub
                    .ack(&device.key, &id, &result);
                Some(json_response(json!({"ok": true})))
            }
            ("GET" | "POST", ["agent", name]) => {
                if !self.public_auth(request) {
                    return Some(Response::text(401, "401 Unauthorized"));
                }
                match agent_script(name) {
                    Some(script) => Some(Response::text(200, script)),
                    None => Some(Response::text(404, "404 Not Found")),
                }
            }
            _ => None,
        }
    }
}

fn tokens_equal(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut different = 0u8;
    for (a, b) in left.bytes().zip(right.bytes()) {
        different |= a ^ b;
    }
    different == 0
}

fn err_agent_offline() -> &'static str {
    "设备上的客户端未连接"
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
        for device in &mut cfg.devices {
            device.fill_defaults();
        }
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        Ok(())
    }

    fn start(&mut self, _runtime: &Runtime) -> Result<(), ModuleError> {
        Self::lock(&self.state).started = true;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.started = false;
        let keys: Vec<String> = state
            .cfg
            .devices
            .iter()
            .map(|device| device.key.clone())
            .collect();
        for key in keys {
            state.hub.drop(&key);
        }
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "devices").scoped("wol:read"),
            Route::new("POST", "devices").scoped("wol:write"),
            Route::new("POST", "devices/{key}/copy").scoped("wol:write"),
            Route::new("PUT", "devices/{key}").scoped("wol:write"),
            Route::new("DELETE", "devices/{key}").scoped("wol:write"),
            Route::new("PUT", "devices/{key}/enable").scoped("wol:write"),
            Route::new("PUT", "devices-order").scoped("wol:write"),
            Route::new("PUT", "devices-enable").scoped("wol:write"),
            Route::new("POST", "devices-delete").scoped("wol:write"),
            Route::new("PUT", "devices-group").scoped("wol:write"),
            Route::new("GET", "devices/{key}/secrets").scoped("wol:write"),
            Route::new("POST", "devices/{key}/wake").scoped("wol:write"),
            Route::new("POST", "devices/{key}/shutdown").scoped("wol:write"),
            Route::new("POST", "devices/{key}/agent-token").scoped("wol:write"),
            Route::new("GET", "agents").scoped("wol:read"),
            Route::new("GET", "agent-script/{name}").scoped("wol:read"),
            Route::new("GET", "agent-scripts").scoped("wol:read"),
            Route::new("GET", "status").scoped("wol:read"),
            Route::new("GET", "ssh-targets").scoped("wol:read"),
            Route::new("GET", "bemfa").scoped("wol:read"),
            Route::new("GET", "bemfa/secrets").scoped("wol:write"),
            Route::new("PUT", "bemfa").scoped("wol:write"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        if let Some(path) = request.path.strip_prefix("/api/wol/public") {
            return self.handle_public(request, path);
        }
        let path = request.path.strip_prefix("/api/wol")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|part| !part.is_empty())
            .collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["devices"]) => Some(self.handle_list()),
            ("POST", ["devices"]) => {
                let module = self.clone();
                Some(self.handle_create(request, move || module_new_key(&module)))
            }
            ("PUT", ["devices-order"]) => Some(self.handle_order(request)),
            ("PUT", ["devices-enable"]) => Some(self.handle_keys(request, "enable")),
            ("POST", ["devices-delete"]) => Some(self.handle_keys(request, "delete")),
            ("PUT", ["devices-group"]) => Some(self.handle_keys(request, "group")),
            ("GET", ["agents"]) => Some(json_response(
                self.state
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .hub
                    .info(),
            )),
            ("GET", ["agent-scripts"]) => {
                let mut out = serde_json::Map::new();
                for name in AGENT_SCRIPTS {
                    if let Some(digest) = script_digest(name) {
                        out.insert((*name).to_string(), json!(digest));
                    }
                }
                Some(json_response(Value::Object(out)))
            }
            ("GET", ["agent-script", name]) => match agent_script(name) {
                Some(script) => Some(Response::text(200, script)),
                None => Some(Response::text(404, "404 Not Found")),
            },
            ("GET", ["status"]) => Some(self.handle_status()),
            ("GET", ["ssh-targets"]) => Some(json_response(json!([]))),
            ("GET" | "PUT", ["bemfa"]) => {
                let mut owned = request.clone();
                owned.method = method.clone();
                Some(self.handle_bemfa(&owned))
            }
            ("GET", ["bemfa", "secrets"]) => {
                let state = Self::lock(&self.state);
                Some(json_response(json!({"uid": state.cfg.bemfa.uid})))
            }
            ("GET", ["devices", key, "secrets"]) => {
                Some(self.handle_secrets(key_or_param(request, key)))
            }
            ("PUT", ["devices", key, "enable"]) => {
                Some(self.handle_enable(request, key_or_param(request, key)))
            }
            ("POST", ["devices", key, "copy"]) => {
                let module = self.clone();
                Some(
                    self.handle_copy(request, key_or_param(request, key), move || {
                        module_new_key(&module)
                    }),
                )
            }
            ("POST", ["devices", key, "agent-token"]) => {
                Some(self.handle_agent_token(key_or_param(request, key)))
            }
            ("POST", ["devices", key, "wake"]) => {
                Some(self.handle_wake(key_or_param(request, key)))
            }
            ("POST", ["devices", key, "shutdown"]) => {
                Some(self.handle_shutdown(request, key_or_param(request, key)))
            }
            ("PUT", ["devices", key]) => {
                Some(self.handle_update(request, key_or_param(request, key)))
            }
            ("DELETE", ["devices", key]) => Some(self.handle_remove(key_or_param(request, key))),
            _ => None,
        }
    }

    fn as_public_router(&self) -> Option<&dyn PublicRouter> {
        Some(self)
    }
}

impl PublicRouter for Module {
    fn public_routes(&self) -> Vec<Route> {
        vec![
            Route::new("POST", "agent/poll"),
            Route::new("POST", "agent/ack"),
            Route::new("GET", "agent/{name}"),
            Route::new("POST", "agent/{name}"),
        ]
    }
}

fn module_new_key(_module: &Module) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("wo{now:x}")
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

    fn device_body(name: &str) -> Value {
        json!({
            "name": name,
            "macs": ["aa:bb:cc:dd:ee:ff"],
            "broadcastIps": ["192.168.1.255"],
            "enable": true,
        })
    }

    fn module_with_device(sender: Arc<dyn PacketSender>) -> (Module, String) {
        let module = Module::with_sender(sender);
        let response = module
            .handle(&request("POST", "/api/wol/devices", device_body("nas")))
            .unwrap();
        assert_eq!(response.status, 200);
        let list = module
            .handle(&Request::new("GET", "/api/wol/devices"))
            .unwrap();
        let value: Value = serde_json::from_slice(&list.body).unwrap();
        (module, value[0]["key"].as_str().unwrap().to_string())
    }

    #[test]
    fn routes_and_titles_match_go_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "wol");
        assert_eq!(module.title(), "网络唤醒");
        assert_eq!(module.routes().len(), 22);
        assert_eq!(module.public_routes().len(), 4);
        assert!(module
            .public_routes()
            .iter()
            .any(|route| route.path == "agent/poll" && route.scope.is_none()));
        assert!(module
            .handle(&Request::new("GET", "/api/unknown/devices"))
            .is_none());
    }

    #[test]
    fn device_defaults_and_mac_validation() {
        let mut device = Device {
            name: "nas".into(),
            macs: vec!["aa:bb:cc:dd:ee:ff".into()],
            ..Device::default()
        };
        device.validate().unwrap();
        assert_eq!(device.port, 9);
        assert_eq!(device.repeat, 3);
        device.macs = vec!["invalid".into()];
        assert!(device.validate().is_err());
        let packet = magic_packet("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(packet.len(), 102);
    }

    #[test]
    fn crud_round_trip_and_secret_mask() {
        let (module, key) = module_with_device(Arc::new(RecordingSender::default()));
        let list = module
            .handle(&Request::new("GET", "/api/wol/devices"))
            .unwrap();
        let value: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(value[0]["port"], 9);
        let response = module
            .handle(&key_request(
                "PUT",
                "/api/wol/devices/{key}",
                &key,
                json!({
                    "key": key,
                    "name": "nas-2",
                    "macs": ["aa:bb:cc:dd:ee:ff"],
                    "shutdownMode": "agent",
                    "agentToken": SECRET_MASK,
                    "enable": true,
                }),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let secrets = module
            .handle(&key_request(
                "GET",
                "/api/wol/devices/{key}/secrets",
                &key,
                Value::Null,
            ))
            .unwrap();
        let value: Value = serde_json::from_slice(&secrets.body).unwrap();
        assert!(valid_agent_token(value["agentToken"].as_str().unwrap()));
        let copy = module
            .handle(&key_request(
                "POST",
                "/api/wol/devices/{key}/copy",
                &key,
                Value::Null,
            ))
            .unwrap();
        assert_eq!(copy.status, 200);
        let removed = module
            .handle(&key_request(
                "DELETE",
                "/api/wol/devices/{key}",
                &key,
                Value::Null,
            ))
            .unwrap();
        assert_eq!(removed.status, 200);
    }

    #[test]
    fn wake_route_uses_injected_sender() {
        let sender = Arc::new(RecordingSender::default());
        let (module, key) = module_with_device(Arc::clone(&sender) as Arc<dyn PacketSender>);
        let response = module
            .handle(&key_request(
                "POST",
                "/api/wol/devices/{key}/wake",
                &key,
                Value::Null,
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["sent"], 3);
        assert_eq!(sender.sent()[0].0, "192.168.1.255:9");
    }

    #[test]
    fn shutdown_sends_agent_command() {
        let (module, key) = module_with_device(Arc::new(RecordingSender::default()));
        let update = json!({
            "key": key,
            "name": "nas",
            "macs": ["aa:bb:cc:dd:ee:ff"],
            "shutdownMode": "agent",
            "enable": true,
        });
        assert_eq!(
            module
                .handle(&key_request("PUT", "/api/wol/devices/{key}", &key, update))
                .unwrap()
                .status,
            200
        );
        let response = module
            .handle(&key_request(
                "POST",
                "/api/wol/devices/{key}/shutdown",
                &key,
                json!({"action": "reboot"}),
            ))
            .unwrap();
        assert_eq!(response.status, 500, "客户端离线时不应排队指令");
        let agent_token = {
            let state = Module::lock(&module.state);
            state.cfg.devices[0].agent_token.clone()
        };
        let mut poll = Request::new("POST", "/api/wol/public/agent/poll");
        poll.headers
            .push(("Authorization".into(), format!("Bearer {agent_token}")));
        poll.body = b"instance=i1&host=nas&os=linux&version=1".to_vec();
        assert_eq!(module.handle(&poll).unwrap().status, 200);
        let response = module
            .handle(&key_request(
                "POST",
                "/api/wol/devices/{key}/shutdown",
                &key,
                json!({"action": "reboot"}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert!(body["output"].as_str().unwrap().contains("reboot"));
    }

    #[test]
    fn public_auth_and_agent_script() {
        let (module, _key) = module_with_device(Arc::new(RecordingSender::default()));
        let update = json!({
            "key": "unused",
            "name": "nas",
            "macs": ["aa:bb:cc:dd:ee:ff"],
            "shutdownMode": "agent",
            "enable": true,
        });
        module
            .handle(&key_request(
                "PUT",
                "/api/wol/devices/{key}",
                &module_device_key(&module),
                update,
            ))
            .unwrap();
        let token = {
            let state = Module::lock(&module.state);
            state.cfg.devices[0].agent_token.clone()
        };
        let mut request = Request::new("GET", "/api/wol/public/agent/gately-agent.sh");
        assert!(!module.public_auth(&request));
        assert_eq!(module.handle(&request).unwrap().status, 401);
        request
            .headers
            .push(("Authorization".into(), format!("Bearer {token}")));
        assert!(module.public_auth(&request));
        let response = module.handle(&request).unwrap();
        assert_eq!(response.status, 200);
        assert!(String::from_utf8_lossy(&response.body).starts_with("#!/bin/sh"));
    }

    #[test]
    fn public_poll_and_ack_state_machine() {
        let (module, _key) = module_with_device(Arc::new(RecordingSender::default()));
        let token = module_regenerate_token(&module);
        let mut poll = Request::new("POST", "/api/wol/public/agent/poll");
        poll.headers
            .push(("Authorization".into(), format!("Bearer {token}")));
        poll.body = b"instance=i1&host=nas&os=linux&version=1".to_vec();
        let response = module.handle(&poll).unwrap();
        assert_eq!(String::from_utf8_lossy(&response.body), "noop");
        assert_eq!(
            module
                .handle(&Request::new("GET", "/api/wol/status"))
                .unwrap()
                .status,
            200
        );
        let mut ack = Request::new("POST", "/api/wol/public/agent/ack");
        ack.headers
            .push(("Authorization".into(), format!("Bearer {token}")));
        ack.body = b"instance=i1&id=c1&result=ok".to_vec();
        assert_eq!(module.handle(&ack).unwrap().status, 200);
    }

    #[test]
    fn bemfa_secret_is_masked_and_kept() {
        let module = Module::new();
        let response = module
            .handle(&request(
                "PUT",
                "/api/wol/bemfa",
                json!({"enable": true, "uid": "private-uid"}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let view = module
            .handle(&Request::new("GET", "/api/wol/bemfa"))
            .unwrap();
        let body: Value = serde_json::from_slice(&view.body).unwrap();
        assert_eq!(body["settings"]["uid"], SECRET_MASK);
        let secrets = module
            .handle(&Request::new("GET", "/api/wol/bemfa/secrets"))
            .unwrap();
        let body: Value = serde_json::from_slice(&secrets.body).unwrap();
        assert_eq!(body["uid"], "private-uid");
        let response = module
            .handle(&request(
                "PUT",
                "/api/wol/bemfa",
                json!({"enable": false, "uid": SECRET_MASK}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["settings"]["uid"], SECRET_MASK);
        let secrets = module
            .handle(&Request::new("GET", "/api/wol/bemfa/secrets"))
            .unwrap();
        let body: Value = serde_json::from_slice(&secrets.body).unwrap();
        assert_eq!(body["uid"], "private-uid");
    }

    #[test]
    fn config_persists_in_store() {
        let dir = std::env::temp_dir().join(format!("gately-wol-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let env = Env::new(&dir, Arc::new(LogBuffer::new(64)));
        {
            let mut module = Module::new();
            module.init(&env).unwrap();
            let response = module
                .handle(&request(
                    "POST",
                    "/api/wol/devices",
                    device_body("persisted"),
                ))
                .unwrap();
            assert_eq!(response.status, 200);
        }
        let bytes = std::fs::read(dir.join("wol.json")).unwrap();
        let cfg: FileConfig = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(cfg.devices[0].name, "persisted");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn module_device_key(module: &Module) -> String {
        let state = Module::lock(&module.state);
        state.cfg.devices[0].key.clone()
    }

    fn module_regenerate_token(module: &Module) -> String {
        let key = module_device_key(module);
        let response = module
            .handle(&key_request(
                "POST",
                "/api/wol/devices/{key}/agent-token",
                &key,
                Value::Null,
            ))
            .unwrap();
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        body["agentToken"].as_str().unwrap().to_string()
    }
}
