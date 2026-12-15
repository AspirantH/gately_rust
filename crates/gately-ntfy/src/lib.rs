//! Go `internal/modules/ntfy` 的 Rust 实现：服务配置、安装视图与消息状态机。
//!
//! 不启动 ntfy 进程、不下载程序；进程守护与网络订阅由现有设施在接线层提供。

mod config;
mod runtime;

pub use config::{
    keep_secret, mask, random_string, valid_token, validate_extra_config, FileConfig,
    InstallConfig, Server, ServerView, Settings, SettingsView, DEFAULT_ADMIN_USER, DEFAULT_PORT,
    SECRET_MASK,
};
pub use runtime::{message_from_event, publish_request, subscribe_event, Message, TopicStore};

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, Module as ModuleTrait, ModuleError, Request, Response, Route, Runtime, Summarizer,
};
use gately_notify::Event;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex, MutexGuard};

pub const ID: &str = "ntfy";
pub const TITLE: &str = "ntfy";
const DEFAULT_TOPIC: &str = "gately";

#[derive(Default)]
struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    started: bool,
    running: bool,
    error: String,
    install_state: String,
    topics: TopicStore,
}

/// ntfy 服务模块。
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

    fn apply_locked(state: &mut State) {
        state.error.clear();
        state.running = false;
        if !state.started || !state.cfg.server.enable {
            return;
        }
        if state.cfg.server.admin_password.is_empty() || !valid_token(&state.cfg.server.token) {
            state.error = "管理员密码或访问令牌缺失".into();
            return;
        }
        state.running = true;
    }

    fn view_locked(state: &State) -> ServerView {
        let mut server = state.cfg.server.clone();
        server.admin_password = mask(&server.admin_password);
        server.token = mask(&server.token);
        let host = match server.listen_ip.as_str() {
            "" | "0.0.0.0" | "::" => "127.0.0.1",
            other => other,
        };
        let local_url = format!("http://{host}:{}", server.port);
        ServerView {
            server,
            state: if state.running {
                "running".into()
            } else {
                "stopped".into()
            },
            error: state.error.clone(),
            local_url,
        }
    }

    fn settings_view(state: &State, dir: &std::path::Path) -> SettingsView {
        let binary = if state.cfg.settings.bin_path.is_empty() {
            "ntfy (PATH)".to_string()
        } else {
            state.cfg.settings.bin_path.clone()
        };
        SettingsView {
            settings: state.cfg.settings.clone(),
            binary,
            // 版本探测需要执行外部程序，这里只保留字段契约。
            version: String::new(),
            install_path: dir.join("bin").to_string_lossy().to_string(),
            error: String::new(),
        }
    }

    fn handle_server(&self, request: &Request) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let state = Self::lock(&self.state);
            return json_response(json!(Self::view_locked(&state)));
        }
        let mut server: Server = match parse_body(request) {
            Ok(server) => server,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let old = state.cfg.server.clone();
        keep_secret(&old.admin_password, &mut server.admin_password);
        server.token = old.token.clone();
        if let Err(error) = server.validate() {
            return json_error(400, error);
        }
        state.cfg.server = server;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.server = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::apply_locked(&mut state);
        json_response(json!(Self::view_locked(&state)))
    }

    fn handle_settings(&self, request: &Request) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let state = Self::lock(&self.state);
            let dir = state
                .store
                .as_ref()
                .map(|store| store.dir().to_path_buf())
                .unwrap_or_default();
            return json_response(json!(Self::settings_view(&state, &dir)));
        }
        let mut settings: Settings = match parse_body(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        settings.bin_path = settings.bin_path.trim().to_string();
        let mut state = Self::lock(&self.state);
        let old = state.cfg.settings.clone();
        state.cfg.settings = settings;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.settings = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::apply_locked(&mut state);
        json_response(json!({"ok": true}))
    }

    fn handle_install(&self, request: &Request, parts: &[&str]) -> Response {
        let method = request.method.to_ascii_uppercase();
        match (method.as_str(), parts) {
            ("GET", []) => {
                let state = Self::lock(&self.state);
                json_response(json!({
                    "installed": !state.install_state.is_empty(),
                    "status": state.install_state,
                    "version": "",
                    "proxy": state.cfg.install.proxy,
                }))
            }
            ("POST", []) => {
                let body: Value = parse_body(request).unwrap_or_else(|_| json!({}));
                let version = body
                    .get("version")
                    .and_then(Value::as_str)
                    .unwrap_or("latest")
                    .to_string();
                let mut state = Self::lock(&self.state);
                state.install_state = format!("模拟安装 {version}");
                json_response(json!({"ok": true, "version": version}))
            }
            ("POST", ["check"]) => json_response(json!({"available": false, "version": ""})),
            ("POST", ["rollback"]) => {
                let mut state = Self::lock(&self.state);
                state.install_state.clear();
                json_response(json!({"ok": true}))
            }
            ("DELETE", []) => {
                let mut state = Self::lock(&self.state);
                state.install_state.clear();
                json_response(json!({"ok": true}))
            }
            ("DELETE", ["backups", _id]) => json_response(json!({"ok": true})),
            _ => json_error(404, "未知路由"),
        }
    }

    fn handle_reset(&self) -> Response {
        let mut state = Self::lock(&self.state);
        let old = state.cfg.clone();
        state.cfg = FileConfig::default();
        state.cfg.server.fill_defaults();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        state.topics.clear();
        state.error.clear();
        state.install_state.clear();
        Self::apply_locked(&mut state);
        json_response(json!({"ok": true}))
    }

    /// 发布通知中心事件到 ntfy 主题，返回保存的消息。
    pub fn publish(&self, event: &Event, now: u64, topic: Option<&str>) -> Message {
        let mut message = message_from_event(event, now);
        if let Some(topic) = topic.filter(|topic| !topic.is_empty()) {
            message.topic = topic.to_string();
        }
        if message.topic.is_empty() {
            message.topic = DEFAULT_TOPIC.into();
        }
        let mut state = Self::lock(&self.state);
        state.topics.publish(
            &message.topic,
            message.body.clone(),
            message.title.clone(),
            message.priority,
            message.tags.clone(),
            message.time,
        )
    }

    /// 从主题读取 ID 大于 `since` 的消息，并登记一个订阅者。
    pub fn subscribe(&self, topic: &str, since: Option<u64>) -> Vec<Message> {
        let mut state = Self::lock(&self.state);
        state.topics.subscribe(topic, since)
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
        cfg.server.fill_defaults();
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        Ok(())
    }

    fn start(&mut self, _runtime: &Runtime) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.started = true;
        Self::apply_locked(&mut state);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.started = false;
        state.running = false;
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "server").scoped("ntfy:read"),
            Route::new("PUT", "server").scoped("ntfy:write"),
            Route::new("GET", "server/secrets").scoped("ntfy:write"),
            Route::new("POST", "restart").scoped("ntfy:write"),
            Route::new("GET", "settings").scoped("ntfy:read"),
            Route::new("PUT", "settings").scoped("ntfy:write"),
            Route::new("GET", "install").scoped("ntfy:read"),
            Route::new("POST", "install").scoped("ntfy:write"),
            Route::new("POST", "install/check").scoped("ntfy:read"),
            Route::new("POST", "install/rollback").scoped("ntfy:write"),
            Route::new("DELETE", "install").scoped("ntfy:write"),
            Route::new("DELETE", "install/backups/{id}").scoped("ntfy:write"),
            Route::new("POST", "reset").scoped("ntfy:write"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/ntfy")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|part| !part.is_empty())
            .collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET" | "PUT", ["server"]) => {
                let mut owned = request.clone();
                owned.method = method.clone();
                Some(self.handle_server(&owned))
            }
            ("GET", ["server", "secrets"]) => {
                let state = Self::lock(&self.state);
                Some(json_response(json!({
                    "adminPassword": state.cfg.server.admin_password,
                    "token": state.cfg.server.token,
                })))
            }
            ("POST", ["restart"]) => {
                let mut state = Self::lock(&self.state);
                Self::apply_locked(&mut state);
                Some(json_response(json!({"ok": true})))
            }
            ("GET" | "PUT", ["settings"]) => {
                let mut owned = request.clone();
                owned.method = method.clone();
                Some(self.handle_settings(&owned))
            }
            ("GET" | "POST" | "DELETE", ["install", rest @ ..]) => {
                Some(self.handle_install(request, rest))
            }
            ("POST", ["reset"]) => Some(self.handle_reset()),
            _ => None,
        }
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = Self::lock(&self.state);
        if !state.cfg.server.enable {
            "服务: 未启用".to_string()
        } else if state.running {
            "服务: 运行中".to_string()
        } else {
            "服务: 未运行".to_string()
        }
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

    #[test]
    fn routes_title_and_summary_match_go_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "ntfy");
        assert_eq!(module.title(), "ntfy");
        assert_eq!(module.routes().len(), 13);
        assert!(module
            .routes()
            .iter()
            .any(|route| route.path == "server/secrets"));
        assert_eq!(module.summary(), "服务: 未启用");
        assert!(module
            .handle(&Request::new("GET", "/api/unknown/server"))
            .is_none());
    }

    #[test]
    fn server_put_masks_and_keeps_secrets() {
        let module = Module::new();
        let response = module
            .handle(&request(
                "PUT",
                "/api/ntfy/server",
                json!({"enable": true, "adminPassword": "secret-password", "listenIp": "127.0.0.1"}),
            ))
            .unwrap();
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let view: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(view["adminPassword"], SECRET_MASK);
        assert_eq!(view["token"], SECRET_MASK);
        assert_eq!(view["localUrl"], "http://127.0.0.1:2586");
        let response = module
            .handle(&request(
                "PUT",
                "/api/ntfy/server",
                json!({"enable": true, "adminPassword": SECRET_MASK, "token": SECRET_MASK}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let secrets = module
            .handle(&Request::new("GET", "/api/ntfy/server/secrets"))
            .unwrap();
        let body: Value = serde_json::from_slice(&secrets.body).unwrap();
        assert_eq!(body["adminPassword"], "secret-password");
        assert!(valid_token(body["token"].as_str().unwrap()));
    }

    #[test]
    fn server_validation_and_start_state() {
        let module = Module::new();
        let response = module
            .handle(&request(
                "PUT",
                "/api/ntfy/server",
                json!({"listenIp": "bad-ip"}),
            ))
            .unwrap();
        assert_eq!(response.status, 400);
        let mut module = Module::new();
        module.start(&Runtime::new()).unwrap();
        assert_eq!(module.summary(), "服务: 未启用");
        module
            .handle(&request("PUT", "/api/ntfy/server", json!({"enable": true})))
            .unwrap();
        assert_eq!(module.summary(), "服务: 运行中");
        module.stop().unwrap();
        assert_eq!(module.summary(), "服务: 未运行");
    }

    #[test]
    fn settings_route_and_local_url_for_wildcard() {
        let module = Module::new();
        let response = module
            .handle(&request(
                "PUT",
                "/api/ntfy/settings",
                json!({"binPath": " /opt/bin/ntfy "}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let view = module
            .handle(&Request::new("GET", "/api/ntfy/settings"))
            .unwrap();
        let body: Value = serde_json::from_slice(&view.body).unwrap();
        assert_eq!(body["settings"]["binPath"], "/opt/bin/ntfy");
        assert_eq!(body["binary"], "/opt/bin/ntfy");
        module
            .handle(&request("PUT", "/api/ntfy/server", json!({"enable": true})))
            .unwrap();
        let server = module
            .handle(&Request::new("GET", "/api/ntfy/server"))
            .unwrap();
        let body: Value = serde_json::from_slice(&server.body).unwrap();
        assert_eq!(body["localUrl"], "http://127.0.0.1:2586");
    }

    #[test]
    fn install_routes_are_simplified_but_present() {
        let module = Module::new();
        for (method, path) in [
            ("GET", "/api/ntfy/install"),
            ("POST", "/api/ntfy/install"),
            ("POST", "/api/ntfy/install/check"),
            ("POST", "/api/ntfy/install/rollback"),
            ("DELETE", "/api/ntfy/install"),
            ("DELETE", "/api/ntfy/install/backups/b1"),
        ] {
            let response = module
                .handle(&request(method, path, json!({"version": "2.38.3"})))
                .unwrap();
            assert_eq!(response.status, 200, "{method} {path}");
        }
    }

    #[test]
    fn restart_and_reset() {
        let module = Module::new();
        module
            .handle(&request("PUT", "/api/ntfy/server", json!({"enable": true})))
            .unwrap();
        let restart = module
            .handle(&request("POST", "/api/ntfy/restart", Value::Null))
            .unwrap();
        assert_eq!(restart.status, 200);
        let reset = module
            .handle(&request("POST", "/api/ntfy/reset", Value::Null))
            .unwrap();
        assert_eq!(reset.status, 200);
        let server = module
            .handle(&Request::new("GET", "/api/ntfy/server"))
            .unwrap();
        let body: Value = serde_json::from_slice(&server.body).unwrap();
        assert_eq!(body["port"], 2586);
        assert_eq!(body["state"], "stopped");
    }

    #[test]
    fn publish_and_subscribe_state_machine() {
        let module = Module::new();
        let mut event = Event {
            typ: gately_notify::KIND_NTFY.to_string(),
            message: "cpu high".into(),
            ..Event::default()
        };
        event.source = "alerts".into();
        event.level = gately_notify::LEVEL_ERROR.into();
        let mut default_event = event.clone();
        default_event.source.clear();
        let first = module.publish(&default_event, 100, None);
        assert_eq!(first.topic, DEFAULT_TOPIC);
        let second = module.publish(&event, 101, Some("alerts"));
        let messages = module.subscribe("alerts", Some(second.id - 1));
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].body, "cpu high");
        assert!(subscribe_event(&second).contains("\"id\""));
        assert!(publish_request("alerts", &second).contains("cpu high"));
    }

    #[test]
    fn config_persists_in_store() {
        let dir = std::env::temp_dir().join(format!("gately-ntfy-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let env = Env::new(&dir, Arc::new(LogBuffer::new(64)));
        {
            let mut module = Module::new();
            module.init(&env).unwrap();
            let response = module
                .handle(&request(
                    "PUT",
                    "/api/ntfy/server",
                    json!({"enable": true, "port": 9999}),
                ))
                .unwrap();
            assert_eq!(response.status, 200);
        }
        let bytes = std::fs::read(dir.join("ntfy.json")).unwrap();
        let cfg: FileConfig = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(cfg.server.port, 9999);
        assert!(valid_token(&cfg.server.token));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
