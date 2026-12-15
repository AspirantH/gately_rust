//! Go `internal/modules/cloudflared` 的 Rust 实现：托管 Cloudflare 隧道、保存配置并代理远程路由规则。

mod ingress;
mod install;
mod lucky;
mod rules;

use gately_config::Store;
use gately_logbuf::{LogBuffer, Logger};
use gately_module::{
    Env, LogSourcer, Module as ModuleTrait, ModuleError, Request as HttpRequest, Response, Route,
    Runtime, Summarizer,
};
use gately_proc::{self, Spec, State, Supervisor};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub use ingress::{IngressRule, IngressUpdate, IngressView};
pub use install::{Config as InstallConfig, InstallView};
pub use lucky::{LuckyDocument, LuckyReport};

const ID: &str = "cloudflared";
const TITLE: &str = "Cloudflare 隧道";
const SECRET_MASK: &str = "********";
const MAX_GROUP_LEN: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub bin_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Tunnel {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    pub mode: String,
    pub token: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub api_token: String,
    pub service: String,
    pub protocol: String,
    pub edge_ip_version: String,
    pub extra_args: String,
    pub remark: String,
}

impl Tunnel {
    pub fn validate_mut(&mut self) -> Result<(), String> {
        normalize_group(&mut self.group)?;
        self.name = self.name.trim().to_owned();
        self.token = self.token.trim().to_owned();
        self.api_token = self.api_token.trim().to_owned();
        self.service = self.service.trim().to_owned();
        if self.name.is_empty() {
            return Err("隧道名称不能为空".into());
        }
        match self.mode.as_str() {
            "token" => {
                if self.token.is_empty() {
                    return Err("请填写隧道令牌".into());
                }
                self.service.clear();
            }
            "quick" => {
                let valid = rules::parse_local_service(&self.service).is_some();
                if !valid {
                    return Err("本地服务地址格式应为 http://localhost:8080".into());
                }
                self.token.clear();
                self.api_token.clear();
            }
            mode => return Err(format!("不支持的模式 {mode:?}")),
        }
        if !matches!(self.protocol.as_str(), "" | "auto" | "quic" | "http2") {
            return Err(format!("不支持的协议 {:?}", self.protocol));
        }
        if !matches!(self.edge_ip_version.as_str(), "" | "auto" | "4" | "6") {
            return Err(format!("不支持的边缘 IP 版本 {:?}", self.edge_ip_version));
        }
        self.extra_args = self.extra_args.trim().to_owned();
        let args = rules::split_args(&self.extra_args)?;
        if let Some(flag) = rules::denied_flag(&args) {
            return Err(format!("额外参数不能使用 {flag}，它由 Gately 管理"));
        }
        Ok(())
    }

    fn command(&self) -> (Vec<String>, Vec<(String, String)>) {
        let mut args = vec!["tunnel".to_owned(), "--no-autoupdate".to_owned()];
        if !matches!(self.protocol.as_str(), "" | "auto") {
            args.push("--protocol".into());
            args.push(self.protocol.clone());
        }
        if !matches!(self.edge_ip_version.as_str(), "" | "auto") {
            args.push("--edge-ip-version".into());
            args.push(self.edge_ip_version.clone());
        }
        if let Ok(extra) = rules::split_args(&self.extra_args) {
            args.extend(extra);
        }
        if self.mode == "quick" {
            args.push("--url".into());
            args.push(self.service.clone());
            return (args, Vec::new());
        }
        args.push("run".into());
        (args, vec![("TUNNEL_TOKEN".into(), self.token.clone())])
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct FileConfig {
    settings: Settings,
    install: InstallConfig,
    tunnels: Vec<Tunnel>,
}

#[derive(Clone)]
struct TunnelCounters {
    url: String,
    connections: u64,
}

#[derive(Clone)]
struct TunnelRun {
    supervisor: Supervisor,
    error: String,
    counters: Arc<Mutex<TunnelCounters>>,
}

struct ModuleState {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    runs: HashMap<String, TunnelRun>,
    started: bool,
    version: String,
    version_path: String,
    installer: Arc<install::Manager>,
    ingress_lock: Arc<Mutex<()>>,
}

/// cloudflared 模块。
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
                runs: HashMap::new(),
                started: false,
                version: String::new(),
                version_path: String::new(),
                installer: Arc::new(install::Manager::new(std::path::Path::new("."))),
                ingress_lock: Arc::new(Mutex::new(())),
            })),
            key_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    fn lock(state: &Arc<Mutex<ModuleState>>) -> std::sync::MutexGuard<'_, ModuleState> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn new_key(&self) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let counter = self.key_counter.fetch_add(1, Ordering::Relaxed);
        format!("cf{nanos:x}{counter:x}")
    }

    fn save_locked(state: &ModuleState) -> Result<(), String> {
        let Some(store) = &state.store else {
            return Ok(());
        };
        let mut bytes = serde_json::to_vec_pretty(&state.cfg).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|error| error.0)
    }

    fn log_locked(state: &ModuleState, source: &str, message: impl Into<String>) {
        if let Some(logs) = &state.logs {
            logs.push("info", source, message.into());
        }
    }

    fn find_position(state: &ModuleState, key: &str) -> Option<usize> {
        state.cfg.tunnels.iter().position(|item| item.key == key)
    }

    fn view_locked(state: &ModuleState, tunnel: &Tunnel) -> Value {
        let mut view = serde_json::to_value(tunnel).unwrap_or(Value::Null);
        if let Some(object) = view.as_object_mut() {
            object.insert("token".into(), Value::String(mask(&tunnel.token)));
            object.insert("apiToken".into(), Value::String(mask(&tunnel.api_token)));
        }
        let mut state_view = serde_json::to_value(State::default()).unwrap_or(Value::Null);
        let mut error = String::new();
        let mut url = String::new();
        let mut connections = 0_u64;
        let mut tunnel_id = String::new();
        if let Ok(info) = ingress::parse_token(&tunnel.token) {
            tunnel_id = info.tunnel_id;
        }
        if let Some(run) = state.runs.get(&tunnel.key) {
            state_view = serde_json::to_value(run.supervisor.state()).unwrap_or(state_view);
            error = run.error.clone();
            if error.is_empty() {
                error = run.supervisor.state().error.unwrap_or_default();
            }
            let counters = run
                .counters
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            url = counters.url.clone();
            connections = counters.connections;
        }
        if let Some(object) = view.as_object_mut() {
            object.insert("state".into(), state_view);
            object.insert("error".into(), Value::String(error));
            object.insert("url".into(), Value::String(url));
            object.insert("connections".into(), json!(connections));
            if !tunnel_id.is_empty() {
                object.insert("tunnelId".into(), Value::String(tunnel_id));
            }
        }
        view
    }

    fn view_for_key(state: &ModuleState, key: &str) -> Value {
        state
            .cfg
            .tunnels
            .iter()
            .find(|item| item.key == key)
            .map(|tunnel| Self::view_locked(state, tunnel))
            .unwrap_or(Value::Null)
    }

    fn drop_locked(state: &mut ModuleState, key: &str) {
        if let Some(run) = state.runs.remove(key) {
            run.supervisor.stop();
        }
    }

    fn apply_locked(&self, state: &mut ModuleState, key: &str) {
        let Some(position) = Self::find_position(state, key) else {
            Self::drop_locked(state, key);
            return;
        };
        Self::drop_locked(state, key);
        let tunnel = state.cfg.tunnels[position].clone();
        let logger = state
            .logs
            .as_ref()
            .map(|logs| Logger::new(Arc::clone(logs), tunnel.name.clone()));
        let Some(logger) = logger else {
            return;
        };
        let counters = Arc::new(Mutex::new(TunnelCounters {
            url: String::new(),
            connections: 0,
        }));
        let mut run = TunnelRun {
            supervisor: Supervisor::new(logger.clone()),
            error: String::new(),
            counters: Arc::clone(&counters),
        };
        if !state.started || !tunnel.enable {
            state.runs.insert(key.to_owned(), run);
            return;
        }
        let config_dir = state
            .store
            .as_ref()
            .map(|store| store.dir().to_path_buf())
            .unwrap_or_default();
        let binary =
            match gately_proc::resolve(&state.cfg.settings.bin_path, &config_dir, &["cloudflared"])
            {
                Ok(binary) => binary,
                Err(error) => {
                    run.error = error.to_string();
                    logger.error(error.to_string());
                    state.runs.insert(key.to_owned(), run);
                    return;
                }
            };
        let (args, env) = tunnel.command();
        let count = Arc::clone(&counters);
        let quick = Arc::clone(&counters);
        let spec = Spec::new(binary)
            .args(args)
            .envs(env)
            .module(ID)
            .name(tunnel.name.clone())
            .on_start(move || {
                if let Ok(mut values) = count.lock() {
                    values.url.clear();
                    values.connections = 0;
                }
            })
            .on_line(move |line| {
                if let Ok(mut values) = quick.lock() {
                    if let Some(url) = rules::quick_url(line) {
                        values.url = url;
                    }
                    if line.contains("Registered tunnel connection") {
                        values.connections = values.connections.saturating_add(1);
                    }
                }
            });
        run.supervisor = Supervisor::new(logger);
        run.supervisor.start(spec);
        state.runs.insert(key.to_owned(), run);
    }

    fn restart_all_locked(&self, state: &mut ModuleState) {
        let keys: Vec<String> = state
            .cfg
            .tunnels
            .iter()
            .filter(|tunnel| tunnel.enable)
            .map(|tunnel| tunnel.key.clone())
            .collect();
        for key in keys {
            self.apply_locked(state, &key);
        }
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        let views = state
            .cfg
            .tunnels
            .iter()
            .map(|tunnel| Self::view_locked(&state, tunnel))
            .collect::<Vec<_>>();
        json_response(Value::Array(views))
    }

    fn handle_create(&self, request: &HttpRequest) -> Response {
        let mut tunnel: Tunnel = match parse_body(request) {
            Ok(tunnel) => tunnel,
            Err(response) => return response,
        };
        tunnel.key.clear();
        if let Err(error) = tunnel.validate_mut() {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        tunnel.key = self.new_key();
        let key = tunnel.key.clone();
        state.cfg.tunnels.push(tunnel);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.tunnels.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_locked(&mut state, &key);
        json_response(Self::view_for_key(&state, &key))
    }

    fn handle_update(&self, request: &HttpRequest, key: &str) -> Response {
        let mut tunnel: Tunnel = match parse_body(request) {
            Ok(tunnel) => tunnel,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "隧道不存在");
        };
        let old = state.cfg.tunnels[position].clone();
        keep_secret(&old.token, &mut tunnel.token);
        keep_secret(&old.api_token, &mut tunnel.api_token);
        tunnel.key = key.to_owned();
        if let Err(error) = tunnel.validate_mut() {
            return json_error(400, error);
        }
        state.cfg.tunnels[position] = tunnel;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.tunnels[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_locked(&mut state, key);
        json_response(Self::view_for_key(&state, key))
    }

    fn handle_copy(&self, request: &HttpRequest, source_key: &str) -> Response {
        let mut tunnel: Tunnel = match parse_body(request) {
            Ok(tunnel) => tunnel,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, source_key) else {
            return json_error(404, "隧道不存在");
        };
        let source = state.cfg.tunnels[position].clone();
        keep_secret(&source.token, &mut tunnel.token);
        keep_secret(&source.api_token, &mut tunnel.api_token);
        tunnel.key.clear();
        if let Err(error) = tunnel.validate_mut() {
            return json_error(400, error);
        }
        tunnel.key = self.new_key();
        let key = tunnel.key.clone();
        state.cfg.tunnels.insert(position + 1, tunnel);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.tunnels.remove(position + 1);
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_locked(&mut state, &key);
        json_response(Self::view_for_key(&state, &key))
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "隧道不存在");
        };
        let old = state.cfg.tunnels.remove(position);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.tunnels.insert(position, old);
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::drop_locked(&mut state, key);
        json_response(json!({"ok": true}))
    }

    fn handle_restart(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        if Self::find_position(&state, key).is_none() {
            return json_error(404, "隧道不存在");
        }
        self.apply_locked(&mut state, key);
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
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "隧道不存在");
        };
        state.cfg.tunnels[position].enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.tunnels[position].enable = !body.enable;
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_locked(&mut state, key);
        json_response(Self::view_for_key(&state, key))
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
        let old = state.cfg.tunnels.clone();
        let mut ordered = Vec::with_capacity(old.len());
        for key in &body.keys {
            if let Some(item) = old.iter().find(|item| &item.key == key) {
                if !ordered.iter().any(|item: &Tunnel| item.key == *key) {
                    ordered.push(item.clone());
                }
            }
        }
        for item in &old {
            if !ordered.iter().any(|current| current.key == item.key) {
                ordered.push(item.clone());
            }
        }
        state.cfg.tunnels = ordered;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.tunnels = old;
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
        for tunnel in &mut state.cfg.tunnels {
            if body.keys.iter().any(|key| key == &tunnel.key) {
                tunnel.enable = body.enable;
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        self.restart_all_locked(&mut state);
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
        let old = state.cfg.tunnels.clone();
        state
            .cfg
            .tunnels
            .retain(|item| !body.keys.iter().any(|key| key == &item.key));
        let removed: Vec<String> = old
            .iter()
            .filter(|item| body.keys.iter().any(|key| key == &item.key))
            .map(|item| item.key.clone())
            .collect();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.tunnels = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        for key in removed {
            Self::drop_locked(&mut state, &key);
        }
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
        if let Err(error) = normalize_group(&mut body.group) {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        for tunnel in &mut state.cfg.tunnels {
            if body.keys.iter().any(|key| key == &tunnel.key) {
                tunnel.group = body.group.clone();
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_secrets(&self, key: &str) -> Response {
        let state = Self::lock(&self.state);
        let Some(tunnel) = state.cfg.tunnels.iter().find(|item| item.key == key) else {
            return json_error(404, "隧道不存在");
        };
        json_response(json!({"token": tunnel.token, "apiToken": tunnel.api_token}))
    }

    fn handle_settings(&self, request: &HttpRequest) -> Response {
        if request.method.eq_ignore_ascii_case("PUT") {
            let mut settings: Settings = match parse_body(request) {
                Ok(settings) => settings,
                Err(response) => return response,
            };
            settings.bin_path = settings.bin_path.trim().to_owned();
            let mut state = Self::lock(&self.state);
            let old = state.cfg.settings.clone();
            state.cfg.settings = settings;
            if let Err(error) = Self::save_locked(&state) {
                state.cfg.settings = old;
                return json_error(500, format!("保存失败: {error}"));
            }
            state.version_path.clear();
            self.restart_all_locked(&mut state);
            return json_response(json!({"ok": true}));
        }
        let mut state = Self::lock(&self.state);
        let mut out = json!({
            "settings": state.cfg.settings,
            "binary": "",
            "version": "",
            "error": "",
        });
        let config_dir = state
            .store
            .as_ref()
            .map(|store| store.dir().to_path_buf())
            .unwrap_or_default();
        let binary =
            match gately_proc::resolve(&state.cfg.settings.bin_path, &config_dir, &["cloudflared"])
            {
                Ok(binary) => binary,
                Err(error) => {
                    out["error"] = json!(error.to_string());
                    return json_response(out);
                }
            };
        if state.version_path != binary.to_string_lossy() {
            state.version = gately_proc::version(&binary, &["--version".to_owned()]);
            state.version_path = binary.to_string_lossy().into_owned();
        }
        out["binary"] = json!(state.version_path);
        out["version"] = json!(state.version);
        json_response(out)
    }

    fn handle_reset(&self) -> Response {
        let mut state = Self::lock(&self.state);
        let old = state.cfg.clone();
        state.cfg = FileConfig::default();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        let keys: Vec<String> = state.runs.keys().cloned().collect();
        for key in keys {
            Self::drop_locked(&mut state, &key);
        }
        state.version_path.clear();
        state.version.clear();
        Self::log_locked(&state, "", "已恢复默认配置");
        json_response(json!({"ok": true}))
    }

    fn handle_install(&self, request: &HttpRequest) -> Response {
        match request.method.to_ascii_uppercase().as_str() {
            "GET" => {
                let (installer, proxy) = {
                    let state = Self::lock(&self.state);
                    (
                        Arc::clone(&state.installer),
                        state.cfg.install.proxy.clone(),
                    )
                };
                let view = installer.view(&proxy);
                json_response(serde_json::to_value(view).unwrap_or(Value::Null))
            }
            "POST" => {
                #[derive(Deserialize, Default)]
                struct Body {
                    version: Option<String>,
                    proxy: Option<String>,
                }
                let body: Body = match parse_body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                if let Some(proxy) = body.proxy.as_deref() {
                    let proxy = proxy.trim().to_owned();
                    if let Err(error) = install::validate_proxy(&proxy) {
                        return json_error(400, error);
                    }
                    let mut state = Self::lock(&self.state);
                    let old = state.cfg.install.proxy.clone();
                    state.cfg.install.proxy = proxy;
                    if let Err(error) = Self::save_locked(&state) {
                        state.cfg.install.proxy = old;
                        return json_error(500, format!("保存失败: {error}"));
                    }
                }
                let version = body.version.unwrap_or_default();
                let (installer, proxy) = {
                    let state = Self::lock(&self.state);
                    (
                        Arc::clone(&state.installer),
                        state.cfg.install.proxy.clone(),
                    )
                };
                match installer.install(&version, &proxy) {
                    Ok(()) => {
                        let mut state = Self::lock(&self.state);
                        state.version_path.clear();
                        self.restart_all_locked(&mut state);
                        json_response(json!({"ok": true}))
                    }
                    Err((status, message)) => json_error(status, message),
                }
            }
            "DELETE" => {
                let installer = Arc::clone(&Self::lock(&self.state).installer);
                match installer.uninstall() {
                    Ok(()) => {
                        let mut state = Self::lock(&self.state);
                        state.version_path.clear();
                        self.restart_all_locked(&mut state);
                        json_response(json!({"ok": true}))
                    }
                    Err((status, message)) => json_error(status, message),
                }
            }
            _ => json_error(405, "不支持的请求"),
        }
    }

    fn handle_install_check(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize, Default)]
        struct Body {
            proxy: Option<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let (installer, proxy) = {
            let state = Self::lock(&self.state);
            (
                Arc::clone(&state.installer),
                body.proxy
                    .as_deref()
                    .unwrap_or(&state.cfg.install.proxy)
                    .to_owned(),
            )
        };
        match installer.check_latest(&proxy) {
            Ok(latest) => json_response(serde_json::to_value(latest).unwrap_or(Value::Null)),
            Err((status, message)) => json_error(status, message),
        }
    }

    fn handle_install_rollback(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            id: String,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let installer = Arc::clone(&Self::lock(&self.state).installer);
        match installer.rollback(&body.id) {
            Ok(()) => {
                let mut state = Self::lock(&self.state);
                state.version_path.clear();
                self.restart_all_locked(&mut state);
                json_response(json!({"ok": true}))
            }
            Err((status, message)) => json_error(status, message),
        }
    }

    fn handle_install_backup_delete(&self, id: &str) -> Response {
        let installer = Arc::clone(&Self::lock(&self.state).installer);
        match installer.delete_backup(id) {
            Ok(()) => json_response(json!({"ok": true})),
            Err((status, message)) => json_error(status, message),
        }
    }

    /// Lucky 导入辅助入口；返回本模块认领的隧道与提示。
    pub fn import_lucky(
        &self,
        document: &LuckyDocument,
        keep_enabled: bool,
        dry_run: bool,
    ) -> Result<Option<LuckyReport>, String> {
        lucky::import(
            document,
            keep_enabled,
            dry_run,
            &self.state,
            &|state, tunnel: &Tunnel| {
                self.apply_locked(state, &tunnel.key);
            },
        )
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
        let store = Store::open(&env.config_dir)
            .map_err(|error| ModuleError(error.0))?
            .with_history(30);
        let bytes = store
            .load_or_empty(ID)
            .map_err(|error| ModuleError(error.0))?;
        let cfg = serde_json::from_slice::<FileConfig>(&bytes).unwrap_or_default();
        let mut state = Self::lock(&self.state);
        state.store = Some(store.clone());
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        state.installer = Arc::new(install::Manager::new(store.dir()));
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        let mut state = Self::lock(&self.state);
        state.started = true;
        let keys: Vec<String> = state
            .cfg
            .tunnels
            .iter()
            .map(|tunnel| tunnel.key.clone())
            .collect();
        for key in keys {
            self.apply_locked(&mut state, &key);
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let runs = {
            let mut state = Self::lock(&self.state);
            state.started = false;
            let runs: Vec<TunnelRun> = state.runs.values().cloned().collect();
            state.runs.clear();
            runs
        };
        for run in runs {
            run.supervisor.stop();
        }
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "tunnels").scoped("cloudflared:read"),
            Route::new("POST", "tunnels").scoped("cloudflared:write"),
            Route::new("PUT", "tunnels/{key}").scoped("cloudflared:write"),
            Route::new("DELETE", "tunnels/{key}").scoped("cloudflared:write"),
            Route::new("POST", "tunnels/{key}/copy").scoped("cloudflared:write"),
            Route::new("PUT", "tunnels/{key}/enable").scoped("cloudflared:write"),
            Route::new("PUT", "tunnels-order").scoped("cloudflared:write"),
            Route::new("PUT", "tunnels-enable").scoped("cloudflared:write"),
            Route::new("POST", "tunnels-delete").scoped("cloudflared:write"),
            Route::new("PUT", "tunnels-group").scoped("cloudflared:write"),
            Route::new("GET", "tunnels/{key}/secrets").scoped("cloudflared:read"),
            Route::new("POST", "tunnels/{key}/restart").scoped("cloudflared:write"),
            Route::new("GET", "tunnels/{key}/ingress").scoped("cloudflared:read"),
            Route::new("PUT", "tunnels/{key}/ingress").scoped("cloudflared:write"),
            Route::new("GET", "settings").scoped("cloudflared:read"),
            Route::new("PUT", "settings").scoped("cloudflared:write"),
            Route::new("POST", "reset").scoped("cloudflared:write"),
            Route::new("GET", "install").scoped("cloudflared:read"),
            Route::new("POST", "install").scoped("cloudflared:write"),
            Route::new("DELETE", "install").scoped("cloudflared:write"),
            Route::new("POST", "install/check").scoped("cloudflared:write"),
            Route::new("POST", "install/rollback").scoped("cloudflared:write"),
            Route::new("DELETE", "install/backups/{id}").scoped("cloudflared:write"),
        ]
    }

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        let path = request.path.strip_prefix("/api/cloudflared")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["tunnels"]) => Some(self.handle_list()),
            ("POST", ["tunnels"]) => Some(self.handle_create(request)),
            ("PUT", ["tunnels-order"]) => Some(self.handle_order(request)),
            ("PUT", ["tunnels-enable"]) => Some(self.handle_batch_enable(request)),
            ("POST", ["tunnels-delete"]) => Some(self.handle_batch_delete(request)),
            ("PUT", ["tunnels-group"]) => Some(self.handle_group(request)),
            ("GET", ["settings"]) | ("PUT", ["settings"]) => Some(self.handle_settings(request)),
            ("POST", ["reset"]) => Some(self.handle_reset()),
            ("GET", ["install"]) | ("POST", ["install"]) | ("DELETE", ["install"]) => {
                Some(self.handle_install(request))
            }
            ("POST", ["install", "check"]) => Some(self.handle_install_check(request)),
            ("POST", ["install", "rollback"]) => Some(self.handle_install_rollback(request)),
            ("DELETE", ["install", "backups", id]) => Some(self.handle_install_backup_delete(id)),
            ("POST", ["tunnels", key, "copy"]) => {
                Some(self.handle_copy(request, key_or_param(request, key)))
            }
            ("PUT", ["tunnels", key, "enable"]) => {
                Some(self.handle_enable(request, key_or_param(request, key)))
            }
            ("GET", ["tunnels", key, "secrets"]) => {
                Some(self.handle_secrets(key_or_param(request, key)))
            }
            ("POST", ["tunnels", key, "restart"]) => {
                Some(self.handle_restart(key_or_param(request, key)))
            }
            ("GET", ["tunnels", key, "ingress"]) => {
                Some(self.handle_ingress_get(key_or_param(request, key)))
            }
            ("PUT", ["tunnels", key, "ingress"]) => {
                Some(self.handle_ingress_put(request, key_or_param(request, key)))
            }
            ("PUT", ["tunnels", key]) => {
                Some(self.handle_update(request, key_or_param(request, key)))
            }
            ("DELETE", ["tunnels", key]) => Some(self.handle_remove(key_or_param(request, key))),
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
            .tunnels
            .iter()
            .map(|tunnel| tunnel.name.clone())
            .filter(|name| !name.is_empty())
            .collect()
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = Self::lock(&self.state);
        let mut enabled = 0;
        let mut running = 0;
        let mut failed = 0;
        for tunnel in &state.cfg.tunnels {
            if !tunnel.enable {
                continue;
            }
            enabled += 1;
            if let Some(run) = state.runs.get(&tunnel.key) {
                let snapshot = run.supervisor.state();
                if snapshot.running {
                    running += 1;
                } else if !run.error.is_empty() || snapshot.error.is_some() {
                    failed += 1;
                }
            }
        }
        format!("运行中: {running} / {enabled}（失败 {failed}）")
    }
}

impl Module {
    fn ingress_target(
        &self,
        key: &str,
    ) -> Result<(ingress::Client, ingress::TokenInfo, String), Response> {
        let state = Self::lock(&self.state);
        let Some(tunnel) = state.cfg.tunnels.iter().find(|item| item.key == key) else {
            return Err(json_error(404, "隧道不存在"));
        };
        if tunnel.mode != "token" {
            return Err(json_error(400, "只有令牌隧道可以编辑路由规则"));
        }
        if tunnel.api_token.is_empty() {
            return Err(json_error(400, "请先在隧道设置中填写 Cloudflare API 令牌"));
        }
        let info = ingress::parse_token(&tunnel.token).map_err(|error| json_error(400, error))?;
        Ok((
            ingress::Client::new(&tunnel.api_token),
            info,
            tunnel.name.clone(),
        ))
    }

    fn handle_ingress_get(&self, key: &str) -> Response {
        let (client, info, _) = match self.ingress_target(key) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let config = match client.get_config(&info) {
            Ok(config) => config,
            Err(error) => return json_error(502, format!("读取路由规则失败: {error}")),
        };
        match ingress::build_view(&info, &config) {
            Ok(view) => json_response(serde_json::to_value(view).unwrap_or(Value::Null)),
            Err(error) => json_error(502, error),
        }
    }

    fn handle_ingress_put(&self, request: &HttpRequest, key: &str) -> Response {
        let update: IngressUpdate = match parse_body(request) {
            Ok(update) => update,
            Err(response) => return response,
        };
        let Some(mut rules) = update.rules else {
            return json_error(400, "缺少 rules 字段，清空全部规则请传空数组");
        };
        if let Err(error) = ingress::normalize_rules(&mut rules) {
            return json_error(400, error);
        }
        let catch_all = ingress::normalize_catch_all(&update.catch_all);
        if let Err(error) = ingress::validate_service(&catch_all) {
            return json_error(400, format!("兜底规则: {error}"));
        }
        let (client, info, name) = match self.ingress_target(key) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let guard = Self::lock(&self.state).ingress_lock.clone();
        let _serialized = guard.lock().unwrap_or_else(|error| error.into_inner());
        let current = match client.get_config(&info) {
            Ok(config) => config,
            Err(error) => return json_error(502, format!("读取路由规则失败: {error}")),
        };
        if update.version != current.version {
            return json_error(
                409,
                format!(
                    "路由规则已在其他地方修改（版本 {}，当前 {}），请刷新后重试",
                    update.version, current.version
                ),
            );
        }
        if current.source == "local" && !update.force {
            return json_error(
                409,
                "这条隧道由本地配置文件管理，写入远程配置会改变它的管理方式，确认后请带 force 重试",
            );
        }
        let (_, old_catch_all) = match ingress::split_ingress(&current.config) {
            Ok(value) => value,
            Err(error) => return json_error(502, error),
        };
        let mut config = current.config.clone();
        let mut ingress_rules = rules.clone();
        ingress_rules.push(IngressRule {
            hostname: String::new(),
            path: String::new(),
            service: catch_all,
            origin_request: old_catch_all.origin_request,
        });
        config["ingress"] = serde_json::to_value(ingress_rules).unwrap_or(Value::Null);
        let saved = match client.put_config(&info, config) {
            Ok(config) => config,
            Err(error) => return json_error(502, format!("保存路由规则失败: {error}")),
        };
        let mut view = match ingress::build_view(&info, &saved) {
            Ok(view) => view,
            Err(error) => return json_error(502, error),
        };
        Self::log_locked(
            &Self::lock(&self.state),
            &name,
            format!(
                "已更新路由规则：{} 条，配置版本 {}",
                rules.len(),
                saved.version
            ),
        );
        if update.sync_dns {
            view.dns = client.sync_dns(&info, &rules);
            for result in &view.dns {
                let state = Self::lock(&self.state);
                match result.status.as_str() {
                    "created" => Self::log_locked(
                        &state,
                        &name,
                        format!(
                            "已创建 DNS 记录 {} CNAME {}.cfargotunnel.com",
                            result.hostname, info.tunnel_id
                        ),
                    ),
                    "conflict" => Self::log_locked(
                        &state,
                        &name,
                        format!(
                            "{} 已有 DNS 记录 {}，未修改",
                            result.hostname, result.existing
                        ),
                    ),
                    "failed" => Self::log_locked(
                        &state,
                        &name,
                        format!("{} 的 DNS 记录同步失败: {}", result.hostname, result.error),
                    ),
                    _ => {}
                }
            }
        }
        json_response(serde_json::to_value(view).unwrap_or(Value::Null))
    }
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

fn mask(secret: &str) -> String {
    if secret.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_owned()
    }
}

fn keep_secret(old: &str, updated: &mut String) {
    if updated == SECRET_MASK {
        *updated = old.to_owned();
    }
}

fn normalize_group(group: &mut String) -> Result<(), String> {
    *group = group.trim().to_owned();
    if group.chars().count() > MAX_GROUP_LEN {
        return Err(format!("分组名称不能超过 {MAX_GROUP_LEN} 个字符"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gately_logbuf::LogBuffer;
    use std::path::Path;

    fn init_module(dir: &Path) -> Module {
        let logs = Arc::new(LogBuffer::new(100));
        let mut module = Module::new();
        module.init(&Env::new(dir, logs)).unwrap();
        module
    }

    #[test]
    fn routes_match_go_module_contract() {
        let routes = Module::new().routes();
        assert_eq!(routes.len(), 23);
        for route in [
            Route::new("GET", "tunnels").scoped("cloudflared:read"),
            Route::new("PUT", "tunnels/{key}/ingress").scoped("cloudflared:write"),
            Route::new("POST", "install/check").scoped("cloudflared:write"),
            Route::new("DELETE", "install/backups/{id}").scoped("cloudflared:write"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {route:?}");
        }
    }

    #[test]
    fn tunnel_validation_normalizes_modes_and_rejects_managed_flags() {
        let mut token = Tunnel {
            name: "  main  ".into(),
            mode: "token".into(),
            token: " abc ".into(),
            service: "http://localhost:8080".into(),
            ..Tunnel::default()
        };
        token.validate_mut().unwrap();
        assert_eq!(token.name, "main");
        assert_eq!(token.token, "abc");
        assert!(token.service.is_empty());

        let mut quick = Tunnel {
            name: "quick".into(),
            mode: "quick".into(),
            service: " http://localhost:8080 ".into(),
            token: "secret".into(),
            ..Tunnel::default()
        };
        quick.validate_mut().unwrap();
        assert!(quick.token.is_empty());
        assert_eq!(quick.service, "http://localhost:8080");

        let mut bad = Tunnel {
            name: "bad".into(),
            mode: "token".into(),
            token: "abc".into(),
            extra_args: "--token other".into(),
            ..Tunnel::default()
        };
        assert!(bad.validate_mut().unwrap_err().contains("--token"));
    }

    #[test]
    fn settings_reset_and_secret_views_work() {
        let dir =
            std::env::temp_dir().join(format!("gately-cloudflared-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let mut request = HttpRequest::new("POST", "/api/cloudflared/tunnels");
        request.body = json!({
            "name": "home",
            "mode": "token",
            "token": "secret-token",
            "apiToken": "api-secret",
            "enable": false
        })
        .to_string()
        .into_bytes();
        let created = module.handle(&request).unwrap();
        assert_eq!(created.status, 200);
        let value: Value = serde_json::from_slice(&created.body).unwrap();
        assert_eq!(value["token"], SECRET_MASK);
        assert_eq!(value["apiToken"], SECRET_MASK);
        let key = value["key"].as_str().unwrap().to_owned();

        let list = module
            .handle(&HttpRequest::new("GET", "/api/cloudflared/tunnels"))
            .unwrap();
        let list: Value = serde_json::from_slice(&list.body).unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["token"], SECRET_MASK);

        let mut secrets = HttpRequest::new("GET", "/api/cloudflared/tunnels/{key}/secrets");
        secrets.params.push(("key".into(), key.clone()));
        let response = module.handle(&secrets).unwrap();
        let secrets: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(secrets["token"], "secret-token");
        assert_eq!(secrets["apiToken"], "api-secret");

        let reset = module
            .handle(&HttpRequest::new("POST", "/api/cloudflared/reset"))
            .unwrap();
        assert_eq!(reset.status, 200);
        let list = module
            .handle(&HttpRequest::new("GET", "/api/cloudflared/tunnels"))
            .unwrap();
        let list: Value = serde_json::from_slice(&list.body).unwrap();
        assert!(list.as_array().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_keeps_masked_secrets_and_persists() {
        let dir =
            std::env::temp_dir().join(format!("gately-cloudflared-update-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let mut request = HttpRequest::new("POST", "/api/cloudflared/tunnels");
        request.body = json!({"name":"a","mode":"token","token":"t1"})
            .to_string()
            .into_bytes();
        let created: Value =
            serde_json::from_slice(&module.handle(&request).unwrap().body).unwrap();
        let key = created["key"].as_str().unwrap().to_owned();
        let mut request = HttpRequest::new("PUT", "/api/cloudflared/tunnels/{key}");
        request.params.push(("key".into(), key.clone()));
        request.body = json!({"name":"b","mode":"token","token":SECRET_MASK})
            .to_string()
            .into_bytes();
        let updated: Value =
            serde_json::from_slice(&module.handle(&request).unwrap().body).unwrap();
        assert_eq!(updated["name"], "b");
        assert_eq!(updated["token"], SECRET_MASK);
        let mut secrets = HttpRequest::new("GET", "/api/cloudflared/tunnels/{key}/secrets");
        secrets.params.push(("key".into(), key));
        let secrets: Value =
            serde_json::from_slice(&module.handle(&secrets).unwrap().body).unwrap();
        assert_eq!(secrets["token"], "t1");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
