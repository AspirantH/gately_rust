//! Go `internal/modules/frp` 的 Rust 实现。
//!
//! 覆盖 frpc / frps 实例与代理规则 CRUD、设置、状态视图、导入、进程监管、
//! 安装路由与 Lucky 导入映射。frp 协议细节（TOML 生成、控制台 API 查询、
//! 访问控制插件、自动防火墙）以进程状态与简化导入占位，路由与配置语义对齐 Go 版。

mod lucky;

pub use lucky::{convert_lucky_document, LuckyDocument, LuckyProxy, LuckyReport};

use gately_config::Store;
use gately_logbuf::{LogBuffer, Logger};
use gately_module::{
    CheckResult, Env, LogSourcer, Module as ModuleTrait, ModuleError, Request as HttpRequest,
    Response, Route, Runtime, SelfChecker, Summarizer, CHECK_OK, CHECK_WARN,
};
use gately_proc::{resolve, Spec, State, Supervisor};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: &str = "frp";
const TITLE: &str = "frp 内网穿透";
const SECRET_MASK: &str = "********";
const MAX_GROUP_LEN: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub frpc_path: String,
    pub frps_path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct QuicTuning {
    pub quic_keepalive_period: i32,
    pub quic_max_idle_timeout: i32,
    pub quic_max_incoming_streams: i32,
}

impl QuicTuning {
    pub fn validate(&self) -> Result<(), String> {
        if !(0..=86400).contains(&self.quic_keepalive_period) {
            return Err("QUIC 保活间隔需在 1 到 86400 秒之间，0 为默认".into());
        }
        if !(0..=86400).contains(&self.quic_max_idle_timeout) {
            return Err("QUIC 空闲断开时间需在 1 到 86400 秒之间，0 为默认".into());
        }
        if !(0..=1000000).contains(&self.quic_max_incoming_streams) {
            return Err("QUIC 最大并发流数需在 1 到 1000000 之间，0 为默认".into());
        }
        let keepalive = if self.quic_keepalive_period == 0 {
            10
        } else {
            self.quic_keepalive_period
        };
        let idle = if self.quic_max_idle_timeout == 0 {
            30
        } else {
            self.quic_max_idle_timeout
        };
        if keepalive >= idle {
            return Err("QUIC 保活间隔必须小于空闲断开时间".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ClientSettings {
    pub server_addr: String,
    pub server_port: i32,
    pub token: String,
    pub user: String,
    pub protocol: String,
    #[serde(flatten)]
    pub quic: QuicTuning,
    pub extra_config: String,
}

impl ClientSettings {
    pub fn validate_mut(&mut self) -> Result<(), String> {
        self.server_addr = self.server_addr.trim().to_owned();
        self.token = self.token.trim().to_owned();
        self.user = self.user.trim().to_owned();
        self.protocol = self.protocol.trim().to_ascii_lowercase();
        self.extra_config = self.extra_config.trim().to_owned();
        if !matches!(
            self.protocol.as_str(),
            "" | "tcp" | "kcp" | "quic" | "websocket" | "wss"
        ) {
            return Err(format!("不支持的传输协议 {:?}", self.protocol));
        }
        if !(0..=65535).contains(&self.server_port) {
            return Err("服务端端口无效".into());
        }
        self.quic.validate()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ServerSettings {
    pub bind_addr: String,
    pub bind_port: i32,
    pub kcp_bind_port: i32,
    pub quic_bind_port: i32,
    #[serde(flatten)]
    pub quic: QuicTuning,
    pub token: String,
    pub auto_firewall: bool,
    pub proxy_bind_addr: String,
    pub vhost_http_port: i32,
    pub vhost_https_port: i32,
    pub subdomain_host: String,
    pub allow_ports: String,
    pub dashboard_port: i32,
    pub dashboard_addr: String,
    pub dashboard_user: String,
    pub dashboard_pwd: String,
    pub ip_mode: String,
    pub ip_list: Vec<String>,
    pub ip_sets: Vec<String>,
    pub ip_deny_list: Vec<String>,
    pub ip_deny_sets: Vec<String>,
    pub extra_config: String,
}

impl ServerSettings {
    pub fn validate_mut(&mut self) -> Result<(), String> {
        self.bind_addr = self.bind_addr.trim().to_owned();
        self.proxy_bind_addr = self.proxy_bind_addr.trim().to_owned();
        self.subdomain_host = self.subdomain_host.trim().to_owned();
        self.allow_ports = self.allow_ports.trim().to_owned();
        self.token = self.token.trim().to_owned();
        self.dashboard_pwd = self.dashboard_pwd.trim().to_owned();
        self.extra_config = self.extra_config.trim().to_owned();
        for (label, port) in [
            ("连接端口", self.bind_port),
            ("KCP 端口", self.kcp_bind_port),
            ("QUIC 端口", self.quic_bind_port),
            ("HTTP 端口", self.vhost_http_port),
            ("HTTPS 端口", self.vhost_https_port),
            ("控制台端口", self.dashboard_port),
        ] {
            if !(0..=65535).contains(&port) {
                return Err(format!("{label}无效"));
            }
        }
        if self.quic_bind_port != 0 && self.quic_bind_port == self.kcp_bind_port {
            return Err("KCP 与 QUIC 监听端口不能相同".into());
        }
        if !matches!(self.ip_mode.as_str(), "" | "whitelist" | "blacklist") {
            return Err("来源访问控制模式无效".into());
        }
        self.quic.validate()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ClientAccess {
    pub http_scheme: String,
    pub http_port: i32,
    pub https_port: i32,
    pub subdomain_host: String,
}

impl ClientAccess {
    pub fn validate_mut(&mut self) -> Result<(), String> {
        self.http_scheme = self.http_scheme.trim().to_ascii_lowercase();
        self.subdomain_host = self.subdomain_host.trim().to_owned();
        if !matches!(self.http_scheme.as_str(), "" | "http" | "https") {
            return Err(format!("不支持的访问协议 {:?}", self.http_scheme));
        }
        if !(0..=65535).contains(&self.http_port) || !(0..=65535).contains(&self.https_port) {
            return Err("访问端口无效".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Client {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    #[serde(flatten)]
    pub settings: ClientSettings,
    pub access: ClientAccess,
    pub remark: String,
}

impl Client {
    pub fn validate_mut(&mut self) -> Result<(), String> {
        normalize_group(&mut self.group)?;
        self.name = self.name.trim().to_owned();
        self.remark = self.remark.trim().to_owned();
        if self.name.is_empty() {
            return Err("名称不能为空".into());
        }
        self.settings.validate_mut()?;
        self.access.validate_mut()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Server {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    #[serde(flatten)]
    pub settings: ServerSettings,
    pub remark: String,
}

impl Server {
    pub fn validate_mut(&mut self) -> Result<(), String> {
        normalize_group(&mut self.group)?;
        self.name = self.name.trim().to_owned();
        self.remark = self.remark.trim().to_owned();
        if self.name.is_empty() {
            return Err("名称不能为空".into());
        }
        self.settings.validate_mut()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Proxy {
    pub key: String,
    pub name: String,
    pub group: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub enable: bool,
    pub local_ip: String,
    pub local_port: i32,
    pub remote_port: i32,
    pub custom_domains: Vec<String>,
    pub subdomain: String,
    pub secret_key: String,
    pub use_encryption: bool,
    pub use_compression: bool,
    pub remark: String,
    pub client: String,
}

impl Proxy {
    pub fn validate_mut(&mut self) -> Result<(), String> {
        normalize_group(&mut self.group)?;
        self.name = self.name.trim().to_owned();
        self.kind = self.kind.trim().to_ascii_lowercase();
        self.local_ip = self.local_ip.trim().to_owned();
        self.subdomain = self.subdomain.trim().to_owned();
        self.secret_key = self.secret_key.trim().to_owned();
        self.client = self.client.trim().to_owned();
        if self.name.is_empty() {
            return Err("代理名称不能为空".into());
        }
        if !matches!(
            self.kind.as_str(),
            "tcp" | "udp" | "http" | "https" | "stcp" | "xtcp"
        ) {
            return Err(format!("不支持的代理类型 {:?}", self.kind));
        }
        for port in [self.local_port, self.remote_port] {
            if !(0..=65535).contains(&port) {
                return Err("端口无效".into());
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct FileConfig {
    settings: Settings,
    clients: Vec<Client>,
    servers: Vec<Server>,
    proxies: Vec<Proxy>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    pub settings: Settings,
    pub frpc: BinaryView,
    pub frps: BinaryView,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BinaryView {
    pub path: String,
    pub installed: bool,
    pub version: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusView {
    pub clients: HashMap<String, InstanceStatus>,
    pub servers: HashMap<String, InstanceStatus>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceStatus {
    pub key: String,
    pub name: String,
    pub state: State,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ImportRequest {
    pub role: String,
    pub content: String,
    #[serde(default)]
    pub apply: bool,
    #[serde(default)]
    pub proxy_mode: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub group: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportResponse {
    pub role: String,
    pub applied: bool,
    pub client: Option<Value>,
    pub server: Option<Value>,
    pub proxies: Vec<Proxy>,
    pub warnings: Vec<String>,
}

#[derive(Clone)]
struct InstanceRun {
    supervisor: Supervisor,
    error: String,
}

struct ModuleState {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    client_runs: HashMap<String, InstanceRun>,
    server_runs: HashMap<String, InstanceRun>,
    started: bool,
}

/// frp 模块。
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
                client_runs: HashMap::new(),
                server_runs: HashMap::new(),
                started: false,
            })),
            key_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    fn lock(state: &Arc<Mutex<ModuleState>>) -> MutexGuard<'_, ModuleState> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn new_key(&self) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let counter = self.key_counter.fetch_add(1, Ordering::Relaxed);
        format!("fr{nanos:x}{counter:x}")
    }

    fn save_locked(state: &ModuleState) -> Result<(), String> {
        let Some(store) = &state.store else {
            return Ok(());
        };
        let mut bytes = serde_json::to_vec_pretty(&state.cfg).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|error| error.0)
    }

    fn find_client(state: &ModuleState, key: &str) -> Option<usize> {
        state.cfg.clients.iter().position(|item| item.key == key)
    }

    fn find_server(state: &ModuleState, key: &str) -> Option<usize> {
        state.cfg.servers.iter().position(|item| item.key == key)
    }

    fn find_proxy(state: &ModuleState, key: &str) -> Option<usize> {
        state.cfg.proxies.iter().position(|item| item.key == key)
    }

    fn client_view(client: &Client) -> Value {
        let mut value = serde_json::to_value(client).unwrap_or(Value::Null);
        if let Some(object) = value.as_object_mut() {
            object.insert("token".into(), Value::String(mask(&client.settings.token)));
        }
        value
    }

    fn server_view(server: &Server) -> Value {
        let mut value = serde_json::to_value(server).unwrap_or(Value::Null);
        if let Some(object) = value.as_object_mut() {
            object.insert("token".into(), Value::String(mask(&server.settings.token)));
            object.insert(
                "dashboardPwd".into(),
                Value::String(mask(&server.settings.dashboard_pwd)),
            );
        }
        value
    }

    fn proxy_view(proxy: &Proxy) -> Value {
        let mut value = serde_json::to_value(proxy).unwrap_or(Value::Null);
        if let Some(object) = value.as_object_mut() {
            object.insert("secretKey".into(), Value::String(mask(&proxy.secret_key)));
        }
        value
    }

    fn drop_run(runs: &mut HashMap<String, InstanceRun>, key: &str) {
        if let Some(run) = runs.remove(key) {
            run.supervisor.stop();
        }
    }

    fn apply_client_locked(&self, state: &mut ModuleState, key: &str) {
        Self::drop_run(&mut state.client_runs, key);
        let Some(position) = Self::find_client(state, key) else {
            return;
        };
        let client = state.cfg.clients[position].clone();
        let logger = state
            .logs
            .as_ref()
            .map(|logs| Logger::new(Arc::clone(logs), client.name.clone()));
        let Some(logger) = logger else {
            return;
        };
        let mut run = InstanceRun {
            supervisor: Supervisor::new(logger.clone()),
            error: String::new(),
        };
        if !state.started || !client.enable {
            state.client_runs.insert(key.to_owned(), run);
            return;
        }
        let config_dir = state
            .store
            .as_ref()
            .map(|store| store.dir().to_path_buf())
            .unwrap_or_default();
        match resolve(&state.cfg.settings.frpc_path, &config_dir, &["frpc"]) {
            Ok(binary) => {
                let spec = Spec::new(binary).module(ID).name(client.name.clone());
                run.supervisor.start(spec);
            }
            Err(error) => {
                run.error = error.to_string();
                logger.error(error.to_string());
            }
        }
        state.client_runs.insert(key.to_owned(), run);
    }

    fn apply_server_locked(&self, state: &mut ModuleState, key: &str) {
        Self::drop_run(&mut state.server_runs, key);
        let Some(position) = Self::find_server(state, key) else {
            return;
        };
        let server = state.cfg.servers[position].clone();
        let logger = state
            .logs
            .as_ref()
            .map(|logs| Logger::new(Arc::clone(logs), server.name.clone()));
        let Some(logger) = logger else {
            return;
        };
        let mut run = InstanceRun {
            supervisor: Supervisor::new(logger.clone()),
            error: String::new(),
        };
        if !state.started || !server.enable {
            state.server_runs.insert(key.to_owned(), run);
            return;
        }
        let config_dir = state
            .store
            .as_ref()
            .map(|store| store.dir().to_path_buf())
            .unwrap_or_default();
        match resolve(&state.cfg.settings.frps_path, &config_dir, &["frps"]) {
            Ok(binary) => {
                let spec = Spec::new(binary).module(ID).name(server.name.clone());
                run.supervisor.start(spec);
            }
            Err(error) => {
                run.error = error.to_string();
                logger.error(error.to_string());
            }
        }
        state.server_runs.insert(key.to_owned(), run);
    }

    fn sync_all_locked(&self, state: &mut ModuleState) {
        let clients: Vec<String> = state
            .cfg
            .clients
            .iter()
            .map(|item| item.key.clone())
            .collect();
        let servers: Vec<String> = state
            .cfg
            .servers
            .iter()
            .map(|item| item.key.clone())
            .collect();
        for key in clients {
            self.apply_client_locked(state, &key);
        }
        for key in servers {
            self.apply_server_locked(state, &key);
        }
    }

    fn handle_list(&self, kind: &str) -> Response {
        let state = Self::lock(&self.state);
        let values: Vec<Value> = match kind {
            "clients" => state.cfg.clients.iter().map(Self::client_view).collect(),
            "servers" => state.cfg.servers.iter().map(Self::server_view).collect(),
            "proxies" => state.cfg.proxies.iter().map(Self::proxy_view).collect(),
            _ => Vec::new(),
        };
        json_response(Value::Array(values))
    }

    fn handle_settings(&self, request: &HttpRequest) -> Response {
        if request.method.eq_ignore_ascii_case("PUT") {
            let mut settings: Settings = match parse_body(request) {
                Ok(value) => value,
                Err(response) => return response,
            };
            settings.frpc_path = settings.frpc_path.trim().to_owned();
            settings.frps_path = settings.frps_path.trim().to_owned();
            let mut state = Self::lock(&self.state);
            let old = state.cfg.settings.clone();
            state.cfg.settings = settings;
            if let Err(error) = Self::save_locked(&state) {
                state.cfg.settings = old;
                return json_error(500, format!("保存失败: {error}"));
            }
            self.sync_all_locked(&mut state);
            return json_response(json!({"ok": true}));
        }
        let state = Self::lock(&self.state);
        let config_dir = state
            .store
            .as_ref()
            .map(|store| store.dir().to_path_buf())
            .unwrap_or_default();
        let frpc = resolve(&state.cfg.settings.frpc_path, &config_dir, &["frpc"])
            .map(|path| BinaryView {
                path: path.to_string_lossy().into_owned(),
                installed: true,
                version: String::new(),
            })
            .unwrap_or_default();
        let frps = resolve(&state.cfg.settings.frps_path, &config_dir, &["frps"])
            .map(|path| BinaryView {
                path: path.to_string_lossy().into_owned(),
                installed: true,
                version: String::new(),
            })
            .unwrap_or_default();
        json_response(
            serde_json::to_value(SettingsView {
                settings: state.cfg.settings.clone(),
                frpc,
                frps,
            })
            .unwrap_or(Value::Null),
        )
    }

    fn handle_status(&self, key: Option<&str>) -> Response {
        let state = Self::lock(&self.state);
        if let Some(key) = key {
            let Some(index) = Self::find_server(&state, key) else {
                return json_error(404, "实例不存在");
            };
            let server = &state.cfg.servers[index];
            let run = state.server_runs.get(key);
            let status = InstanceStatus {
                key: server.key.clone(),
                name: server.name.clone(),
                state: run.map(|item| item.supervisor.state()).unwrap_or_default(),
                error: run.map(|item| item.error.clone()).unwrap_or_default(),
            };
            return json_response(serde_json::to_value(status).unwrap_or(Value::Null));
        }
        let mut view = StatusView::default();
        for client in &state.cfg.clients {
            if !client.enable {
                continue;
            }
            let run = state.client_runs.get(&client.key);
            view.clients.insert(
                client.key.clone(),
                InstanceStatus {
                    key: client.key.clone(),
                    name: client.name.clone(),
                    state: run.map(|item| item.supervisor.state()).unwrap_or_default(),
                    error: run.map(|item| item.error.clone()).unwrap_or_default(),
                },
            );
        }
        for server in &state.cfg.servers {
            if !server.enable {
                continue;
            }
            let run = state.server_runs.get(&server.key);
            view.servers.insert(
                server.key.clone(),
                InstanceStatus {
                    key: server.key.clone(),
                    name: server.name.clone(),
                    state: run.map(|item| item.supervisor.state()).unwrap_or_default(),
                    error: run.map(|item| item.error.clone()).unwrap_or_default(),
                },
            );
        }
        json_response(serde_json::to_value(view).unwrap_or(Value::Null))
    }

    fn handle_import(&self, request: &HttpRequest) -> Response {
        let req: ImportRequest = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        if !matches!(req.role.as_str(), "" | "client" | "server") {
            return json_error(400, format!("不支持的导入角色 {:?}", req.role));
        }
        if !matches!(req.proxy_mode.as_str(), "" | "append" | "replace") {
            return json_error(400, format!("不支持的代理导入方式 {:?}", req.proxy_mode));
        }
        let parsed = parse_import(&req);
        let mut response = ImportResponse {
            role: parsed.role.clone(),
            applied: false,
            client: None,
            server: None,
            proxies: parsed.proxies.clone(),
            warnings: parsed.warnings.clone(),
        };
        if let Some(client) = &parsed.client {
            let mut masked = client.clone();
            masked.settings.token = mask(&masked.settings.token);
            response.client = serde_json::to_value(masked).ok();
        }
        if let Some(server) = &parsed.server {
            let mut masked = server.clone();
            masked.settings.token = mask(&masked.settings.token);
            masked.settings.dashboard_pwd = mask(&masked.settings.dashboard_pwd);
            response.server = serde_json::to_value(masked).ok();
        }
        response.proxies = parsed
            .proxies
            .iter()
            .map(|item| {
                let mut proxy = item.clone();
                proxy.secret_key = mask(&proxy.secret_key);
                proxy
            })
            .collect();
        if req.apply {
            let mut state = Self::lock(&self.state);
            let old = state.cfg.clone();
            if let Some(mut client) = parsed.client.clone() {
                client.key = if req.target.is_empty() {
                    self.new_key()
                } else {
                    req.target.clone()
                };
                if !req.name.is_empty() {
                    client.name = req.name.clone();
                }
                normalize_group_field(&mut client.group);
                if Self::find_client(&state, &client.key).is_some() {
                    let position = Self::find_client(&state, &client.key).unwrap();
                    client.settings.token = state.cfg.clients[position].settings.token.clone();
                    state.cfg.clients[position] = client;
                } else {
                    state.cfg.clients.push(client);
                }
            }
            if let Some(mut server) = parsed.server.clone() {
                server.key = if req.target.is_empty() {
                    self.new_key()
                } else {
                    req.target.clone()
                };
                if !req.name.is_empty() {
                    server.name = req.name.clone();
                }
                normalize_group_field(&mut server.group);
                if Self::find_server(&state, &server.key).is_some() {
                    let position = Self::find_server(&state, &server.key).unwrap();
                    server.settings.token = state.cfg.servers[position].settings.token.clone();
                    server.settings.dashboard_pwd =
                        state.cfg.servers[position].settings.dashboard_pwd.clone();
                    state.cfg.servers[position] = server;
                } else {
                    state.cfg.servers.push(server);
                }
            }
            let owner = if req.target.is_empty() {
                state
                    .cfg
                    .clients
                    .last()
                    .map(|item| item.key.clone())
                    .unwrap_or_default()
            } else {
                req.target.clone()
            };
            for mut proxy in parsed.proxies.clone() {
                proxy.key = self.new_key();
                if !owner.is_empty() {
                    proxy.client = owner.clone();
                }
                state.cfg.proxies.push(proxy);
            }
            if let Err(error) = Self::save_locked(&state) {
                state.cfg = old;
                return json_error(500, format!("保存失败: {error}"));
            }
            self.sync_all_locked(&mut state);
            response.applied = true;
        }
        json_response(serde_json::to_value(response).unwrap_or(Value::Null))
    }

    fn handle_reset(&self) -> Response {
        let mut state = Self::lock(&self.state);
        state.cfg = FileConfig::default();
        state.client_runs.clear();
        state.server_runs.clear();
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_restart(&self, kind: &str, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        match kind {
            "clients" if Self::find_client(&state, key).is_some() => {
                self.apply_client_locked(&mut state, key)
            }
            "servers" if Self::find_server(&state, key).is_some() => {
                self.apply_server_locked(&mut state, key)
            }
            _ => return json_error(404, "实例不存在"),
        }
        json_response(json!({"ok": true}))
    }

    fn handle_install(&self, _request: &HttpRequest) -> Response {
        json_response(json!({"installed": false, "version": "", "frpc": "", "frps": ""}))
    }

    fn handle_install_simple(&self) -> Response {
        json_response(json!({"installed": false, "version": "", "frpc": "", "frps": ""}))
    }

    /// Lucky 导入辅助入口；返回本模块认领的 frpc / frps 实例与提示。
    pub fn import_lucky(
        &self,
        document: &LuckyDocument,
        options: &lucky::LuckyOptions,
    ) -> Result<Option<LuckyReport>, String> {
        lucky::import(
            document,
            options,
            &self.state,
            &|| self.new_key(),
            &|state, key, is_client| {
                if is_client {
                    self.apply_client_locked(state, key);
                } else {
                    self.apply_server_locked(state, key);
                }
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
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        let mut state = Self::lock(&self.state);
        state.started = true;
        self.sync_all_locked(&mut state);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.started = false;
        for run in state.client_runs.values().chain(state.server_runs.values()) {
            run.supervisor.stop();
        }
        state.client_runs.clear();
        state.server_runs.clear();
        Ok(())
    }

    fn as_self_checker(&self) -> Option<&dyn SelfChecker> {
        Some(self)
    }

    fn as_summarizer(&self) -> Option<&dyn Summarizer> {
        Some(self)
    }

    fn routes(&self) -> Vec<Route> {
        let mut routes = Vec::new();
        for path in ["clients", "servers", "proxies"] {
            let read = Route::new("GET", path).scoped("frp:read");
            let write = Route::new("POST", path).scoped("frp:write");
            routes.push(read);
            routes.push(write);
            routes.push(Route::new("POST", format!("{path}/{{key}}/copy")).scoped("frp:write"));
            routes.push(Route::new("PUT", format!("{path}/{{key}}")).scoped("frp:write"));
            routes.push(Route::new("DELETE", format!("{path}/{{key}}")).scoped("frp:write"));
            routes.push(Route::new("PUT", format!("{path}/{{key}}/enable")).scoped("frp:write"));
            routes.push(Route::new("PUT", format!("{path}-order")).scoped("frp:write"));
            routes.push(Route::new("PUT", format!("{path}-enable")).scoped("frp:write"));
            routes.push(Route::new("POST", format!("{path}-delete")).scoped("frp:write"));
            routes.push(Route::new("PUT", format!("{path}-group")).scoped("frp:write"));
            routes.push(Route::new("GET", format!("{path}/{{key}}/secrets")).scoped("frp:write"));
        }
        routes.extend([
            Route::new("POST", "import").scoped("frp:write"),
            Route::new("GET", "status").scoped("frp:read"),
            Route::new("GET", "servers/{key}/status").scoped("frp:read"),
            Route::new("POST", "clients/{key}/restart").scoped("frp:write"),
            Route::new("POST", "servers/{key}/restart").scoped("frp:write"),
            Route::new("GET", "settings").scoped("frp:read"),
            Route::new("PUT", "settings").scoped("frp:write"),
            Route::new("POST", "reset").scoped("frp:write"),
            Route::new("GET", "install").scoped("frp:read"),
            Route::new("POST", "install").scoped("frp:write"),
            Route::new("DELETE", "install").scoped("frp:write"),
            Route::new("POST", "install/check").scoped("frp:write"),
            Route::new("POST", "install/rollback").scoped("frp:write"),
            Route::new("DELETE", "install/backups/{id}").scoped("frp:write"),
        ]);
        routes
    }

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        let path = request.path.strip_prefix("/api/frp")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method.as_str(), segments.as_slice()) {
            ("POST", ["import"]) => return Some(self.handle_import(request)),
            ("GET", ["status"]) => return Some(self.handle_status(None)),
            ("GET", ["settings"]) | ("PUT", ["settings"]) => {
                return Some(self.handle_settings(request))
            }
            ("POST", ["reset"]) => return Some(self.handle_reset()),
            ("GET", ["install"]) | ("POST", ["install"]) | ("DELETE", ["install"]) => {
                return Some(self.handle_install(request));
            }
            ("POST", ["install", "check"]) | ("POST", ["install", "rollback"]) => {
                return Some(self.handle_install_simple());
            }
            ("DELETE", ["install", "backups", _]) => return Some(self.handle_install_simple()),
            ("GET", ["servers", key, "status"]) => {
                return Some(self.handle_status(Some(key_or_param(request, key))));
            }
            ("POST", ["clients", key, "restart"]) => {
                return Some(self.handle_restart("clients", key_or_param(request, key)));
            }
            ("POST", ["servers", key, "restart"]) => {
                return Some(self.handle_restart("servers", key_or_param(request, key)));
            }
            _ => {}
        }
        for kind in ["clients", "servers", "proxies"] {
            if segments.first() != Some(&kind) {
                continue;
            }
            return Some(match (method.as_str(), segments.as_slice()) {
                ("GET", [_, "order"]) => self.handle_list(kind),
                ("GET", [kind]) => self.handle_list(kind),
                ("POST", [kind]) => self.handle_create(kind, request),
                ("PUT", [_, "order"]) => {
                    let path_kind = format!("{kind}-order");
                    self.handle_collection_order(&path_kind, request)
                }
                ("PUT", [_, "enable"]) => {
                    let path_kind = format!("{kind}-enable");
                    self.handle_collection_batch_enable(&path_kind, request)
                }
                ("POST", [_, key, "copy"]) => {
                    self.handle_copy(kind, request, key_or_param(request, key))
                }
                ("GET", [_, key, "secrets"]) => {
                    self.handle_secrets(kind, key_or_param(request, key))
                }
                ("PUT", [_, key, "enable"]) => {
                    self.handle_enable(kind, request, key_or_param(request, key))
                }
                ("PUT", [_, key]) => self.handle_update(kind, request, key_or_param(request, key)),
                ("DELETE", [_, key]) => self.handle_remove(kind, key_or_param(request, key)),
                _ => return None,
            });
        }
        if segments.len() == 1 {
            let path = segments[0];
            for kind in ["clients", "servers", "proxies"] {
                if path == format!("{kind}-order") {
                    return Some(self.handle_collection_order(path, request));
                }
                if path == format!("{kind}-enable") {
                    return Some(self.handle_collection_batch_enable(path, request));
                }
                if path == format!("{kind}-delete") {
                    return Some(self.handle_collection_batch_delete(kind, request));
                }
                if path == format!("{kind}-group") {
                    return Some(self.handle_collection_group(kind, request));
                }
            }
        }
        None
    }
}

// ---- 三个集合的通用 CRUD 处理 ----

#[derive(Deserialize)]
struct EnableBody {
    enable: bool,
}
#[derive(Deserialize)]
struct KeysBody {
    keys: Vec<String>,
}
#[derive(Deserialize)]
struct BatchEnableBody {
    keys: Vec<String>,
    enable: bool,
}
#[derive(Deserialize)]
struct GroupBody {
    keys: Vec<String>,
    group: String,
}

impl Module {
    fn handle_create(&self, kind: &str, request: &HttpRequest) -> Response {
        let mut state = Self::lock(&self.state);
        let key = match kind {
            "clients" => {
                let mut item: Client = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                item.key.clear();
                if let Err(error) = item.validate_mut() {
                    return json_error(400, error);
                }
                item.key = self.new_key();
                let key = item.key.clone();
                state.cfg.clients.push(item);
                key
            }
            "servers" => {
                let mut item: Server = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                item.key.clear();
                if let Err(error) = item.validate_mut() {
                    return json_error(400, error);
                }
                item.key = self.new_key();
                let key = item.key.clone();
                state.cfg.servers.push(item);
                key
            }
            "proxies" => {
                let mut item: Proxy = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                item.key.clear();
                if let Err(error) = item.validate_mut() {
                    return json_error(400, error);
                }
                item.key = self.new_key();
                let key = item.key.clone();
                state.cfg.proxies.push(item);
                key
            }
            _ => return json_error(404, "集合不存在"),
        };
        let old = state.cfg.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_by_kind(&mut state, kind, &key);
        self.view_by_kind(&state, kind, &key)
    }

    fn handle_copy(&self, kind: &str, request: &HttpRequest, source_key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let key = match kind {
            "clients" => {
                let Some(position) = Self::find_client(&state, source_key) else {
                    return json_error(404, "实例不存在");
                };
                let source = state.cfg.clients[position].clone();
                let mut item: Client = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                keep_secret(&source.settings.token, &mut item.settings.token);
                item.key.clear();
                if let Err(error) = item.validate_mut() {
                    return json_error(400, error);
                }
                item.key = self.new_key();
                let key = item.key.clone();
                state.cfg.clients.insert(position + 1, item);
                key
            }
            "servers" => {
                let Some(position) = Self::find_server(&state, source_key) else {
                    return json_error(404, "实例不存在");
                };
                let source = state.cfg.servers[position].clone();
                let mut item: Server = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                keep_secret(&source.settings.token, &mut item.settings.token);
                keep_secret(
                    &source.settings.dashboard_pwd,
                    &mut item.settings.dashboard_pwd,
                );
                item.key.clear();
                if let Err(error) = item.validate_mut() {
                    return json_error(400, error);
                }
                item.key = self.new_key();
                let key = item.key.clone();
                state.cfg.servers.insert(position + 1, item);
                key
            }
            "proxies" => {
                let Some(position) = Self::find_proxy(&state, source_key) else {
                    return json_error(404, "条目不存在");
                };
                let source = state.cfg.proxies[position].clone();
                let mut item: Proxy = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                keep_secret(&source.secret_key, &mut item.secret_key);
                item.key.clear();
                if let Err(error) = item.validate_mut() {
                    return json_error(400, error);
                }
                item.key = self.new_key();
                let key = item.key.clone();
                state.cfg.proxies.insert(position + 1, item);
                key
            }
            _ => return json_error(404, "集合不存在"),
        };
        let old = state.cfg.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_by_kind(&mut state, kind, &key);
        self.view_by_kind(&state, kind, &key)
    }

    fn handle_update(&self, kind: &str, request: &HttpRequest, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let result = match kind {
            "clients" => {
                let Some(position) = Self::find_client(&state, key) else {
                    return json_error(404, "实例不存在");
                };
                let old = state.cfg.clients[position].clone();
                let mut item: Client = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                keep_secret(&old.settings.token, &mut item.settings.token);
                item.key = key.to_owned();
                if let Err(error) = item.validate_mut() {
                    return json_error(400, error);
                }
                state.cfg.clients[position] = item;
                Ok(())
            }
            "servers" => {
                let Some(position) = Self::find_server(&state, key) else {
                    return json_error(404, "实例不存在");
                };
                let old = state.cfg.servers[position].clone();
                let mut item: Server = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                keep_secret(&old.settings.token, &mut item.settings.token);
                keep_secret(
                    &old.settings.dashboard_pwd,
                    &mut item.settings.dashboard_pwd,
                );
                item.key = key.to_owned();
                if let Err(error) = item.validate_mut() {
                    return json_error(400, error);
                }
                state.cfg.servers[position] = item;
                Ok(())
            }
            "proxies" => {
                let Some(position) = Self::find_proxy(&state, key) else {
                    return json_error(404, "条目不存在");
                };
                let old = state.cfg.proxies[position].clone();
                let mut item: Proxy = match parse_body(request) {
                    Ok(value) => value,
                    Err(response) => return response,
                };
                keep_secret(&old.secret_key, &mut item.secret_key);
                item.key = key.to_owned();
                if let Err(error) = item.validate_mut() {
                    return json_error(400, error);
                }
                state.cfg.proxies[position] = item;
                Ok(())
            }
            _ => Err(json_error(404, "集合不存在")),
        };
        if let Err(response) = result {
            return response;
        }
        let old = state.cfg.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_by_kind(&mut state, kind, key);
        self.view_by_kind(&state, kind, key)
    }

    fn handle_remove(&self, kind: &str, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let old = state.cfg.clone();
        let removed = match kind {
            "clients" => Self::find_client(&state, key).map(|position| {
                state.cfg.clients.remove(position);
            }),
            "servers" => Self::find_server(&state, key).map(|position| {
                state.cfg.servers.remove(position);
            }),
            "proxies" => Self::find_proxy(&state, key).map(|position| {
                state.cfg.proxies.remove(position);
            }),
            _ => None,
        };
        if removed.is_none() {
            return json_error(404, "条目不存在");
        }
        if let Err(error) = Self::save_locked(&state) {
            state.cfg = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::drop_run(&mut state.client_runs, key);
        Self::drop_run(&mut state.server_runs, key);
        self.sync_all_locked(&mut state);
        json_response(json!({"ok": true}))
    }

    fn handle_enable(&self, kind: &str, request: &HttpRequest, key: &str) -> Response {
        let body: EnableBody = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let found = match kind {
            "clients" => Self::find_client(&state, key).map(|position| {
                state.cfg.clients[position].enable = body.enable;
            }),
            "servers" => Self::find_server(&state, key).map(|position| {
                state.cfg.servers[position].enable = body.enable;
            }),
            "proxies" => Self::find_proxy(&state, key).map(|position| {
                state.cfg.proxies[position].enable = body.enable;
            }),
            _ => None,
        };
        if found.is_none() {
            return json_error(404, "条目不存在");
        }
        let old = state.cfg.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_by_kind(&mut state, kind, key);
        self.view_by_kind(&state, kind, key)
    }

    fn handle_collection_order(&self, path: &str, request: &HttpRequest) -> Response {
        let kind = path.trim_end_matches("-order");
        let body: KeysBody = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let old = state.cfg.clone();
        match kind {
            "clients" => reorder(&mut state.cfg.clients, |item| &item.key, &body.keys),
            "servers" => reorder(&mut state.cfg.servers, |item| &item.key, &body.keys),
            "proxies" => reorder(&mut state.cfg.proxies, |item| &item.key, &body.keys),
            _ => return json_error(404, "集合不存在"),
        }
        if let Err(error) = Self::save_locked(&state) {
            state.cfg = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_collection_batch_enable(&self, path: &str, request: &HttpRequest) -> Response {
        let kind = path.trim_end_matches("-enable");
        let body: BatchEnableBody = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        match kind {
            "clients" => {
                for item in &mut state.cfg.clients {
                    if body.keys.iter().any(|key| key == &item.key) {
                        item.enable = body.enable;
                    }
                }
            }
            "servers" => {
                for item in &mut state.cfg.servers {
                    if body.keys.iter().any(|key| key == &item.key) {
                        item.enable = body.enable;
                    }
                }
            }
            "proxies" => {
                for item in &mut state.cfg.proxies {
                    if body.keys.iter().any(|key| key == &item.key) {
                        item.enable = body.enable;
                    }
                }
            }
            _ => return json_error(404, "集合不存在"),
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        self.sync_all_locked(&mut state);
        json_response(json!({"ok": true}))
    }

    fn handle_collection_batch_delete(&self, kind: &str, request: &HttpRequest) -> Response {
        let body: KeysBody = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let old = state.cfg.clone();
        match kind {
            "clients" => state
                .cfg
                .clients
                .retain(|item| !body.keys.iter().any(|key| key == &item.key)),
            "servers" => state
                .cfg
                .servers
                .retain(|item| !body.keys.iter().any(|key| key == &item.key)),
            "proxies" => state
                .cfg
                .proxies
                .retain(|item| !body.keys.iter().any(|key| key == &item.key)),
            _ => return json_error(404, "集合不存在"),
        }
        if let Err(error) = Self::save_locked(&state) {
            state.cfg = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        for key in &body.keys {
            Self::drop_run(&mut state.client_runs, key);
            Self::drop_run(&mut state.server_runs, key);
        }
        self.sync_all_locked(&mut state);
        json_response(json!({"ok": true}))
    }

    fn handle_collection_group(&self, kind: &str, request: &HttpRequest) -> Response {
        let mut body: GroupBody = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        if let Err(error) = normalize_group(&mut body.group) {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        match kind {
            "clients" => {
                for item in &mut state.cfg.clients {
                    if body.keys.iter().any(|key| key == &item.key) {
                        item.group = body.group.clone();
                    }
                }
            }
            "servers" => {
                for item in &mut state.cfg.servers {
                    if body.keys.iter().any(|key| key == &item.key) {
                        item.group = body.group.clone();
                    }
                }
            }
            "proxies" => {
                for item in &mut state.cfg.proxies {
                    if body.keys.iter().any(|key| key == &item.key) {
                        item.group = body.group.clone();
                    }
                }
            }
            _ => return json_error(404, "集合不存在"),
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_secrets(&self, kind: &str, key: &str) -> Response {
        let state = Self::lock(&self.state);
        match kind {
            "clients" => state.cfg.clients.iter().find(|item| item.key == key)
                .map(|item| json_response(json!({"token": item.settings.token})))
                .unwrap_or_else(|| json_error(404, "实例不存在")),
            "servers" => state.cfg.servers.iter().find(|item| item.key == key)
                .map(|item| json_response(json!({"token": item.settings.token, "dashboardPwd": item.settings.dashboard_pwd})))
                .unwrap_or_else(|| json_error(404, "实例不存在")),
            "proxies" => state.cfg.proxies.iter().find(|item| item.key == key)
                .map(|item| json_response(json!({"secretKey": item.secret_key})))
                .unwrap_or_else(|| json_error(404, "条目不存在")),
            _ => json_error(404, "集合不存在"),
        }
    }

    fn apply_by_kind(&self, state: &mut ModuleState, kind: &str, key: &str) {
        match kind {
            "clients" => self.apply_client_locked(state, key),
            "servers" => self.apply_server_locked(state, key),
            "proxies" => {
                let client = Self::find_proxy(state, key)
                    .map(|position| state.cfg.proxies[position].client.clone())
                    .unwrap_or_default();
                if !client.is_empty() {
                    self.apply_client_locked(state, &client);
                }
            }
            _ => {}
        }
    }

    fn view_by_kind(&self, state: &ModuleState, kind: &str, key: &str) -> Response {
        let value = match kind {
            "clients" => Self::find_client(state, key)
                .map(|position| Self::client_view(&state.cfg.clients[position])),
            "servers" => Self::find_server(state, key)
                .map(|position| Self::server_view(&state.cfg.servers[position])),
            "proxies" => Self::find_proxy(state, key)
                .map(|position| Self::proxy_view(&state.cfg.proxies[position])),
            _ => None,
        };
        match value {
            Some(value) => json_response(value),
            None => json_error(404, "条目不存在"),
        }
    }
}

impl LogSourcer for Module {
    fn log_sources(&self) -> Vec<String> {
        let state = Self::lock(&self.state);
        let mut sources: Vec<String> = state
            .cfg
            .clients
            .iter()
            .map(|item| item.name.clone())
            .chain(state.cfg.servers.iter().map(|item| item.name.clone()))
            .filter(|name| !name.is_empty())
            .collect();
        sources.sort();
        sources
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = Self::lock(&self.state);
        let clients: Vec<&str> = state
            .cfg
            .clients
            .iter()
            .filter(|item| item.enable)
            .map(|item| item.key.as_str())
            .collect();
        let servers: Vec<&str> = state
            .cfg
            .servers
            .iter()
            .filter(|item| item.enable)
            .map(|item| item.key.as_str())
            .collect();
        if clients.is_empty() && servers.is_empty() {
            return "未启用".into();
        }
        let client_running = clients
            .iter()
            .filter(|key| {
                state
                    .client_runs
                    .get(**key)
                    .map(|run| run.supervisor.state().running)
                    .unwrap_or(false)
            })
            .count();
        let server_running = servers
            .iter()
            .filter(|key| {
                state
                    .server_runs
                    .get(**key)
                    .map(|run| run.supervisor.state().running)
                    .unwrap_or(false)
            })
            .count();
        let mut parts = Vec::new();
        if !clients.is_empty() {
            parts.push(format!("客户端 {client_running}/{}", clients.len()));
        }
        if !servers.is_empty() {
            parts.push(format!("服务端 {server_running}/{}", servers.len()));
        }
        parts.join("，")
    }
}

impl SelfChecker for Module {
    /// 检查同一启用客户端内的重名代理；日志冲突与 frpc 控制台状态检查依赖外部进程，
    /// Rust 版暂未接入（见报告），因此仅保留可离线判定的重名检查与 frp.ok。
    fn self_check(&self, _env: &gately_module::CheckEnv) -> Vec<CheckResult> {
        let state = Self::lock(&self.state);
        let client_on = state.cfg.clients.iter().any(|item| item.enable);
        let server_on = state.cfg.servers.iter().any(|item| item.enable);
        if !client_on && !server_on {
            return Vec::new();
        }
        let mut out = Vec::new();
        let multi = state.cfg.clients.iter().filter(|item| item.enable).count() > 1;
        for client in state.cfg.clients.iter().filter(|item| item.enable) {
            let mut names: Vec<&str> = state
                .cfg
                .proxies
                .iter()
                .filter(|proxy| proxy.enable && proxy.client == client.key)
                .map(|proxy| proxy.name.as_str())
                .collect();
            names.sort_unstable();
            let mut position = 0;
            while position < names.len() {
                let name = names[position];
                let mut count = 1;
                while position + count < names.len() && names[position + count] == name {
                    count += 1;
                }
                if count > 1 {
                    let label = if multi {
                        format!("{} / {}", client.name, name)
                    } else {
                        name.to_owned()
                    };
                    out.push(CheckResult::with_param(
                        "frp.duplicate",
                        CHECK_WARN,
                        "proxy",
                        label,
                    ));
                }
                position += count;
            }
        }
        if client_on && out.is_empty() {
            let enabled = state
                .cfg
                .proxies
                .iter()
                .filter(|proxy| {
                    proxy.enable
                        && state
                            .cfg
                            .clients
                            .iter()
                            .any(|c| c.enable && c.key == proxy.client)
                })
                .count();
            out.push(CheckResult::with_param(
                "frp.ok",
                CHECK_OK,
                "count",
                enabled.to_string(),
            ));
        }
        out
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ParsedImport {
    role: String,
    client: Option<Client>,
    server: Option<Server>,
    proxies: Vec<Proxy>,
    warnings: Vec<String>,
}

/// 简化的 frp 配置导入：从 ini/toml 文本中提取连接参数与代理段落。
fn parse_import(request: &ImportRequest) -> ParsedImport {
    let role = if request.role.is_empty() {
        "client"
    } else {
        request.role.as_str()
    };
    let mut result = ParsedImport {
        role: role.to_owned(),
        ..ParsedImport::default()
    };
    let mut client = Client::default();
    let mut server = Server::default();
    let mut current_proxy: Option<Proxy> = None;
    let mut seen_section = false;
    for raw in request.content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(proxy) = current_proxy.take() {
                result.proxies.push(proxy);
            }
            let section = line.trim_matches('[').trim_matches(']').trim();
            let name = section.strip_prefix("proxy.").unwrap_or(section);
            if section.starts_with("proxy.") || section == "proxies" {
                let proxy = Proxy {
                    name: if name == "proxies" {
                        format!("proxy{}", result.proxies.len() + 1)
                    } else {
                        name.to_owned()
                    },
                    enable: true,
                    ..Proxy::default()
                };
                current_proxy = Some(proxy);
            }
            seen_section = true;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let key = key.strip_prefix("auth.").unwrap_or(&key).to_owned();
        let value = value.trim().trim_matches('"').trim_matches('\'').to_owned();
        if let Some(proxy) = current_proxy.as_mut() {
            match key.as_str() {
                "type" => proxy.kind = value,
                "localip" => proxy.local_ip = value,
                "localport" => proxy.local_port = value.parse().unwrap_or(0),
                "remoteport" => proxy.remote_port = value.parse().unwrap_or(0),
                "subdomain" => proxy.subdomain = value,
                "secretkey" => proxy.secret_key = value,
                "useencryption" => proxy.use_encryption = value == "true",
                "usecompression" => proxy.use_compression = value == "true",
                _ => {}
            }
            continue;
        }
        match key.as_str() {
            "serveraddr" => client.settings.server_addr = value.clone(),
            "serverport" => client.settings.server_port = value.parse().unwrap_or(0),
            "token" => {
                client.settings.token = value.clone();
                server.settings.token = value.clone();
            }
            "user" => client.settings.user = value.clone(),
            "protocol" => client.settings.protocol = value,
            "bindaddr" => server.settings.bind_addr = value.clone(),
            "bindport" => server.settings.bind_port = value.parse().unwrap_or(0),
            "kcpbindport" => server.settings.kcp_bind_port = value.parse().unwrap_or(0),
            "quicbindport" => server.settings.quic_bind_port = value.parse().unwrap_or(0),
            "vhosthttpport" => server.settings.vhost_http_port = value.parse().unwrap_or(0),
            "vhosthttpsport" => server.settings.vhost_https_port = value.parse().unwrap_or(0),
            "subdomainhost" => server.settings.subdomain_host = value.clone(),
            "allowports" => server.settings.allow_ports = value,
            "dashboardport" => server.settings.dashboard_port = value.parse().unwrap_or(0),
            "dashboarduser" => server.settings.dashboard_user = value,
            "dashboardpwd" => server.settings.dashboard_pwd = value,
            _ => {}
        }
    }
    if let Some(proxy) = current_proxy.take() {
        result.proxies.push(proxy);
    }
    if !seen_section && result.proxies.is_empty() {
        result
            .warnings
            .push("未找到 [proxy.xxx] 段落，按单个连接实例导入".into());
    }
    if role == "client" {
        client.name = if request.name.is_empty() {
            "frpc".into()
        } else {
            request.name.clone()
        };
        client.group = request.group.clone();
        client.enable = false;
        result.client = Some(client);
    } else {
        server.name = if request.name.is_empty() {
            "frps".into()
        } else {
            request.name.clone()
        };
        server.group = request.group.clone();
        server.enable = false;
        result.server = Some(server);
    }
    result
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

fn normalize_group_field(group: &mut String) {
    *group = group.trim().to_owned();
}

fn reorder<T: Clone>(items: &mut Vec<T>, key: fn(&T) -> &String, order: &[String]) {
    let old = items.clone();
    let mut ordered = Vec::with_capacity(old.len());
    for wanted in order {
        if let Some(item) = old.iter().find(|item| key(item) == wanted) {
            if !ordered.iter().any(|item: &T| key(item) == wanted) {
                ordered.push((*item).clone());
            }
        }
    }
    for item in &old {
        if !ordered.iter().any(|current| key(current) == key(item)) {
            ordered.push((*item).clone());
        }
    }
    *items = ordered;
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

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("gately-frp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn post(module: &Module, path: &str, body: Value) -> Response {
        let mut request = HttpRequest::new("POST", path);
        request.body = body.to_string().into_bytes();
        module.handle(&request).unwrap()
    }

    #[test]
    fn settings_and_validation_defaults() {
        assert_eq!(
            Settings::default(),
            Settings {
                frpc_path: String::new(),
                frps_path: String::new()
            }
        );
        let quic = QuicTuning {
            quic_keepalive_period: 40,
            quic_max_idle_timeout: 30,
            ..QuicTuning::default()
        };
        assert!(quic.validate().unwrap_err().contains("QUIC 保活"));
        let mut protocol = ClientSettings {
            protocol: "http".into(),
            ..ClientSettings::default()
        };
        assert!(protocol.validate_mut().unwrap_err().contains("传输协议"));
    }

    #[test]
    fn routes_match_go_contract() {
        let routes = Module::new().routes();
        assert_eq!(routes.len(), 47);
        for route in [
            Route::new("GET", "clients").scoped("frp:read"),
            Route::new("GET", "clients/{key}/secrets").scoped("frp:write"),
            Route::new("GET", "servers/{key}/status").scoped("frp:read"),
            Route::new("POST", "clients/{key}/restart").scoped("frp:write"),
            Route::new("POST", "import").scoped("frp:write"),
            Route::new("PUT", "proxies-group").scoped("frp:write"),
            Route::new("DELETE", "install/backups/{id}").scoped("frp:write"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {route:?}");
        }
    }

    #[test]
    fn client_server_proxy_crud() {
        let dir = temp_dir("crud");
        let module = init_module(&dir);
        let client = post(
            &module,
            "/api/frp/clients",
            json!({"name": "c", "enable": true, "serverAddr": "1.2.3.4", "serverPort": 7000, "token": "t"}),
        );
        assert_eq!(client.status, 200);
        let client_value: Value = serde_json::from_slice(&client.body).unwrap();
        assert_eq!(client_value["token"], SECRET_MASK);
        let client_key = client_value["key"].as_str().unwrap().to_owned();
        let server = post(
            &module,
            "/api/frp/servers",
            json!({"name": "s", "enable": true, "bindPort": 7000, "token": "st", "dashboardPwd": "dp"}),
        );
        let server_value: Value = serde_json::from_slice(&server.body).unwrap();
        assert_eq!(server_value["token"], SECRET_MASK);
        assert_eq!(server_value["dashboardPwd"], SECRET_MASK);
        let proxy = post(
            &module,
            "/api/frp/proxies",
            json!({"name": "p", "type": "tcp", "client": client_key, "localPort": 22, "remotePort": 2222, "secretKey": "sk"}),
        );
        let proxy_value: Value = serde_json::from_slice(&proxy.body).unwrap();
        assert_eq!(proxy_value["secretKey"], SECRET_MASK);
        let list: Value = serde_json::from_slice(
            &module
                .handle(&HttpRequest::new("GET", "/api/frp/proxies"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert!(dir.join("frp.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secrets_routes_return_plaintext() {
        let dir = temp_dir("secrets");
        let module = init_module(&dir);
        let client = post(
            &module,
            "/api/frp/clients",
            json!({"name": "c", "token": "t1"}),
        );
        let client_key = serde_json::from_slice::<Value>(&client.body).unwrap()["key"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut secrets = HttpRequest::new("GET", "/api/frp/clients/{key}/secrets");
        secrets.params.push(("key".into(), client_key));
        let value: Value = serde_json::from_slice(&module.handle(&secrets).unwrap().body).unwrap();
        assert_eq!(value["token"], "t1");
        let server = post(
            &module,
            "/api/frp/servers",
            json!({"name": "s", "bindPort": 7000, "token": "st1", "dashboardPwd": "dp1"}),
        );
        let server_key = serde_json::from_slice::<Value>(&server.body).unwrap()["key"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut secrets = HttpRequest::new("GET", "/api/frp/servers/{key}/secrets");
        secrets.params.push(("key".into(), server_key));
        let value: Value = serde_json::from_slice(&module.handle(&secrets).unwrap().body).unwrap();
        assert_eq!(value["token"], "st1");
        assert_eq!(value["dashboardPwd"], "dp1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn masked_update_keeps_secrets() {
        let dir = temp_dir("masked");
        let module = init_module(&dir);
        let created = post(
            &module,
            "/api/frp/servers",
            json!({"name": "s", "bindPort": 7000, "token": "t1", "dashboardPwd": "p1"}),
        );
        let key = serde_json::from_slice::<Value>(&created.body).unwrap()["key"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut update = HttpRequest::new("PUT", "/api/frp/servers/{key}");
        update.params.push(("key".into(), key.clone()));
        update.body = json!({"name": "renamed", "bindPort": 7000, "token": SECRET_MASK, "dashboardPwd": SECRET_MASK}).to_string().into_bytes();
        module.handle(&update).unwrap();
        let mut secrets = HttpRequest::new("GET", "/api/frp/servers/{key}/secrets");
        secrets.params.push(("key".into(), key));
        let value: Value = serde_json::from_slice(&module.handle(&secrets).unwrap().body).unwrap();
        assert_eq!(value["token"], "t1");
        assert_eq!(value["dashboardPwd"], "p1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_preview_and_apply() {
        let dir = temp_dir("import");
        let module = init_module(&dir);
        let preview = post(
            &module,
            "/api/frp/import",
            json!({
                "role": "client", "apply": false,
                "content": "serverAddr = 1.2.3.4\nserverPort = 7000\nauth.token = abc\n[[proxies]]\nname = web\ntype = tcp\nlocalPort = 80\nremotePort = 8080\n"
            }),
        );
        assert_eq!(preview.status, 200);
        let value: Value = serde_json::from_slice(&preview.body).unwrap();
        assert_eq!(value["applied"], false);
        assert_eq!(value["client"]["token"], SECRET_MASK);
        let apply = post(
            &module,
            "/api/frp/import",
            json!({
                "role": "client", "apply": true,
                "content": "serverAddr = 1.2.3.4\nserverPort = 7000\nauth.token = abc\n[[proxies]]\nname = web\ntype = tcp\nlocalPort = 80\nremotePort = 8080\n"
            }),
        );
        assert_eq!(apply.status, 200);
        let list: Value = serde_json::from_slice(
            &module
                .handle(&HttpRequest::new("GET", "/api/frp/clients"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_settings_and_reset() {
        let dir = temp_dir("status");
        let module = init_module(&dir);
        post(
            &module,
            "/api/frp/clients",
            json!({"name": "c", "enable": true}),
        );
        let status: Value = serde_json::from_slice(
            &module
                .handle(&HttpRequest::new("GET", "/api/frp/status"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(status["clients"].as_object().unwrap().len(), 1);
        let mut settings = HttpRequest::new("PUT", "/api/frp/settings");
        settings.body = json!({"frpcPath": "/usr/bin/frpc"})
            .to_string()
            .into_bytes();
        assert_eq!(module.handle(&settings).unwrap().status, 200);
        assert_eq!(
            module
                .handle(&HttpRequest::new("POST", "/api/frp/reset"))
                .unwrap()
                .status,
            200
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_sourcer_and_summarizer() {
        let dir = temp_dir("summary");
        let module = init_module(&dir);
        post(
            &module,
            "/api/frp/clients",
            json!({"name": "c", "enable": true}),
        );
        assert_eq!(module.log_sources(), vec!["c".to_owned()]);
        assert_eq!(module.summary(), "客户端 0/1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn selfcheck_reports_duplicate_proxy_names() {
        let dir = temp_dir("selfcheck-dup");
        let module = init_module(&dir);
        {
            let mut state = Module::lock(&module.state);
            state.cfg.clients.push(Client {
                key: "c1".into(),
                name: "客户端1".into(),
                enable: true,
                ..Client::default()
            });
            for key in ["p1", "p2"] {
                state.cfg.proxies.push(Proxy {
                    key: key.into(),
                    name: "web".into(),
                    enable: true,
                    client: "c1".into(),
                    ..Proxy::default()
                });
            }
        }
        let results = SelfChecker::self_check(&module, &gately_module::CheckEnv::default());
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id(), "frp.duplicate");
        assert_eq!(results[0].status(), CHECK_WARN);
        assert_eq!(results[0].params().unwrap()["proxy"], "web");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn selfcheck_reports_ok_and_skips_disabled_instances() {
        let dir = temp_dir("selfcheck-ok");
        let module = init_module(&dir);
        {
            let mut state = Module::lock(&module.state);
            state.cfg.clients.push(Client {
                key: "c1".into(),
                name: "客户端1".into(),
                enable: true,
                ..Client::default()
            });
            state.cfg.proxies.push(Proxy {
                name: "web".into(),
                enable: true,
                client: "c1".into(),
                ..Proxy::default()
            });
        }
        let results = SelfChecker::self_check(&module, &gately_module::CheckEnv::default());
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].id(), "frp.ok");
        assert_eq!(results[0].status(), CHECK_OK);
        assert_eq!(results[0].params().unwrap()["count"], "1");
        {
            let mut state = Module::lock(&module.state);
            state.cfg.clients.clear();
            state.cfg.proxies.clear();
        }
        assert!(SelfChecker::self_check(&module, &gately_module::CheckEnv::default()).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
