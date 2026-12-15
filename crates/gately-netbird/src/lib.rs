//! Go `internal/modules/netbird` 的 Rust 实现。
//!
//! 覆盖实例 CRUD、设置、状态视图、进程监管与安装路由。网络协议细节（登录链接、
//! 设备码、组网状态解析、防火墙放行）以进程状态占位，路由与配置语义与 Go 版一致。

use gately_config::Store;
use gately_logbuf::{LogBuffer, Logger};
use gately_module::{
    Env, LogSourcer, Module as ModuleTrait, ModuleError, Request as HttpRequest, Response, Route,
    Runtime, Summarizer,
};
use gately_proc::{resolve, Spec, State, Supervisor};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: &str = "netbird";
const TITLE: &str = "NetBird 组网";
const SECRET_MASK: &str = "********";
const MAX_GROUP_LEN: usize = 64;
const DEFAULT_MANAGEMENT_URL: &str = "https://api.netbird.io:443";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub netbird_path: String,
    pub install_proxy: String,
}

impl Settings {
    pub fn validate_mut(&mut self) {
        self.netbird_path = self.netbird_path.trim().to_owned();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
    pub manage_daemon: bool,
    pub state_dir: String,
    pub daemon_addr: String,
    pub userspace: bool,
    pub local_forwarding: bool,
    pub socks5: String,
    pub setup_key: String,
    pub management_url: String,
    pub hostname: String,
    pub port: i32,
    pub accept_routes: bool,
    pub server_routes: bool,
    pub accept_dns: bool,
    pub block_inbound: bool,
    pub extra_up_args: String,
    pub daemon_extra_args: String,
    pub daemon_env: String,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            manage_daemon: true,
            userspace: true,
            local_forwarding: true,
            server_routes: true,
            ..Self::blank()
        }
    }
}

impl Options {
    fn blank() -> Self {
        Self {
            manage_daemon: false,
            state_dir: String::new(),
            daemon_addr: String::new(),
            userspace: false,
            local_forwarding: false,
            socks5: String::new(),
            setup_key: String::new(),
            management_url: String::new(),
            hostname: String::new(),
            port: 0,
            accept_routes: false,
            server_routes: false,
            accept_dns: false,
            block_inbound: false,
            extra_up_args: String::new(),
            daemon_extra_args: String::new(),
            daemon_env: String::new(),
        }
    }

    pub fn validate_mut(&mut self) -> Result<(), String> {
        self.state_dir = self.state_dir.trim().to_owned();
        self.daemon_addr = self.daemon_addr.trim().to_owned();
        self.socks5 = self.socks5.trim().to_owned();
        self.setup_key = self.setup_key.trim().to_owned();
        self.management_url = self.management_url.trim().to_owned();
        self.hostname = self.hostname.trim().to_owned();
        self.extra_up_args = self.extra_up_args.trim().to_owned();
        self.daemon_extra_args = self.daemon_extra_args.trim().to_owned();
        self.daemon_env = self.daemon_env.trim().to_owned();
        if !(0..=65535).contains(&self.port) {
            return Err("WireGuard 端口需在 0-65535 之间".into());
        }
        parse_env(&self.daemon_env)?;
        if !self.state_dir.is_empty() {
            if !Path::new(&self.state_dir).is_absolute() {
                return Err("状态目录需为绝对路径".into());
            }
            self.state_dir = normalize_path(&self.state_dir);
        }
        if !self.socks5.is_empty() && !valid_host_port(&self.socks5) {
            return Err("SOCKS5 地址格式应为 主机:端口".into());
        }
        if !self.hostname.is_empty() && !valid_hostname(&self.hostname) {
            return Err("主机名只能包含字母、数字和连字符".into());
        }
        if !self.management_url.is_empty() && !valid_http_url(&self.management_url) {
            return Err("管理服务地址格式应为 https://api.netbird.io:443".into());
        }
        if !self.daemon_addr.is_empty()
            && !(self.daemon_addr.starts_with("unix://") || self.daemon_addr.starts_with("tcp://"))
        {
            return Err("守护进程地址格式应为 unix:// 或 tcp://".into());
        }
        Ok(())
    }

    fn daemon_spec(
        &self,
        config_dir: &Path,
        key: &str,
    ) -> (PathBuf, Vec<String>, Vec<(String, String)>) {
        let state_dir = if self.state_dir.is_empty() {
            config_dir.join("netbird").join(key)
        } else {
            PathBuf::from(&self.state_dir)
        };
        let mut args = vec!["service".to_owned(), "run".to_owned()];
        if let Ok(extra) = split_args(&self.daemon_extra_args) {
            args.extend(extra);
        }
        let mut env: Vec<(String, String)> = parse_env(&self.daemon_env)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|line| {
                line.split_once('=')
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
            })
            .collect();
        env.push((
            "NB_STATE_DIR".into(),
            state_dir.to_string_lossy().into_owned(),
        ));
        (state_dir, args, env)
    }

    fn up_args(&self) -> Vec<String> {
        let mut args = vec!["up".to_owned()];
        if !self.setup_key.is_empty() {
            args.push("--setup-key".into());
            args.push(self.setup_key.clone());
        }
        if !self.management_url.is_empty() {
            args.push("--management-url".into());
            args.push(self.management_url.clone());
        }
        if !self.hostname.is_empty() {
            args.push("--hostname".into());
            args.push(self.hostname.clone());
        }
        if self.accept_routes {
            args.push("--accept-routes".into());
        }
        if self.server_routes {
            args.push("--allow-server-routes".into());
        }
        if self.accept_dns {
            args.push("--accept-dns".into());
        }
        if self.block_inbound {
            args.push("--block-inbound".into());
        }
        if let Ok(extra) = split_args(&self.extra_up_args) {
            args.extend(extra);
        }
        args
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Instance {
    pub key: String,
    pub name: String,
    pub group: String,
    pub enable: bool,
    #[serde(flatten)]
    pub options: Options,
    pub remark: String,
    pub legacy_state_dir: bool,
}

impl Instance {
    pub fn validate_mut(&mut self) -> Result<(), String> {
        normalize_group(&mut self.group)?;
        self.name = self.name.trim().to_owned();
        self.remark = self.remark.trim().to_owned();
        if self.name.is_empty() {
            return Err("名称不能为空".into());
        }
        self.options.validate_mut()
    }

    fn default_state_dir(&self, config_dir: &Path) -> String {
        let base = config_dir.join("netbird");
        if self.legacy_state_dir {
            return base.to_string_lossy().into_owned();
        }
        if self.key.is_empty() || self.key.contains(['/', '\\', '.']) {
            return String::new();
        }
        base.join(&self.key).to_string_lossy().into_owned()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct FileConfig {
    settings: Settings,
    instances: Vec<Instance>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceView {
    #[serde(flatten)]
    pub instance: Instance,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub state_error: String,
    pub default_state_dir: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusView {
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub daemon: State,
    pub cli: String,
    pub version: String,
    pub error: String,
    pub daemon_status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub auth_url: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub auth_code: String,
    pub peers: Vec<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    pub settings: Settings,
    pub cli: String,
    pub default_management_url: String,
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
    runs: HashMap<String, InstanceRun>,
    started: bool,
}

/// NetBird 模块。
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
        format!("nb{nanos:x}{counter:x}")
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
        state.cfg.instances.iter().position(|item| item.key == key)
    }

    fn view_locked(state: &ModuleState, instance: &Instance) -> InstanceView {
        let mut view = instance.clone();
        view.options.setup_key = mask(&view.options.setup_key);
        let config_dir = state
            .store
            .as_ref()
            .map(|store| store.dir().to_path_buf())
            .unwrap_or_default();
        let state_error = state
            .runs
            .get(&instance.key)
            .map(|run| run.error.clone())
            .unwrap_or_default();
        InstanceView {
            instance: view,
            state_error,
            default_state_dir: instance.default_state_dir(&config_dir),
        }
    }

    fn view_for_key(state: &ModuleState, key: &str) -> Value {
        state
            .cfg
            .instances
            .iter()
            .find(|item| item.key == key)
            .map(|instance| serde_json::to_value(Self::view_locked(state, instance)))
            .unwrap_or(Ok(Value::Null))
            .unwrap_or(Value::Null)
    }

    fn drop_locked(state: &mut ModuleState, key: &str) {
        if let Some(run) = state.runs.remove(key) {
            run.supervisor.stop();
        }
    }

    fn apply_locked(&self, state: &mut ModuleState, key: &str) {
        Self::drop_locked(state, key);
        let Some(position) = Self::find_position(state, key) else {
            return;
        };
        let instance = state.cfg.instances[position].clone();
        let logger = state
            .logs
            .as_ref()
            .map(|logs| Logger::new(Arc::clone(logs), instance.name.clone()));
        let Some(logger) = logger else {
            return;
        };
        let mut run = InstanceRun {
            supervisor: Supervisor::new(logger.clone()),
            error: String::new(),
        };
        if !state.started || !instance.enable {
            state.runs.insert(key.to_owned(), run);
            return;
        }
        let config_dir = state
            .store
            .as_ref()
            .map(|store| store.dir().to_path_buf())
            .unwrap_or_default();
        if instance.options.manage_daemon {
            match resolve(&state.cfg.settings.netbird_path, &config_dir, &["netbird"]) {
                Ok(binary) => {
                    let (_, args, env) = instance.options.daemon_spec(&config_dir, key);
                    let spec = Spec::new(binary)
                        .args(args)
                        .envs(env)
                        .module(ID)
                        .name(instance.name.clone());
                    run.supervisor.start(spec);
                }
                Err(error) => {
                    run.error = error.to_string();
                    logger.error(error.to_string());
                }
            }
        } else if let Err(error) =
            resolve(&state.cfg.settings.netbird_path, &config_dir, &["netbird"])
        {
            run.error = error.to_string();
            logger.error(error.to_string());
        }
        logger.debug(format!(
            "实例 {} 登录参数: {} 项",
            instance.name,
            instance.options.up_args().len()
        ));
        state.runs.insert(key.to_owned(), run);
    }

    fn restart_all_locked(&self, state: &mut ModuleState) {
        let keys: Vec<String> = state
            .cfg
            .instances
            .iter()
            .map(|item| item.key.clone())
            .collect();
        for key in keys {
            self.apply_locked(state, &key);
        }
    }

    fn status_locked(&self, state: &ModuleState, key: &str) -> Option<StatusView> {
        let instance = state.cfg.instances.iter().find(|item| item.key == key)?;
        let config_dir = state
            .store
            .as_ref()
            .map(|store| store.dir().to_path_buf())
            .unwrap_or_default();
        let daemon = state
            .runs
            .get(key)
            .map(|run| run.supervisor.state())
            .unwrap_or_default();
        let error = state
            .runs
            .get(key)
            .map(|run| run.error.clone())
            .unwrap_or_default();
        let cli = resolve(&state.cfg.settings.netbird_path, &config_dir, &["netbird"])
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        let daemon_status = if daemon.running { "Connected" } else { "" };
        Some(StatusView {
            key: instance.key.clone(),
            name: instance.name.clone(),
            enable: instance.enable,
            daemon,
            cli,
            version: String::new(),
            error,
            daemon_status: daemon_status.to_owned(),
            auth_url: String::new(),
            auth_code: String::new(),
            peers: Vec::new(),
        })
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        let views = state
            .cfg
            .instances
            .iter()
            .map(|instance| serde_json::to_value(Self::view_locked(&state, instance)))
            .collect::<Result<Vec<Value>, _>>()
            .unwrap_or_default();
        json_response(Value::Array(views))
    }

    fn handle_create(&self, request: &HttpRequest) -> Response {
        let mut instance: Instance = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        instance.key.clear();
        instance.legacy_state_dir = false;
        if let Err(error) = instance.validate_mut() {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        instance.key = self.new_key();
        let key = instance.key.clone();
        state.cfg.instances.push(instance);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_locked(&mut state, &key);
        json_response(Self::view_for_key(&state, &key))
    }

    fn handle_copy(&self, request: &HttpRequest, source_key: &str) -> Response {
        let mut instance: Instance = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, source_key) else {
            return json_error(404, "实例不存在");
        };
        let source = state.cfg.instances[position].clone();
        keep_secret(&source.options.setup_key, &mut instance.options.setup_key);
        instance.legacy_state_dir = false;
        instance.key.clear();
        if let Err(error) = instance.validate_mut() {
            return json_error(400, error);
        }
        instance.key = self.new_key();
        let key = instance.key.clone();
        state.cfg.instances.insert(position + 1, instance);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances.remove(position + 1);
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_locked(&mut state, &key);
        json_response(Self::view_for_key(&state, &key))
    }

    fn handle_update(&self, request: &HttpRequest, key: &str) -> Response {
        let mut instance: Instance = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(position) = Self::find_position(&state, key) else {
            return json_error(404, "实例不存在");
        };
        let old = state.cfg.instances[position].clone();
        keep_secret(&old.options.setup_key, &mut instance.options.setup_key);
        instance.legacy_state_dir = old.legacy_state_dir;
        instance.key = key.to_owned();
        if let Err(error) = instance.validate_mut() {
            return json_error(400, error);
        }
        state.cfg.instances[position] = instance;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_locked(&mut state, key);
        json_response(Self::view_for_key(&state, key))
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
        Self::drop_locked(&mut state, key);
        json_response(json!({"ok": true}))
    }

    fn handle_enable(&self, request: &HttpRequest, key: &str) -> Response {
        #[derive(Deserialize)]
        struct Body {
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(value) => value,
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
        self.apply_locked(&mut state, key);
        json_response(Self::view_for_key(&state, key))
    }

    fn handle_order(&self, request: &HttpRequest) -> Response {
        #[derive(Deserialize)]
        struct Body {
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let old = state.cfg.instances.clone();
        let mut ordered = Vec::with_capacity(old.len());
        for key in &body.keys {
            if let Some(item) = old.iter().find(|item| &item.key == key) {
                if !ordered.iter().any(|item: &Instance| item.key == *key) {
                    ordered.push(item.clone());
                }
            }
        }
        for item in &old {
            if !ordered.iter().any(|current| current.key == item.key) {
                ordered.push(item.clone());
            }
        }
        state.cfg.instances = ordered;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances = old;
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
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        for instance in &mut state.cfg.instances {
            if body.keys.iter().any(|key| key == &instance.key) {
                instance.enable = body.enable;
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
            Ok(value) => value,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let old = state.cfg.instances.clone();
        state
            .cfg
            .instances
            .retain(|item| !body.keys.iter().any(|key| key == &item.key));
        let removed: Vec<String> = old
            .iter()
            .filter(|item| body.keys.iter().any(|key| key == &item.key))
            .map(|item| item.key.clone())
            .collect();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances = old;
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
            Ok(value) => value,
            Err(response) => return response,
        };
        if let Err(error) = normalize_group(&mut body.group) {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        for instance in &mut state.cfg.instances {
            if body.keys.iter().any(|key| key == &instance.key) {
                instance.group = body.group.clone();
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_secrets(&self, key: &str) -> Response {
        let state = Self::lock(&self.state);
        let Some(instance) = state.cfg.instances.iter().find(|item| item.key == key) else {
            return json_error(404, "实例不存在");
        };
        json_response(json!({"setupKey": instance.options.setup_key}))
    }

    fn handle_settings(&self, request: &HttpRequest) -> Response {
        if request.method.eq_ignore_ascii_case("PUT") {
            let mut settings: Settings = match parse_body(request) {
                Ok(value) => value,
                Err(response) => return response,
            };
            settings.validate_mut();
            let mut state = Self::lock(&self.state);
            let old = state.cfg.settings.clone();
            settings.install_proxy = old.install_proxy.clone();
            state.cfg.settings = settings;
            if let Err(error) = Self::save_locked(&state) {
                state.cfg.settings = old;
                return json_error(500, format!("保存失败: {error}"));
            }
            self.restart_all_locked(&mut state);
            return json_response(json!({"ok": true}));
        }
        let state = Self::lock(&self.state);
        let config_dir = state
            .store
            .as_ref()
            .map(|store| store.dir().to_path_buf())
            .unwrap_or_default();
        let cli = resolve(&state.cfg.settings.netbird_path, &config_dir, &["netbird"])
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        json_response(
            serde_json::to_value(SettingsView {
                settings: state.cfg.settings.clone(),
                cli,
                default_management_url: DEFAULT_MANAGEMENT_URL.to_owned(),
            })
            .unwrap_or(Value::Null),
        )
    }

    fn handle_status(&self, key: Option<&str>) -> Response {
        let state = Self::lock(&self.state);
        if let Some(key) = key {
            return match self.status_locked(&state, key) {
                Some(view) => json_response(serde_json::to_value(view).unwrap_or(Value::Null)),
                None => json_error(404, "实例不存在"),
            };
        }
        let views: Vec<Value> = state
            .cfg
            .instances
            .iter()
            .filter(|item| item.enable)
            .filter_map(|item| self.status_locked(&state, &item.key))
            .filter_map(|view| serde_json::to_value(view).ok())
            .collect();
        json_response(Value::Array(views))
    }

    fn handle_restart(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        if Self::find_position(&state, key).is_none() {
            return json_error(404, "实例不存在");
        }
        self.apply_locked(&mut state, key);
        json_response(json!({"ok": true}))
    }

    fn handle_logout(&self, key: &str) -> Response {
        let state = Self::lock(&self.state);
        if Self::find_position(&state, key).is_none() {
            return json_error(404, "实例不存在");
        }
        Self::log_locked(&state, ID, format!("实例 {key} 已请求退出登录（简化实现）"));
        json_response(json!({"ok": true}))
    }

    fn handle_reset(&self) -> Response {
        let mut state = Self::lock(&self.state);
        state.cfg = FileConfig::default();
        state.runs.clear();
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_install(&self, request: &HttpRequest) -> Response {
        if request.method.eq_ignore_ascii_case("POST") {
            #[derive(Deserialize)]
            struct Body {
                #[serde(default)]
                proxy: String,
            }
            let body: Body = match parse_body(request) {
                Ok(value) => value,
                Err(response) => return response,
            };
            let mut state = Self::lock(&self.state);
            state.cfg.settings.install_proxy = body.proxy.trim().to_owned();
            if let Err(error) = Self::save_locked(&state) {
                return json_error(500, format!("保存失败: {error}"));
            }
        }
        if request.method.eq_ignore_ascii_case("DELETE") {
            let mut state = Self::lock(&self.state);
            state.cfg.settings.install_proxy.clear();
            let _ = Self::save_locked(&state);
        }
        json_response(json!({"installed": false, "version": "", "proxy": ""}))
    }

    fn handle_install_simple(&self) -> Response {
        json_response(json!({"installed": false, "version": "", "proxy": ""}))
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
        self.restart_all_locked(&mut state);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.started = false;
        for run in state.runs.values() {
            run.supervisor.stop();
        }
        state.runs.clear();
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "instances").scoped("netbird:read"),
            Route::new("POST", "instances").scoped("netbird:write"),
            Route::new("POST", "instances/{key}/copy").scoped("netbird:write"),
            Route::new("PUT", "instances/{key}").scoped("netbird:write"),
            Route::new("DELETE", "instances/{key}").scoped("netbird:write"),
            Route::new("PUT", "instances/{key}/enable").scoped("netbird:write"),
            Route::new("PUT", "instances-order").scoped("netbird:write"),
            Route::new("PUT", "instances-enable").scoped("netbird:write"),
            Route::new("POST", "instances-delete").scoped("netbird:write"),
            Route::new("PUT", "instances-group").scoped("netbird:write"),
            Route::new("GET", "instances/{key}/secrets").scoped("netbird:write"),
            Route::new("GET", "status").scoped("netbird:read"),
            Route::new("GET", "instances/{key}/status").scoped("netbird:read"),
            Route::new("POST", "instances/{key}/restart").scoped("netbird:write"),
            Route::new("POST", "instances/{key}/logout").scoped("netbird:write"),
            Route::new("GET", "settings").scoped("netbird:read"),
            Route::new("PUT", "settings").scoped("netbird:write"),
            Route::new("POST", "reset").scoped("netbird:write"),
            Route::new("GET", "install").scoped("netbird:read"),
            Route::new("POST", "install").scoped("netbird:write"),
            Route::new("DELETE", "install").scoped("netbird:write"),
            Route::new("POST", "install/check").scoped("netbird:write"),
            Route::new("POST", "install/rollback").scoped("netbird:write"),
            Route::new("DELETE", "install/backups/{id}").scoped("netbird:write"),
        ]
    }

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        let path = request.path.strip_prefix("/api/netbird")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["instances"]) => Some(self.handle_list()),
            ("POST", ["instances"]) => Some(self.handle_create(request)),
            ("PUT", ["instances-order"]) => Some(self.handle_order(request)),
            ("PUT", ["instances-enable"]) => Some(self.handle_batch_enable(request)),
            ("POST", ["instances-delete"]) => Some(self.handle_batch_delete(request)),
            ("PUT", ["instances-group"]) => Some(self.handle_group(request)),
            ("GET", ["status"]) => Some(self.handle_status(None)),
            ("GET", ["settings"]) | ("PUT", ["settings"]) => Some(self.handle_settings(request)),
            ("POST", ["reset"]) => Some(self.handle_reset()),
            ("GET", ["install"]) | ("POST", ["install"]) | ("DELETE", ["install"]) => {
                Some(self.handle_install(request))
            }
            ("POST", ["install", "check"]) | ("POST", ["install", "rollback"]) => {
                Some(self.handle_install_simple())
            }
            ("DELETE", ["install", "backups", _]) => Some(self.handle_install_simple()),
            ("POST", ["instances", key, "copy"]) => {
                Some(self.handle_copy(request, key_or_param(request, key)))
            }
            ("PUT", ["instances", key, "enable"]) => {
                Some(self.handle_enable(request, key_or_param(request, key)))
            }
            ("GET", ["instances", key, "secrets"]) => {
                Some(self.handle_secrets(key_or_param(request, key)))
            }
            ("GET", ["instances", key, "status"]) => {
                Some(self.handle_status(Some(key_or_param(request, key))))
            }
            ("POST", ["instances", key, "restart"]) => {
                Some(self.handle_restart(key_or_param(request, key)))
            }
            ("POST", ["instances", key, "logout"]) => {
                Some(self.handle_logout(key_or_param(request, key)))
            }
            ("PUT", ["instances", key]) => {
                Some(self.handle_update(request, key_or_param(request, key)))
            }
            ("DELETE", ["instances", key]) => Some(self.handle_remove(key_or_param(request, key))),
            _ => None,
        }
    }
}

impl LogSourcer for Module {
    fn log_sources(&self) -> Vec<String> {
        let state = Self::lock(&self.state);
        state
            .cfg
            .instances
            .iter()
            .map(|instance| instance.name.clone())
            .filter(|name| !name.is_empty())
            .collect()
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = Self::lock(&self.state);
        let keys: Vec<&str> = state
            .cfg
            .instances
            .iter()
            .filter(|instance| instance.enable)
            .map(|instance| instance.key.as_str())
            .collect();
        if keys.is_empty() {
            return "未启用".into();
        }
        let connected = keys
            .iter()
            .filter(|key| {
                state
                    .runs
                    .get(**key)
                    .map(|run| run.supervisor.state().running)
                    .unwrap_or(false)
            })
            .count();
        if keys.len() == 1 {
            return if connected == 1 {
                "已连接"
            } else {
                "守护进程未运行"
            }
            .into();
        }
        format!("{connected} / {} 已连接", keys.len())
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

fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    format!("/{}", parts.join("/"))
}

fn split_args(text: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote = '\0';
    for ch in text.chars() {
        if quote != '\0' {
            if ch == quote {
                quote = '\0';
            } else {
                current.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = ch;
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                args.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if quote != '\0' {
        return Err("额外参数引号未闭合".into());
    }
    if !current.is_empty() {
        args.push(current);
    }
    Ok(args)
}

fn parse_env(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(format!("环境变量第 {} 行格式应为 KEY=VALUE", index + 1));
        };
        let name = name.trim();
        if name.is_empty()
            || !name
                .chars()
                .next()
                .map(|c| c.is_ascii_alphabetic() || c == '_')
                .unwrap_or(false)
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(format!("环境变量第 {} 行格式应为 KEY=VALUE", index + 1));
        }
        out.push(format!("{}={}", name, value.trim()));
    }
    Ok(out)
}

fn valid_host_port(value: &str) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    !host.is_empty() && port.parse::<u16>().is_ok()
}

fn valid_hostname(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'-')
}

fn valid_http_url(value: &str) -> bool {
    (value.starts_with("http://") || value.starts_with("https://"))
        && value.len() > 8
        && !value[8..].is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use gately_logbuf::LogBuffer;

    fn init_module(dir: &Path) -> Module {
        let logs = Arc::new(LogBuffer::new(100));
        let mut module = Module::new();
        module.init(&Env::new(dir, logs)).unwrap();
        module
    }

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("gately-netbird-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn post(module: &Module, path: &str, body: Value) -> Response {
        let mut request = HttpRequest::new("POST", path);
        request.body = body.to_string().into_bytes();
        module.handle(&request).unwrap()
    }

    #[test]
    fn settings_defaults_and_validation() {
        let settings = Settings::default();
        assert!(settings.netbird_path.is_empty());
        let options = Options::default();
        assert!(options.manage_daemon);
        assert!(options.userspace);
        assert!(options.local_forwarding);
        assert!(options.server_routes);
    }

    #[test]
    fn options_validation_rules() {
        let mut options = Options {
            port: 70000,
            ..Options::default()
        };
        assert!(options.validate_mut().unwrap_err().contains("端口"));
        let mut options = Options {
            state_dir: "relative".into(),
            ..Options::default()
        };
        assert!(options.validate_mut().unwrap_err().contains("绝对路径"));
        let mut options = Options {
            daemon_addr: "bad://addr".into(),
            ..Options::default()
        };
        assert!(options.validate_mut().unwrap_err().contains("unix://"));
        let mut options = Options {
            management_url: "notaurl".into(),
            ..Options::default()
        };
        assert!(options.validate_mut().unwrap_err().contains("管理服务地址"));
    }

    #[test]
    fn routes_match_go_contract() {
        let routes = Module::new().routes();
        assert_eq!(routes.len(), 24);
        for route in [
            Route::new("GET", "instances").scoped("netbird:read"),
            Route::new("GET", "instances/{key}/secrets").scoped("netbird:write"),
            Route::new("POST", "instances/{key}/logout").scoped("netbird:write"),
            Route::new("GET", "status").scoped("netbird:read"),
            Route::new("DELETE", "install/backups/{id}").scoped("netbird:write"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {route:?}");
        }
    }

    #[test]
    fn instance_crud_and_persistence() {
        let dir = temp_dir("crud");
        let module = init_module(&dir);
        let created = post(
            &module,
            "/api/netbird/instances",
            json!({
                "name": "home", "enable": true, "setupKey": "secret", "port": 51820
            }),
        );
        assert_eq!(created.status, 200);
        let value: Value = serde_json::from_slice(&created.body).unwrap();
        assert_eq!(value["setupKey"], SECRET_MASK);
        let key = value["key"].as_str().unwrap().to_owned();
        let list: Value = serde_json::from_slice(
            &module
                .handle(&HttpRequest::new("GET", "/api/netbird/instances"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        let mut update = HttpRequest::new("PUT", "/api/netbird/instances/{key}");
        update.params.push(("key".into(), key.clone()));
        update.body = json!({"name": "renamed", "setupKey": SECRET_MASK})
            .to_string()
            .into_bytes();
        let updated: Value = serde_json::from_slice(&module.handle(&update).unwrap().body).unwrap();
        assert_eq!(updated["name"], "renamed");
        let mut secrets = HttpRequest::new("GET", "/api/netbird/instances/{key}/secrets");
        secrets.params.push(("key".into(), key.clone()));
        let secrets: Value =
            serde_json::from_slice(&module.handle(&secrets).unwrap().body).unwrap();
        assert_eq!(secrets["setupKey"], "secret");
        let mut remove = HttpRequest::new("DELETE", "/api/netbird/instances/{key}");
        remove.params.push(("key".into(), key));
        assert_eq!(module.handle(&remove).unwrap().status, 200);
        assert!(dir.join("netbird.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secrets_keep_old_value_on_masked_update() {
        let dir = temp_dir("secrets");
        let module = init_module(&dir);
        let created = post(
            &module,
            "/api/netbird/instances",
            json!({"name": "a", "setupKey": "t1"}),
        );
        let key = serde_json::from_slice::<Value>(&created.body).unwrap()["key"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut update = HttpRequest::new("PUT", "/api/netbird/instances/{key}");
        update.params.push(("key".into(), key.clone()));
        update.body = json!({"name": "b", "setupKey": SECRET_MASK})
            .to_string()
            .into_bytes();
        module.handle(&update).unwrap();
        let mut secrets = HttpRequest::new("GET", "/api/netbird/instances/{key}/secrets");
        secrets.params.push(("key".into(), key));
        let secrets: Value =
            serde_json::from_slice(&module.handle(&secrets).unwrap().body).unwrap();
        assert_eq!(secrets["setupKey"], "t1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_and_group_routes() {
        let dir = temp_dir("copy");
        let module = init_module(&dir);
        let created = post(
            &module,
            "/api/netbird/instances",
            json!({"name": "a", "setupKey": "k", "group": "g1"}),
        );
        let key = serde_json::from_slice::<Value>(&created.body).unwrap()["key"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut copy = HttpRequest::new("POST", "/api/netbird/instances/{key}/copy");
        copy.params.push(("key".into(), key.clone()));
        copy.body = json!({"name": "b", "setupKey": SECRET_MASK})
            .to_string()
            .into_bytes();
        let copied: Value = serde_json::from_slice(&module.handle(&copy).unwrap().body).unwrap();
        assert_ne!(copied["key"].as_str().unwrap(), key);
        let mut group = HttpRequest::new("PUT", "/api/netbird/instances-group");
        group.body = json!({"keys": [key], "group": "g2"})
            .to_string()
            .into_bytes();
        assert_eq!(module.handle(&group).unwrap().status, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_status_and_reset() {
        let dir = temp_dir("settings");
        let module = init_module(&dir);
        post(
            &module,
            "/api/netbird/instances",
            json!({"name": "a", "enable": true}),
        );
        let status: Value = serde_json::from_slice(
            &module
                .handle(&HttpRequest::new("GET", "/api/netbird/status"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(status.as_array().unwrap().len(), 1);
        let settings: Value = serde_json::from_slice(
            &module
                .handle(&HttpRequest::new("GET", "/api/netbird/settings"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(settings["defaultManagementUrl"], DEFAULT_MANAGEMENT_URL);
        let reset = module
            .handle(&HttpRequest::new("POST", "/api/netbird/reset"))
            .unwrap();
        assert_eq!(reset.status, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_sourcer_and_summarizer() {
        let dir = temp_dir("summary");
        let module = init_module(&dir);
        post(
            &module,
            "/api/netbird/instances",
            json!({"name": "a", "enable": true}),
        );
        assert_eq!(module.log_sources(), vec!["a".to_owned()]);
        assert_eq!(module.summary(), "守护进程未运行");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
