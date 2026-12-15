//! Go `internal/modules/easytier` 的 Rust 实现。
//!
//! 覆盖实例 CRUD、设置、状态视图、进程监管与安装路由。组网状态解析、自动防火墙
//! 与网卡管理以进程状态占位，路由与配置语义与 Go 版一致。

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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: &str = "easytier";
const TITLE: &str = "EasyTier 组网";
const SECRET_MASK: &str = "********";
const MAX_GROUP_LEN: usize = 64;
const MAX_SECRET_LEN: usize = 128;
const MAX_LINES: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub core_path: String,
    pub install_proxy: String,
}

impl Settings {
    pub fn validate_mut(&mut self) {
        self.core_path = self.core_path.trim().to_owned();
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
    pub network_name: String,
    pub network_secret: String,
    pub peers: String,
    pub listeners: String,
    pub dhcp: bool,
    pub ipv4: String,
    pub hostname: String,
    pub no_tun: bool,
    pub dev_name: String,
    pub auto_firewall: bool,
    pub proxy_networks: String,
    pub port_forwards: String,
    pub enable_exit_node: bool,
    pub exit_nodes: String,
    pub latency_first: bool,
    pub kcp_proxy: bool,
    pub quic_proxy: bool,
    pub extra_args: String,
    pub env: String,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            dhcp: true,
            auto_firewall: true,
            ..Self::blank()
        }
    }
}

impl Options {
    fn blank() -> Self {
        Self {
            network_name: String::new(),
            network_secret: String::new(),
            peers: String::new(),
            listeners: String::new(),
            dhcp: false,
            ipv4: String::new(),
            hostname: String::new(),
            no_tun: false,
            dev_name: String::new(),
            auto_firewall: false,
            proxy_networks: String::new(),
            port_forwards: String::new(),
            enable_exit_node: false,
            exit_nodes: String::new(),
            latency_first: false,
            kcp_proxy: false,
            quic_proxy: false,
            extra_args: String::new(),
            env: String::new(),
        }
    }

    pub fn validate_mut(&mut self) -> Result<(), String> {
        self.network_name = self.network_name.trim().to_owned();
        self.network_secret = self.network_secret.trim().to_owned();
        self.peers = trim_lines(&self.peers);
        self.listeners = trim_lines(&self.listeners);
        self.ipv4 = self.ipv4.trim().to_owned();
        self.hostname = self.hostname.trim().to_owned();
        self.dev_name = self.dev_name.trim().to_owned();
        self.proxy_networks = trim_lines(&self.proxy_networks);
        self.port_forwards = trim_lines(&self.port_forwards);
        self.exit_nodes = trim_lines(&self.exit_nodes);
        self.extra_args = self.extra_args.trim().to_owned();
        self.env = self.env.trim().to_owned();
        if self.network_name.is_empty() {
            return Err("组网名称不能为空".into());
        }
        if self.network_secret.chars().count() > MAX_SECRET_LEN {
            return Err(format!("网络密钥不能超过 {MAX_SECRET_LEN} 个字符"));
        }
        for (label, lines) in [
            ("节点地址", &self.peers),
            ("监听地址", &self.listeners),
            ("代理网段", &self.proxy_networks),
            ("端口转发", &self.port_forwards),
            ("出口节点", &self.exit_nodes),
            ("环境变量", &self.env),
        ] {
            if lines.lines().count() > MAX_LINES {
                return Err(format!("{label}不能超过 {MAX_LINES} 行"));
            }
        }
        if !self.ipv4.is_empty() && !valid_ipv4_cidr(&self.ipv4) {
            return Err("虚拟 IP 格式应为 10.126.126.2/24".into());
        }
        parse_env(&self.env)?;
        Ok(())
    }

    fn command(&self) -> Vec<String> {
        let mut args = Vec::new();
        if !self.network_name.is_empty() {
            args.push("--network-name".into());
            args.push(self.network_name.clone());
        }
        if !self.network_secret.is_empty() {
            args.push("--network-secret".into());
            args.push(self.network_secret.clone());
        }
        for peer in self.peers.lines().filter(|line| !line.is_empty()) {
            args.push("--peers".into());
            args.push(peer.to_owned());
        }
        for listener in self.listeners.lines().filter(|line| !line.is_empty()) {
            args.push("--listeners".into());
            args.push(listener.to_owned());
        }
        if self.dhcp {
            args.push("--dhcp".into());
        }
        if !self.ipv4.is_empty() {
            args.push("--ipv4".into());
            args.push(self.ipv4.clone());
        }
        if !self.hostname.is_empty() {
            args.push("--hostname".into());
            args.push(self.hostname.clone());
        }
        if self.no_tun {
            args.push("--no-tun".into());
        }
        if !self.dev_name.is_empty() {
            args.push("--dev-name".into());
            args.push(self.dev_name.clone());
        }
        for network in self.proxy_networks.lines().filter(|line| !line.is_empty()) {
            args.push("--proxy-networks".into());
            args.push(network.to_owned());
        }
        for rule in self.port_forwards.lines().filter(|line| !line.is_empty()) {
            args.push("--port-forward".into());
            args.push(rule.to_owned());
        }
        if self.enable_exit_node {
            args.push("--enable-exit-node".into());
        }
        for node in self.exit_nodes.lines().filter(|line| !line.is_empty()) {
            args.push("--exit-node".into());
            args.push(node.to_owned());
        }
        if self.latency_first {
            args.push("--latency-first".into());
        }
        if self.kcp_proxy {
            args.push("--kcp-proxy".into());
        }
        if self.quic_proxy {
            args.push("--quic-proxy".into());
        }
        if let Ok(extra) = split_args(&self.extra_args) {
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
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusView {
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub state: State,
    pub core: String,
    pub version: String,
    pub error: String,
    pub peers: Vec<Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    pub settings: Settings,
    pub core: String,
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

/// EasyTier 模块。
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
        format!("et{nanos:x}{counter:x}")
    }

    fn save_locked(state: &ModuleState) -> Result<(), String> {
        let Some(store) = &state.store else {
            return Ok(());
        };
        let mut bytes = serde_json::to_vec_pretty(&state.cfg).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|error| error.0)
    }

    fn find_position(state: &ModuleState, key: &str) -> Option<usize> {
        state.cfg.instances.iter().position(|item| item.key == key)
    }

    fn view_locked(state: &ModuleState, instance: &Instance) -> InstanceView {
        let mut view = instance.clone();
        view.options.network_secret = mask(&view.options.network_secret);
        let state_error = state
            .runs
            .get(&instance.key)
            .map(|run| run.error.clone())
            .unwrap_or_default();
        InstanceView {
            instance: view,
            state_error,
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
        match resolve(
            &state.cfg.settings.core_path,
            &config_dir,
            &["easytier-core"],
        ) {
            Ok(binary) => {
                let env: Vec<(String, String)> = parse_env(&instance.options.env)
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|line| {
                        line.split_once('=')
                            .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    })
                    .collect();
                let spec = Spec::new(binary)
                    .args(instance.options.command())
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
        let core_state = state
            .runs
            .get(key)
            .map(|run| run.supervisor.state())
            .unwrap_or_default();
        let error = state
            .runs
            .get(key)
            .map(|run| run.error.clone())
            .unwrap_or_default();
        let core = resolve(
            &state.cfg.settings.core_path,
            &config_dir,
            &["easytier-core"],
        )
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
        Some(StatusView {
            key: instance.key.clone(),
            name: instance.name.clone(),
            enable: instance.enable,
            state: core_state,
            core,
            version: String::new(),
            error,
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
        keep_secret(
            &source.options.network_secret,
            &mut instance.options.network_secret,
        );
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
        keep_secret(
            &old.options.network_secret,
            &mut instance.options.network_secret,
        );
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
        json_response(json!({"networkSecret": instance.options.network_secret}))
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
        let core = resolve(
            &state.cfg.settings.core_path,
            &config_dir,
            &["easytier-core"],
        )
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
        json_response(
            serde_json::to_value(SettingsView {
                settings: state.cfg.settings.clone(),
                core,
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
            Route::new("GET", "instances").scoped("easytier:read"),
            Route::new("POST", "instances").scoped("easytier:write"),
            Route::new("POST", "instances/{key}/copy").scoped("easytier:write"),
            Route::new("PUT", "instances/{key}").scoped("easytier:write"),
            Route::new("DELETE", "instances/{key}").scoped("easytier:write"),
            Route::new("PUT", "instances/{key}/enable").scoped("easytier:write"),
            Route::new("PUT", "instances-order").scoped("easytier:write"),
            Route::new("PUT", "instances-enable").scoped("easytier:write"),
            Route::new("POST", "instances-delete").scoped("easytier:write"),
            Route::new("PUT", "instances-group").scoped("easytier:write"),
            Route::new("GET", "instances/{key}/secrets").scoped("easytier:write"),
            Route::new("GET", "status").scoped("easytier:read"),
            Route::new("GET", "instances/{key}/status").scoped("easytier:read"),
            Route::new("POST", "instances/{key}/restart").scoped("easytier:write"),
            Route::new("GET", "settings").scoped("easytier:read"),
            Route::new("PUT", "settings").scoped("easytier:write"),
            Route::new("POST", "reset").scoped("easytier:write"),
            Route::new("GET", "install").scoped("easytier:read"),
            Route::new("POST", "install").scoped("easytier:write"),
            Route::new("DELETE", "install").scoped("easytier:write"),
            Route::new("POST", "install/check").scoped("easytier:write"),
            Route::new("POST", "install/rollback").scoped("easytier:write"),
            Route::new("DELETE", "install/backups/{id}").scoped("easytier:write"),
        ]
    }

    fn handle(&self, request: &HttpRequest) -> Option<Response> {
        let path = request.path.strip_prefix("/api/easytier")?;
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
        let running = keys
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
            return if running == 1 {
                "运行中"
            } else {
                "未运行"
            }
            .into();
        }
        format!("{running} / {}", keys.len())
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

fn trim_lines(text: &str) -> String {
    text.lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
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

fn valid_ipv4_cidr(value: &str) -> bool {
    let Some((addr, prefix)) = value.split_once('/') else {
        return false;
    };
    addr.parse::<std::net::Ipv4Addr>().is_ok()
        && prefix.parse::<u8>().map(|p| p <= 32).unwrap_or(false)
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
        let dir =
            std::env::temp_dir().join(format!("gately-easytier-{name}-{}", std::process::id()));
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
        assert!(settings.core_path.is_empty());
        let options = Options::default();
        assert!(options.dhcp);
        assert!(options.auto_firewall);
        assert!(!options.no_tun);
    }

    #[test]
    fn options_validation_rules() {
        let mut options = Options {
            network_name: String::new(),
            ..Options::default()
        };
        assert!(options.validate_mut().unwrap_err().contains("组网名称"));
        let mut options = Options {
            network_name: "n".into(),
            ipv4: "bad".into(),
            ..Options::default()
        };
        assert!(options.validate_mut().unwrap_err().contains("虚拟 IP"));
        let mut options = Options {
            network_name: "n".into(),
            network_secret: "x".repeat(MAX_SECRET_LEN + 1),
            ..Options::default()
        };
        assert!(options.validate_mut().unwrap_err().contains("网络密钥"));
    }

    #[test]
    fn routes_match_go_contract() {
        let routes = Module::new().routes();
        assert_eq!(routes.len(), 23);
        for route in [
            Route::new("GET", "instances").scoped("easytier:read"),
            Route::new("GET", "instances/{key}/secrets").scoped("easytier:write"),
            Route::new("POST", "instances/{key}/restart").scoped("easytier:write"),
            Route::new("POST", "reset").scoped("easytier:write"),
            Route::new("DELETE", "install/backups/{id}").scoped("easytier:write"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {route:?}");
        }
        assert!(!routes.iter().any(|route| route.path.contains("logout")));
    }

    #[test]
    fn instance_crud_and_persistence() {
        let dir = temp_dir("crud");
        let module = init_module(&dir);
        let created = post(
            &module,
            "/api/easytier/instances",
            json!({
                "name": "home", "enable": true, "networkName": "net", "networkSecret": "secret"
            }),
        );
        assert_eq!(created.status, 200);
        let value: Value = serde_json::from_slice(&created.body).unwrap();
        assert_eq!(value["networkSecret"], SECRET_MASK);
        let key = value["key"].as_str().unwrap().to_owned();
        let list: Value = serde_json::from_slice(
            &module
                .handle(&HttpRequest::new("GET", "/api/easytier/instances"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        let mut update = HttpRequest::new("PUT", "/api/easytier/instances/{key}");
        update.params.push(("key".into(), key.clone()));
        update.body =
            json!({"name": "renamed", "networkName": "net", "networkSecret": SECRET_MASK})
                .to_string()
                .into_bytes();
        let updated: Value = serde_json::from_slice(&module.handle(&update).unwrap().body).unwrap();
        assert_eq!(updated["name"], "renamed");
        let mut secrets = HttpRequest::new("GET", "/api/easytier/instances/{key}/secrets");
        secrets.params.push(("key".into(), key.clone()));
        let secrets: Value =
            serde_json::from_slice(&module.handle(&secrets).unwrap().body).unwrap();
        assert_eq!(secrets["networkSecret"], "secret");
        let mut remove = HttpRequest::new("DELETE", "/api/easytier/instances/{key}");
        remove.params.push(("key".into(), key));
        assert_eq!(module.handle(&remove).unwrap().status, 200);
        assert!(dir.join("easytier.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secrets_keep_old_value_on_masked_update() {
        let dir = temp_dir("secrets");
        let module = init_module(&dir);
        let created = post(
            &module,
            "/api/easytier/instances",
            json!({
                "name": "a", "networkName": "n", "networkSecret": "t1"
            }),
        );
        let key = serde_json::from_slice::<Value>(&created.body).unwrap()["key"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut update = HttpRequest::new("PUT", "/api/easytier/instances/{key}");
        update.params.push(("key".into(), key.clone()));
        update.body = json!({"name": "b", "networkName": "n", "networkSecret": SECRET_MASK})
            .to_string()
            .into_bytes();
        module.handle(&update).unwrap();
        let mut secrets = HttpRequest::new("GET", "/api/easytier/instances/{key}/secrets");
        secrets.params.push(("key".into(), key));
        let secrets: Value =
            serde_json::from_slice(&module.handle(&secrets).unwrap().body).unwrap();
        assert_eq!(secrets["networkSecret"], "t1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_and_group_routes() {
        let dir = temp_dir("copy");
        let module = init_module(&dir);
        let created = post(
            &module,
            "/api/easytier/instances",
            json!({
                "name": "a", "networkName": "n", "networkSecret": "k", "group": "g1"
            }),
        );
        let key = serde_json::from_slice::<Value>(&created.body).unwrap()["key"]
            .as_str()
            .unwrap()
            .to_owned();
        let mut copy = HttpRequest::new("POST", "/api/easytier/instances/{key}/copy");
        copy.params.push(("key".into(), key.clone()));
        copy.body = json!({"name": "b", "networkName": "n", "networkSecret": SECRET_MASK})
            .to_string()
            .into_bytes();
        let copied: Value = serde_json::from_slice(&module.handle(&copy).unwrap().body).unwrap();
        assert_ne!(copied["key"].as_str().unwrap(), key);
        let mut group = HttpRequest::new("PUT", "/api/easytier/instances-group");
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
            "/api/easytier/instances",
            json!({
                "name": "a", "enable": true, "networkName": "n"
            }),
        );
        let status: Value = serde_json::from_slice(
            &module
                .handle(&HttpRequest::new("GET", "/api/easytier/status"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(status.as_array().unwrap().len(), 1);
        let mut settings = HttpRequest::new("PUT", "/api/easytier/settings");
        settings.body = json!({"corePath": "/usr/bin/easytier-core"})
            .to_string()
            .into_bytes();
        assert_eq!(module.handle(&settings).unwrap().status, 200);
        let reset = module
            .handle(&HttpRequest::new("POST", "/api/easytier/reset"))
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
            "/api/easytier/instances",
            json!({
                "name": "a", "enable": true, "networkName": "n"
            }),
        );
        assert_eq!(module.log_sources(), vec!["a".to_owned()]);
        assert_eq!(module.summary(), "未运行");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
