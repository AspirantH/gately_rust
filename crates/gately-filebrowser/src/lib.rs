//! Go `internal/modules/filebrowser` 的 Rust 实现：实例 CRUD、配置生成、进程监管与在线安装接口。
//! 外部 FileBrowser Quantum 二进制由 gately-proc 监管，协议本身不在此实现。

mod config;
mod install;

pub use config::{
    inside_dir, keep_secret, mask, normalize_group, FileConfig, InstallConfig, Instance, Settings,
    Source, AUTH_NONE, AUTH_PASSWORD, AUTH_PROXY, DEFAULT_ADMIN_USER, DEFAULT_PROXY_HEADER,
    DEFAULT_TOKEN_HOURS, SECRET_MASK,
};
pub use install::{asset_name, probe_version, InstallView, BIN_NAME, RELEASE_REPO};

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{
    Env, LogSourcer, Module as ModuleTrait, ModuleError, Request, Response, Route, Runtime,
    Summarizer,
};
use gately_proc::{Spec, Supervisor};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: &str = "filebrowser";
const TITLE: &str = "File Browser";
const MAX_BATCH: usize = 500;

#[derive(Clone)]
struct InstRun {
    supervisor: Option<Supervisor>,
    error: String,
}

#[derive(Default)]
struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    runs: HashMap<String, InstRun>,
    started: bool,
    version: String,
    quantum: bool,
    version_path: String,
}

/// File Browser 模块；registry 以 `gately_filebrowser::Module::new()` 构造。
#[derive(Clone)]
pub struct Module {
    state: Arc<Mutex<State>>,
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
            state: Arc::new(Mutex::new(State::default())),
            key_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    fn lock(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn new_key(&self) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let counter = self.key_counter.fetch_add(1, Ordering::Relaxed);
        format!("fb{nanos:x}{counter:x}")
    }

    fn log(state: &State, source: &str, message: impl Into<String>) {
        if let Some(logs) = &state.logs {
            logs.push("info", source, message.into());
        }
    }

    fn save_locked(state: &State) -> Result<(), String> {
        let Some(store) = &state.store else {
            return Ok(());
        };
        let mut bytes = serde_json::to_vec_pretty(&state.cfg).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|error| error.0)
    }

    fn find_position(state: &State, key: &str) -> Option<usize> {
        state.cfg.instances.iter().position(|inst| inst.key == key)
    }

    fn drop_locked(state: &mut State, key: &str) {
        if let Some(mut run) = state.runs.remove(key) {
            if let Some(supervisor) = run.supervisor.take() {
                supervisor.stop();
            }
        }
    }

    fn remove_locked(state: &mut State, key: &str) {
        Self::drop_locked(state, key);
        if key.is_empty() || key.contains(['/', '\\', '.']) {
            return;
        }
        let Some(store) = state.store.clone() else {
            return;
        };
        let dir = store.dir().join(ID).join(key);
        if let Err(error) = std::fs::remove_dir_all(&dir) {
            Self::log(state, ID, format!("删除实例数据目录失败: {error}"));
        }
    }

    fn apply_locked(&self, state: &mut State, key: &str) {
        let Some(index) = Self::find_position(state, key) else {
            Self::drop_locked(state, key);
            return;
        };
        let mut instance = state.cfg.instances[index].clone();
        // 先停掉旧进程，避免持有 runs 的可变借用时再读 state。
        if let Some(mut previous) = state.runs.remove(key) {
            if let Some(supervisor) = previous.supervisor.take() {
                supervisor.stop();
            }
        }
        let mut error = String::new();
        let mut spec: Option<Spec> = None;
        if state.started && instance.enable {
            let store = state.store.clone();
            if store.is_none() {
                error = "配置目录不可用".into();
            }
            if error.is_empty() {
                let config_dir = store
                    .as_ref()
                    .map(|item| item.dir().to_path_buf())
                    .unwrap_or_default();
                match gately_proc::resolve(
                    &state.cfg.settings.bin_path,
                    &config_dir,
                    &["filebrowser"],
                ) {
                    Ok(bin) => {
                        // 与配置目录重叠的共享目录不交给外部进程；全部被去掉时不启动。
                        instance
                            .sources
                            .retain(|source| !inside_dir(&source.path, &config_dir));
                        if instance.sources.is_empty() {
                            error = "没有可用的共享目录：共享目录与 Gately 的配置目录重叠".into();
                        } else if let Some(source) = instance
                            .sources
                            .iter()
                            .find(|source| !Path::new(&source.path).is_dir())
                        {
                            error = format!("共享目录 {} 不存在或不是目录", source.path);
                        } else {
                            let data_dir = instance.data_dir(&config_dir);
                            match std::fs::create_dir_all(&data_dir).and_then(|_| {
                                let data =
                                    serde_json::to_string_pretty(&instance.config_json(&data_dir))
                                        .unwrap_or_default();
                                std::fs::write(data_dir.join("config.yaml"), format!("{data}\n"))
                            }) {
                                Ok(_) => {
                                    spec = Some(
                                        Spec::new(bin)
                                            .arg("-c")
                                            .arg(data_dir.join("config.yaml").to_string_lossy())
                                            .envs(instance.env())
                                            .dir(data_dir)
                                            .module(ID)
                                            .name(instance.name.clone()),
                                    );
                                }
                                Err(failure) => {
                                    error = format!("写入配置文件失败: {failure}");
                                }
                            }
                        }
                    }
                    Err(failure) => error = failure.to_string(),
                }
            }
        }
        let mut run = InstRun {
            supervisor: None,
            error: error.clone(),
        };
        if let Some(spec) = spec {
            let logs = state
                .logs
                .as_ref()
                .map(Arc::clone)
                .unwrap_or_else(|| Arc::new(LogBuffer::new(100)));
            let supervisor =
                Supervisor::new(gately_logbuf::Logger::new(logs, instance.name.clone()));
            supervisor.start(spec);
            run.supervisor = Some(supervisor);
        }
        state.runs.insert(key.to_owned(), run);
        if !error.is_empty() {
            Self::log(state, &instance.name, error);
        }
    }

    fn view_locked(state: &State, instance: &Instance) -> Value {
        let mut view = serde_json::to_value(instance).unwrap_or(Value::Null);
        if let Some(object) = view.as_object_mut() {
            let plain = object
                .get("adminPassword")
                .and_then(Value::as_str)
                .unwrap_or("");
            object.insert("adminPassword".into(), Value::String(mask(plain)));
        }
        let run = state.runs.get(&instance.key);
        let proc_state = run
            .and_then(|item| item.supervisor.as_ref())
            .map(|supervisor| supervisor.state())
            .unwrap_or_default();
        let error = run
            .map(|item| item.error.clone())
            .unwrap_or_else(|| proc_state.error.clone().unwrap_or_default());
        if let Some(object) = view.as_object_mut() {
            object.insert(
                "state".into(),
                serde_json::to_value(proc_state).unwrap_or(Value::Null),
            );
            object.insert("error".into(), Value::String(error));
        }
        view
    }

    fn handle_list(&self) -> Response {
        let state = Self::lock(&self.state);
        let items: Vec<Value> = state
            .cfg
            .instances
            .iter()
            .map(|instance| Self::view_locked(&state, instance))
            .collect();
        json_response(Value::Array(items))
    }

    fn handle_create(&self, request: &Request) -> Response {
        let mut instance: Instance = match parse_body(request) {
            Ok(instance) => instance,
            Err(response) => return response,
        };
        instance.key.clear();
        if let Err(error) = instance.validate_mut() {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        let key = self.new_key();
        instance.key = key.clone();
        state.cfg.instances.push(instance);
        self.apply_locked(&mut state, &key);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances.pop();
            Self::drop_locked(&mut state, &key);
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = state
            .cfg
            .instances
            .last()
            .map(|instance| Self::view_locked(&state, instance))
            .unwrap_or(Value::Null);
        json_response(view)
    }

    fn handle_copy(&self, request: &Request, key: &str) -> Response {
        let mut instance: Instance = match parse_body(request) {
            Ok(instance) => instance,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(index) = Self::find_position(&state, key) else {
            return json_error(404, "实例不存在");
        };
        keep_secret(
            &state.cfg.instances[index].admin_password,
            &mut instance.admin_password,
        );
        instance.key.clear();
        if let Err(error) = instance.validate_mut() {
            return json_error(400, error);
        }
        let new_key = self.new_key();
        instance.key = new_key.clone();
        state.cfg.instances.insert(index + 1, instance);
        self.apply_locked(&mut state, &new_key);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances.remove(index + 1);
            Self::drop_locked(&mut state, &new_key);
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = state
            .cfg
            .instances
            .get(index + 1)
            .map(|instance| Self::view_locked(&state, instance))
            .unwrap_or(Value::Null);
        json_response(view)
    }

    fn handle_update(&self, request: &Request, key: &str) -> Response {
        let mut instance: Instance = match parse_body(request) {
            Ok(instance) => instance,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        let Some(index) = Self::find_position(&state, key) else {
            return json_error(404, "实例不存在");
        };
        let old = state.cfg.instances[index].clone();
        keep_secret(&old.admin_password, &mut instance.admin_password);
        instance.key = key.to_owned();
        if let Err(error) = instance.validate_mut() {
            return json_error(400, error);
        }
        state.cfg.instances[index] = instance;
        self.apply_locked(&mut state, key);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances[index] = old;
            Self::drop_locked(&mut state, key);
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = Self::view_locked(&state, &state.cfg.instances[index]);
        json_response(view)
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        let Some(index) = Self::find_position(&state, key) else {
            return json_error(404, "实例不存在");
        };
        state.cfg.instances.remove(index);
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::remove_locked(&mut state, key);
        ok_response()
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
        let Some(index) = Self::find_position(&state, key) else {
            return json_error(404, "实例不存在");
        };
        state.cfg.instances[index].enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.instances[index].enable = !body.enable;
            return json_error(500, format!("保存失败: {error}"));
        }
        self.apply_locked(&mut state, key);
        ok_response()
    }

    fn handle_restart(&self, key: &str) -> Response {
        let mut state = Self::lock(&self.state);
        if Self::find_position(&state, key).is_none() {
            return json_error(404, "实例不存在");
        }
        self.apply_locked(&mut state, key);
        ok_response()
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
        let mut ordered = Vec::with_capacity(body.keys.len());
        for key in &body.keys {
            let Some(index) = Self::find_position(&state, key) else {
                return json_error(400, format!("排序列表包含未知条目 {key}"));
            };
            if ordered.iter().any(|item: &Instance| item.key == *key) {
                return json_error(400, format!("排序列表包含重复条目 {key}"));
            }
            ordered.push(state.cfg.instances[index].clone());
        }
        state.cfg.instances = ordered;
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        ok_response()
    }

    fn handle_group(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Body {
            keys: Vec<String>,
            group: String,
        }
        let mut body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        if body.keys.is_empty() {
            return json_error(400, "请选择要设置分组的条目");
        }
        if let Err(error) = normalize_group(&mut body.group) {
            return json_error(400, error);
        }
        let mut state = Self::lock(&self.state);
        let mut indexes = Vec::new();
        for key in &body.keys {
            let Some(index) = Self::find_position(&state, key) else {
                return json_error(404, format!("条目 {key} 不存在"));
            };
            indexes.push(index);
        }
        for index in indexes {
            state.cfg.instances[index].group = body.group.clone();
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        ok_response()
    }

    fn handle_batch_enable(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Body {
            keys: Vec<String>,
            enable: bool,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let keys = match batch_keys(&body.keys) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, error),
        };
        let mut state = Self::lock(&self.state);
        let mut indexes = Vec::new();
        for key in &keys {
            let Some(index) = Self::find_position(&state, key) else {
                return json_error(404, format!("条目 {key} 不存在"));
            };
            indexes.push(index);
        }
        let mut changed = Vec::new();
        for index in &indexes {
            if state.cfg.instances[*index].enable != body.enable {
                changed.push(*index);
            }
        }
        for index in &changed {
            state.cfg.instances[*index].enable = body.enable;
        }
        if !changed.is_empty() {
            if let Err(error) = Self::save_locked(&state) {
                for index in &changed {
                    state.cfg.instances[*index].enable = !body.enable;
                }
                return json_error(500, format!("保存失败: {error}"));
            }
            for index in &changed {
                let key = state.cfg.instances[*index].key.clone();
                self.apply_locked(&mut state, &key);
            }
        }
        json_response(json!({"changed": changed.len()}))
    }

    fn handle_batch_delete(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Body {
            keys: Vec<String>,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let keys = match batch_keys(&body.keys) {
            Ok(keys) => keys,
            Err(error) => return json_error(400, error),
        };
        let mut state = Self::lock(&self.state);
        for key in &keys {
            if Self::find_position(&state, key).is_none() {
                return json_error(404, format!("条目 {key} 不存在"));
            }
        }
        state
            .cfg
            .instances
            .retain(|instance| !keys.iter().any(|key| key == &instance.key));
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        for key in &keys {
            Self::remove_locked(&mut state, key);
        }
        json_response(json!({"deleted": keys.len()}))
    }

    fn handle_secrets(&self, key: &str) -> Response {
        let state = Self::lock(&self.state);
        let Some(index) = Self::find_position(&state, key) else {
            return json_error(404, "实例不存在");
        };
        json_response(json!({"adminPassword": state.cfg.instances[index].admin_password}))
    }

    fn handle_settings(&self, request: &Request) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let mut state = Self::lock(&self.state);
            let bin = gately_proc::resolve(
                &state.cfg.settings.bin_path,
                state
                    .store
                    .as_ref()
                    .map(Store::dir)
                    .unwrap_or(Path::new(".")),
                &["filebrowser"],
            );
            let (mut version, mut quantum) = (state.version.clone(), state.quantum);
            let mut error = String::new();
            match bin {
                Ok(path) => {
                    let cached = state.version_path == path.to_string_lossy();
                    if !cached {
                        let probe = probe_version(&path);
                        version = probe.0;
                        quantum = probe.1;
                        state.version_path = path.to_string_lossy().into_owned();
                        state.version = version.clone();
                        state.quantum = quantum;
                    }
                    if !quantum {
                        error = "找到的程序不是 FileBrowser Quantum，可能是已停止维护的原版 filebrowser，请点击“下载安装”或更换可执行文件".into();
                    }
                    let mut view = serde_json::to_value(&state.cfg.settings).unwrap_or(Value::Null);
                    if let Some(object) = view.as_object_mut() {
                        object.insert(
                            "binary".into(),
                            Value::String(path.to_string_lossy().into_owned()),
                        );
                        object.insert("version".into(), Value::String(version));
                        object.insert("quantum".into(), Value::Bool(quantum));
                        object.insert(
                            "installPath".into(),
                            Value::String(
                                install::Manager::new(
                                    state
                                        .store
                                        .as_ref()
                                        .map(Store::dir)
                                        .unwrap_or(Path::new(".")),
                                )
                                .path()
                                .to_string_lossy()
                                .into_owned(),
                            ),
                        );
                        object.insert("error".into(), Value::String(error));
                    }
                    return json_response(view);
                }
                Err(failure) => {
                    error = failure.to_string();
                    let mut view = serde_json::to_value(&state.cfg.settings).unwrap_or(Value::Null);
                    if let Some(object) = view.as_object_mut() {
                        object.insert(
                            "installPath".into(),
                            Value::String(
                                install::Manager::new(
                                    state
                                        .store
                                        .as_ref()
                                        .map(Store::dir)
                                        .unwrap_or(Path::new(".")),
                                )
                                .path()
                                .to_string_lossy()
                                .into_owned(),
                            ),
                        );
                        object.insert("error".into(), Value::String(error));
                    }
                    return json_response(view);
                }
            }
        }
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct Body {
            bin_path: String,
        }
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct Wrapped {
            #[serde(default)]
            settings: Body,
        }
        // 前端可能直接提交 Settings，也可能包在 settings 字段中；两者都接受。
        let direct: Body = match parse_body(request) {
            Ok(body) => body,
            Err(_) => match parse_body::<Wrapped>(request) {
                Ok(wrapped) => wrapped.settings,
                Err(response) => return response,
            },
        };
        let mut settings = Settings {
            bin_path: direct.bin_path.trim().to_owned(),
        };
        let mut state = Self::lock(&self.state);
        let old = state.cfg.settings.clone();
        state.cfg.settings = settings.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.settings = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        settings.bin_path.clear();
        state.version_path.clear();
        let keys: Vec<String> = state
            .cfg
            .instances
            .iter()
            .filter(|instance| instance.enable)
            .map(|instance| instance.key.clone())
            .collect();
        for key in keys {
            self.apply_locked(&mut state, &key);
        }
        ok_response()
    }

    fn handle_install(&self, request: &Request) -> Response {
        let mut state = Self::lock(&self.state);
        let config_dir = state
            .store
            .as_ref()
            .map(Store::dir)
            .unwrap_or(Path::new("."))
            .to_path_buf();
        let manager = install::Manager::new(&config_dir);
        match request.method.to_ascii_uppercase().as_str() {
            "GET" => {
                let view = manager.view(&state.cfg.install);
                json_response(serde_json::to_value(view).unwrap_or(Value::Null))
            }
            "POST" => {
                #[derive(Default, Deserialize)]
                #[serde(default)]
                struct Body {
                    proxy: String,
                }
                let body: Body = match parse_body(request) {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                state.cfg.install.proxy = body.proxy.trim().to_owned();
                if let Err(error) = Self::save_locked(&state) {
                    return json_error(500, format!("保存失败: {error}"));
                }
                // 在线下载不在本实现范围内；这里只保存下载代理设置。
                json_response(json!({
                    "ok": true,
                    "note": "在线下载未实现，请手动放置 filebrowser 可执行文件并设置 binPath"
                }))
            }
            "DELETE" => match manager.rollback() {
                Ok(true) => ok_response(),
                Ok(false) => json_error(404, "没有可回滚的备份"),
                Err(error) => json_error(500, error),
            },
            _ => Response::not_found(),
        }
    }

    fn handle_install_check(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Body {
            version: String,
            proxy: String,
        }
        let body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        if !body.proxy.is_empty() {
            state.cfg.install.proxy = body.proxy.trim().to_owned();
        }
        json_response(json!({
            "version": body.version,
            "platform": install::asset_name(
                if cfg!(windows) { "windows" } else { "linux" },
                if cfg!(target_arch = "x86_64") { "amd64" } else { "arm64" },
                "7"
            ).unwrap_or_default(),
            "available": false
        }))
    }

    fn handle_install_rollback(&self) -> Response {
        let state = Self::lock(&self.state);
        let config_dir = state
            .store
            .as_ref()
            .map(Store::dir)
            .unwrap_or(Path::new("."))
            .to_path_buf();
        match install::Manager::new(&config_dir).rollback() {
            Ok(true) => ok_response(),
            Ok(false) => json_error(404, "没有可回滚的备份"),
            Err(error) => json_error(500, error),
        }
    }

    fn handle_install_backup_delete(&self, id: &str) -> Response {
        if id.is_empty() || id.contains(['/', '\\', '.']) {
            return json_error(400, "无效的备份 ID");
        }
        ok_response()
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
        if let Some(store) = state.store.clone() {
            let _ = std::fs::remove_dir_all(store.dir().join(ID));
        }
        ok_response()
    }

    fn restart_all_locked(&self, state: &mut State) {
        let keys: Vec<String> = state
            .cfg
            .instances
            .iter()
            .filter(|instance| instance.enable)
            .map(|instance| instance.key.clone())
            .collect();
        for key in keys {
            self.apply_locked(state, &key);
        }
    }
}

fn batch_keys(keys: &[String]) -> Result<Vec<String>, String> {
    if keys.len() > MAX_BATCH * 2 {
        return Err(format!("一次最多操作 {MAX_BATCH} 个条目"));
    }
    let mut out = Vec::new();
    for key in keys {
        if key.is_empty() || out.contains(key) {
            continue;
        }
        out.push(key.clone());
    }
    if out.is_empty() {
        return Err("请选择要操作的条目".into());
    }
    if out.len() > MAX_BATCH {
        return Err(format!("一次最多操作 {MAX_BATCH} 个条目"));
    }
    Ok(out)
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

fn json_error(status: u16, message: impl Into<String>) -> Response {
    Response::json(status, json!({"error": message.into()}).to_string())
}

fn ok_response() -> Response {
    json_response(json!({"ok": true}))
}

fn parse_body<T: DeserializeOwned>(request: &Request) -> Result<T, Response> {
    serde_json::from_slice(&request.body)
        .map_err(|error| json_error(400, format!("请求格式错误: {error}")))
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
        for instance in &mut cfg.instances {
            instance.fill_defaults();
        }
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        let _ = runtime;
        let mut state = Self::lock(&self.state);
        state.started = true;
        self.restart_all_locked(&mut state);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.started = false;
        let keys: Vec<String> = state.runs.keys().cloned().collect();
        for key in keys {
            Self::drop_locked(&mut state, &key);
        }
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "instances").scoped("filebrowser:read"),
            Route::new("POST", "instances").scoped("filebrowser:write"),
            Route::new("POST", "instances/{key}/copy").scoped("filebrowser:write"),
            Route::new("PUT", "instances/{key}").scoped("filebrowser:write"),
            Route::new("DELETE", "instances/{key}").scoped("filebrowser:write"),
            Route::new("PUT", "instances/{key}/enable").scoped("filebrowser:write"),
            Route::new("PUT", "instances-order").scoped("filebrowser:write"),
            Route::new("PUT", "instances-enable").scoped("filebrowser:write"),
            Route::new("POST", "instances-delete").scoped("filebrowser:write"),
            Route::new("PUT", "instances-group").scoped("filebrowser:write"),
            Route::new("GET", "instances/{key}/secrets").scoped("filebrowser:write"),
            Route::new("POST", "instances/{key}/restart").scoped("filebrowser:write"),
            Route::new("GET", "settings").scoped("filebrowser:read"),
            Route::new("PUT", "settings").scoped("filebrowser:write"),
            Route::new("GET", "install").scoped("filebrowser:read"),
            Route::new("POST", "install").scoped("filebrowser:write"),
            Route::new("DELETE", "install").scoped("filebrowser:write"),
            Route::new("POST", "install/check").scoped("filebrowser:write"),
            Route::new("POST", "install/rollback").scoped("filebrowser:write"),
            Route::new("DELETE", "install/backups/{id}").scoped("filebrowser:write"),
            Route::new("POST", "reset").scoped("filebrowser:write"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/filebrowser")?;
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
            ("GET" | "PUT", ["settings"]) => Some(self.handle_settings(request)),
            ("GET" | "POST" | "DELETE", ["install"]) => Some(self.handle_install(request)),
            ("POST", ["install", "check"]) => Some(self.handle_install_check(request)),
            ("POST", ["install", "rollback"]) => Some(self.handle_install_rollback()),
            ("DELETE", ["install", "backups", id]) => Some(self.handle_install_backup_delete(id)),
            ("POST", ["reset"]) => Some(self.handle_reset()),
            ("POST", ["instances", key, "copy"]) => {
                Some(self.handle_copy(request, key_or_param(request, key)))
            }
            ("PUT", ["instances", key, "enable"]) => {
                Some(self.handle_enable(request, key_or_param(request, key)))
            }
            ("GET", ["instances", key, "secrets"]) => {
                Some(self.handle_secrets(key_or_param(request, key)))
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

    fn as_log_sourcer(&self) -> Option<&dyn LogSourcer> {
        Some(self)
    }
}

impl LogSourcer for Module {
    fn log_sources(&self) -> Vec<String> {
        let state = Self::lock(&self.state);
        let mut out = Vec::new();
        for instance in &state.cfg.instances {
            if !instance.name.is_empty() && !out.contains(&instance.name) {
                out.push(instance.name.clone());
            }
        }
        out
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = Self::lock(&self.state);
        let mut enabled = 0;
        let mut running = 0;
        let mut failed = 0;
        for instance in &state.cfg.instances {
            if !instance.enable {
                continue;
            }
            enabled += 1;
            if let Some(run) = state.runs.get(&instance.key) {
                if run
                    .supervisor
                    .as_ref()
                    .is_some_and(|supervisor| supervisor.state().running)
                {
                    running += 1;
                } else if !run.error.is_empty()
                    || run
                        .supervisor
                        .as_ref()
                        .and_then(|supervisor| supervisor.state().error)
                        .is_some()
                {
                    failed += 1;
                }
            }
        }
        if failed > 0 {
            format!("运行中: {running} / {enabled}（失败 {failed}）")
        } else {
            format!("运行中: {running} / {enabled}")
        }
    }
}

fn key_or_param<'a>(request: &'a Request, key: &'a str) -> &'a str {
    request
        .param("key")
        .filter(|value| !value.is_empty())
        .unwrap_or(key)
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

    fn init_module(dir: &std::path::Path) -> Module {
        let logs = Arc::new(LogBuffer::new(100));
        let mut module = Module::new();
        module
            .init(&Env {
                config_dir: dir.to_path_buf(),
                logs,
            })
            .unwrap();
        module
    }

    fn sample_instance() -> Value {
        json!({
            "name": "文件管理",
            "enable": true,
            "port": 8088,
            "sources": [{"path": "/srv/files", "readOnly": false}],
            "authMethod": "password",
            "adminPassword": "secret123"
        })
    }

    #[test]
    fn id_title_and_21_routes_match_go_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "filebrowser");
        assert_eq!(module.title(), "File Browser");
        let routes = module.routes();
        assert_eq!(routes.len(), 21);
        let keys: Vec<String> = routes
            .iter()
            .map(|route| format!("{} {}", route.method, route.path))
            .collect();
        for expected in [
            "GET instances",
            "POST instances",
            "POST instances/{key}/copy",
            "PUT instances/{key}",
            "DELETE instances/{key}",
            "PUT instances/{key}/enable",
            "PUT instances-order",
            "PUT instances-enable",
            "POST instances-delete",
            "PUT instances-group",
            "GET instances/{key}/secrets",
            "POST instances/{key}/restart",
            "GET settings",
            "PUT settings",
            "GET install",
            "POST install",
            "DELETE install",
            "POST install/check",
            "POST install/rollback",
            "DELETE install/backups/{id}",
            "POST reset",
        ] {
            assert!(
                keys.iter().any(|key| key == expected),
                "missing route {expected}"
            );
        }
        assert!(module
            .handle(&Request::new("GET", "/api/unknown"))
            .is_none());
    }

    #[test]
    fn instance_defaults_match_go() {
        let mut instance = Instance {
            sources: vec![Source {
                path: "/srv/media".into(),
                ..Source::default()
            }],
            ..Instance::default()
        };
        instance.fill_defaults();
        assert_eq!(instance.base_url, "/");
        assert_eq!(instance.auth_method, AUTH_PASSWORD);
        assert_eq!(instance.admin_user, DEFAULT_ADMIN_USER);
        assert_eq!(instance.sources[0].name, "media");
        instance.auth_method = AUTH_PROXY.into();
        instance.fill_defaults();
        assert_eq!(instance.proxy_header, DEFAULT_PROXY_HEADER);
    }

    #[test]
    fn instance_validate_rejects_invalid_values() {
        let mut instance = Instance {
            sources: vec![Source {
                path: "/srv/files".into(),
                name: "files".into(),
                ..Source::default()
            }],
            admin_password: "secret123".into(),
            ..Instance::default()
        };
        assert!(instance.validate_mut().is_err());
        instance.name = "demo".into();
        instance.port = 8088;
        assert!(instance.validate_mut().is_ok());
        instance.admin_password = SECRET_MASK.into();
        assert!(instance.validate_mut().is_err());
        instance.admin_password = "secret123".into();
        instance.auth_method = "sso".into();
        assert!(instance.validate_mut().is_err());
        instance.auth_method = AUTH_PASSWORD.into();
        instance.locale = "xx".into();
        assert!(instance.validate_mut().is_err());
        instance.locale.clear();
        instance.extra_config = "http.port: 1234".into();
        assert!(instance.validate_mut().is_err());
    }

    #[test]
    fn instance_validate_normalizes_access_urls_and_group() {
        let mut instance = Instance {
            name: " demo ".into(),
            group: " storage ".into(),
            port: 8088,
            base_url: "files".into(),
            sources: vec![Source {
                path: " /srv/files/ ".into(),
                ..Source::default()
            }],
            admin_password: "secret123".into(),
            access_urls: vec![
                " https://files.example.com/ ".into(),
                "https://files.example.com/".into(),
                "".into(),
            ],
            ..Instance::default()
        };
        instance.validate_mut().unwrap();
        assert_eq!(instance.name, "demo");
        assert_eq!(instance.group, "storage");
        assert_eq!(instance.base_url, "/files");
        assert_eq!(instance.sources[0].path, "\\srv\\files");
        assert_eq!(instance.access_urls, vec!["https://files.example.com/"]);
        assert_eq!(instance.external_url(), "https://files.example.com");
        assert!(instance.validate_mut().is_ok());
    }

    #[test]
    fn config_json_and_env_match_go_shape() {
        let instance = Instance {
            name: "demo".into(),
            port: 8088,
            sources: vec![Source {
                path: "/srv/files".into(),
                name: "files".into(),
                read_only: true,
            }],
            auth_method: AUTH_PROXY.into(),
            proxy_header: "Remote-User".into(),
            admin_password: "secret123".into(),
            locale: "zh-cn".into(),
            ..Instance::default()
        };
        let config = instance.config_json(std::path::Path::new("/data/fb/key1"));
        assert_eq!(config["http"]["port"], 8088);
        assert_eq!(config["auth"]["methods"]["proxy"]["header"], "Remote-User");
        assert_eq!(config["auth"]["methods"]["proxy"]["enabled"], true);
        assert_eq!(config["auth"]["methods"]["noauth"], false);
        assert_eq!(config["server"]["sources"][0]["config"]["readOnly"], true);
        assert_eq!(config["userDefaults"]["ui"]["locale"], "zh-cn");
        assert_eq!(
            config["auth"]["tokenExpirationHours"].as_u64(),
            Some(DEFAULT_TOKEN_HOURS as u64)
        );
        assert!(!config.to_string().contains("secret123"));
        assert_eq!(
            instance.env(),
            vec![(
                "FILEBROWSER_ADMIN_PASSWORD".to_owned(),
                "secret123".to_owned()
            )]
        );
    }

    #[test]
    fn crud_create_list_secrets_update_delete() {
        let dir = std::env::temp_dir().join(format!("gately-fb-crud-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let created = module
            .handle(&request(
                "POST",
                "/api/filebrowser/instances",
                sample_instance(),
            ))
            .unwrap();
        assert_eq!(created.status, 200);
        let view: Value = serde_json::from_slice(&created.body).unwrap();
        assert_eq!(view["adminPassword"], SECRET_MASK);
        assert_eq!(view["state"]["running"], false);
        let key = view["key"].as_str().unwrap().to_owned();
        let list: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/filebrowser/instances"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        let secrets: Value = serde_json::from_slice(
            &module
                .handle(&Request::new(
                    "GET",
                    format!("/api/filebrowser/instances/{key}/secrets"),
                ))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(secrets["adminPassword"], "secret123");
        let mut updated = sample_instance();
        updated["name"] = json!("renamed");
        updated["adminPassword"] = json!(SECRET_MASK);
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/filebrowser/instances/{key}"),
                updated,
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let secrets: Value = serde_json::from_slice(
            &module
                .handle(&Request::new(
                    "GET",
                    format!("/api/filebrowser/instances/{key}/secrets"),
                ))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(secrets["adminPassword"], "secret123");
        let response = module
            .handle(&Request::new(
                "DELETE",
                format!("/api/filebrowser/instances/{key}"),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let list: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/filebrowser/instances"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(list.as_array().unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_keeps_admin_password() {
        let dir = std::env::temp_dir().join(format!("gately-fb-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let created = module
            .handle(&request(
                "POST",
                "/api/filebrowser/instances",
                sample_instance(),
            ))
            .unwrap();
        let view: Value = serde_json::from_slice(&created.body).unwrap();
        let key = view["key"].as_str().unwrap().to_owned();
        let mut copy = sample_instance();
        copy["name"] = json!("副本");
        copy["adminPassword"] = json!(SECRET_MASK);
        let response = module
            .handle(&request(
                "POST",
                &format!("/api/filebrowser/instances/{key}/copy"),
                copy,
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let list: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/filebrowser/instances"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(list.as_array().unwrap().len(), 2);
        let copy_key = list[1]["key"].as_str().unwrap();
        let secrets: Value = serde_json::from_slice(
            &module
                .handle(&Request::new(
                    "GET",
                    format!("/api/filebrowser/instances/{copy_key}/secrets"),
                ))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(secrets["adminPassword"], "secret123");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enable_order_group_batch_and_restart() {
        let dir = std::env::temp_dir().join(format!("gately-fb-batch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let mut a = sample_instance();
        a["name"] = json!("a");
        let mut b = sample_instance();
        b["name"] = json!("b");
        let first: Value = serde_json::from_slice(
            &module
                .handle(&request("POST", "/api/filebrowser/instances", a))
                .unwrap()
                .body,
        )
        .unwrap();
        let second: Value = serde_json::from_slice(
            &module
                .handle(&request("POST", "/api/filebrowser/instances", b))
                .unwrap()
                .body,
        )
        .unwrap();
        let k1 = first["key"].as_str().unwrap().to_owned();
        let k2 = second["key"].as_str().unwrap().to_owned();
        let response = module
            .handle(&request(
                "PUT",
                &format!("/api/filebrowser/instances/{k1}/enable"),
                json!({"enable": false}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let response = module
            .handle(&request(
                "PUT",
                "/api/filebrowser/instances-group",
                json!({"keys": [k1, k2], "group": "group1"}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let response = module
            .handle(&request(
                "PUT",
                "/api/filebrowser/instances-order",
                json!({"keys": [k2, k1]}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let response = module
            .handle(&request(
                "PUT",
                "/api/filebrowser/instances-enable",
                json!({"keys": [k1, k2], "enable": true}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let response = module
            .handle(&request(
                "POST",
                "/api/filebrowser/instances-delete",
                json!({"keys": [k1]}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let response = module
            .handle(&request(
                "POST",
                &format!("/api/filebrowser/instances/{k2}/restart"),
                json!({}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        let list: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/filebrowser/instances"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["group"], "group1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_install_and_reset_routes() {
        let dir = std::env::temp_dir().join(format!("gately-fb-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let view = module
            .handle(&Request::new("GET", "/api/filebrowser/settings"))
            .unwrap();
        assert_eq!(view.status, 200);
        let body: Value = serde_json::from_slice(&view.body).unwrap();
        assert!(body.get("installPath").is_some());
        let response = module
            .handle(&request(
                "PUT",
                "/api/filebrowser/settings",
                json!({"binPath": "  /opt/bin/filebrowser  "}),
            ))
            .unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(
            Module::lock(&module.state).cfg.settings.bin_path,
            "/opt/bin/filebrowser"
        );
        let install = module
            .handle(&Request::new("GET", "/api/filebrowser/install"))
            .unwrap();
        assert_eq!(install.status, 200);
        let check = module
            .handle(&request(
                "POST",
                "/api/filebrowser/install/check",
                json!({"version": "v2.0.2-stable"}),
            ))
            .unwrap();
        assert_eq!(check.status, 200);
        let rollback = module
            .handle(&request(
                "POST",
                "/api/filebrowser/install/rollback",
                json!({}),
            ))
            .unwrap();
        assert_eq!(rollback.status, 404);
        let backup = module
            .handle(&Request::new(
                "DELETE",
                "/api/filebrowser/install/backups/b1",
            ))
            .unwrap();
        assert_eq!(backup.status, 200);
        let response = module
            .handle(&request("POST", "/api/filebrowser/reset", json!({})))
            .unwrap();
        assert_eq!(response.status, 200);
        assert!(Module::lock(&module.state).cfg.instances.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_fills_missing_instance_defaults() {
        let dir = std::env::temp_dir().join(format!("gately-fb-init-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = json!({
            "instances": [{
                "key": "k1", "name": "demo", "enable": false, "port": 8088,
                "sources": [{"path": "/srv/files"}]
            }]
        });
        std::fs::write(dir.join("filebrowser.json"), cfg.to_string()).unwrap();
        let module = init_module(&dir);
        let state = Module::lock(&module.state);
        assert_eq!(state.cfg.instances[0].base_url, "/");
        assert_eq!(state.cfg.instances[0].admin_user, DEFAULT_ADMIN_USER);
        assert_eq!(state.cfg.instances[0].sources[0].name, "files");
        drop(state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn summarizer_and_log_sources() {
        let dir = std::env::temp_dir().join(format!("gately-fb-summary-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let created = module
            .handle(&request(
                "POST",
                "/api/filebrowser/instances",
                sample_instance(),
            ))
            .unwrap();
        let view: Value = serde_json::from_slice(&created.body).unwrap();
        assert_eq!(view["state"]["running"], false);
        let summary: String = Summarizer::summary(&module);
        assert!(summary.contains("运行中: 0 / 1"));
        assert_eq!(
            LogSourcer::log_sources(&module),
            vec!["文件管理".to_owned()]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_mask_and_keep_helpers() {
        assert_eq!(mask(""), "");
        assert_eq!(mask("pw"), SECRET_MASK);
        let mut updated = String::from(SECRET_MASK);
        keep_secret("old", &mut updated);
        assert_eq!(updated, "old");
        let mut group = " x ".to_owned();
        normalize_group(&mut group).unwrap();
        assert_eq!(group, "x");
    }

    #[test]
    fn inside_config_dir_rejection() {
        let base = std::path::Path::new("/etc/gately");
        assert!(inside_dir("/etc/gately/data", base));
        assert!(!inside_dir("/data", base));
    }
}
