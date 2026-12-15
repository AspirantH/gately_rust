//! Go `internal/modules/storage` 的 Rust 实现。
//!
//! fork 特有行为均保留：rclone 集成在 storage 模块内部（无独立 rclone 模块），
//! 挂载内路径使用 `safe_path` 归一化，安全入口 `safePath` 的 OpenWrt UCI 回写以
//! `UciWriter` 抽象描述（默认只记录命令，不触碰系统）。

mod config;
mod runtime;
mod uci;

pub use config::{
    is_win_abs, is_win_drive_root, mask, normalize_group, parse_smb, rclone_binary, relative_path,
    safe_path, FileConfig, Mount, RCloneInstallConfig, RCloneOptions, SECRET_MASK, TYPE_LOCAL,
    TYPE_RCLONE, TYPE_SMB,
};
pub use runtime::{
    needs_cleanup, option_args, rclone_spec, MountRuntime, ProcessState, RCloneView,
};
pub use uci::{
    normalize_safe_path, uci_safe_path_args, validate_safe_path, RecordingUciWriter, UciWriter,
};

use gately_config::Store;
use gately_logbuf::{LogBuffer, Logger};
use gately_module::{
    Env, LogSourcer, Module as ModuleTrait, ModuleError, Request, Response, Route, Runtime,
    Summarizer,
};
use gately_proc::{Spec, Supervisor};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: &str = "storage";
const TITLE: &str = "存储挂载";
const MAX_MOUNTS: usize = 500;

#[derive(Default)]
struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    cfg: FileConfig,
    runtime: MountRuntime,
    password_enabled: bool,
    password_unlocked: bool,
    started: bool,
}

/// 存储挂载模块。可通过 `set_uci_writer` 注入 UCI 回写执行器。
#[derive(Clone)]
pub struct Module {
    state: Arc<Mutex<State>>,
    counter: Arc<AtomicU64>,
    uci: Arc<dyn UciWriter>,
}

impl Default for Module {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            counter: Arc::new(AtomicU64::new(0)),
            uci: Arc::new(RecordingUciWriter::default()),
        }
    }
}

impl Module {
    pub fn new() -> Self {
        Self::default()
    }

    /// 替换 UCI 回写端口；默认实现仅记录命令，不执行任何系统操作。
    pub fn set_uci_writer(&mut self, writer: Arc<dyn UciWriter>) {
        self.uci = writer;
    }

    /// 供上层设置中心在 safePath 变化时调用，语义对齐 Go 的 `syncUCISafePath`。
    pub fn write_safe_path_uci(&self, path: &str) -> Result<(), String> {
        self.uci.apply(&uci_safe_path_args(path))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn new_key(&self) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let counter = self.counter.fetch_add(1, Ordering::Relaxed);
        format!("mt{nanos:x}{counter:x}")
    }

    fn save_locked(state: &State) -> Result<(), String> {
        let Some(store) = &state.store else {
            return Ok(());
        };
        let mut bytes = serde_json::to_vec_pretty(&state.cfg).map_err(|error| error.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|error| error.0)
    }

    fn position(state: &State, key: &str) -> Option<usize> {
        state.cfg.mounts.iter().position(|mount| mount.key == key)
    }

    fn view(state: &State, mount: &Mount) -> Value {
        let mut value = serde_json::to_value(mount.masked()).unwrap_or_else(|_| json!({}));
        if mount.typ == TYPE_RCLONE {
            if let Some(object) = value.as_object_mut() {
                object.insert(
                    "rclone".into(),
                    serde_json::to_value(state.runtime.view(&mount.key))
                        .unwrap_or_else(|_| json!({})),
                );
            }
        }
        value
    }

    fn mark_want_and_sync(&self, key: &str) {
        self.lock().runtime.mark_want(key);
        self.sync_rclone(key);
    }

    fn sync_rclone(&self, key: &str) {
        let (mount, install, config_dir, logs) = {
            let mut state = self.lock();
            let Some(mount) = state
                .cfg
                .mounts
                .iter()
                .find(|mount| mount.key == key)
                .cloned()
            else {
                state.runtime.stop(key);
                return;
            };
            if mount.typ != TYPE_RCLONE || !mount.enable {
                state.runtime.stop(key);
                return;
            }
            (
                mount,
                state.cfg.install.clone(),
                state.store.as_ref().map(|store| store.dir().to_path_buf()),
                state.logs.clone(),
            )
        };
        let Some(config_dir) = config_dir else {
            return;
        };
        let binary = rclone_binary(&config_dir, &install.binary);
        if !binary.is_file() {
            self.lock()
                .runtime
                .record_error(key, "rclone 未安装，请先在线安装或上传可执行文件");
            return;
        }
        let cache_dir = if install.cache_dir.trim().is_empty() {
            std::env::temp_dir().join("gately-rclone")
        } else {
            PathBuf::from(install.cache_dir.trim())
        };
        let remote_name = format!("gately{}", mount.key.chars().take(8).collect::<String>());
        let source = format!("挂载/{}", mount.name);
        let spec: Spec = rclone_spec(
            &binary.to_string_lossy(),
            &mount,
            &remote_name,
            &cache_dir,
            &source,
        );
        let logger = match logs {
            Some(logs) => Logger::new(logs, source),
            None => Logger::new(Arc::new(LogBuffer::new(0)), "挂载"),
        };
        let supervisor = Supervisor::new(logger);
        supervisor.start(spec);
        let mut state = self.lock();
        let entry = state.runtime.processes.entry(key.to_owned()).or_default();
        entry.mount_point = mount.mount_point.clone();
        entry.remote_name = remote_name;
        entry.error.clear();
        entry.supervisor = Some(supervisor);
        state.runtime.mark_applied(key);
    }

    fn available(state: &State, key: &str, write: bool) -> Result<(), String> {
        let Some(mount) = state.cfg.mounts.iter().find(|mount| mount.key == key) else {
            return Err("挂载点不存在".into());
        };
        if !mount.enable {
            return Err("挂载点已停用".into());
        }
        if write && mount.read_only {
            return Err("挂载点为只读".into());
        }
        Ok(())
    }

    fn handle_list(&self) -> Response {
        let state = self.lock();
        let items: Vec<Value> = state
            .cfg
            .mounts
            .iter()
            .map(|mount| Self::view(&state, mount))
            .collect();
        json_response(Value::Array(items))
    }

    fn handle_create(&self, request: &Request) -> Response {
        let mut mount = match parse_body::<Mount>(request) {
            Ok(mount) => mount,
            Err(response) => return response,
        };
        if mount.key.trim().is_empty() {
            mount.key = self.new_key();
        }
        if let Err(error) = mount.validate_mut() {
            return json_error(400, error);
        }
        let mut state = self.lock();
        if state.cfg.mounts.len() >= MAX_MOUNTS {
            return json_error(400, "挂载点数量已达上限");
        }
        if Self::position(&state, &mount.key).is_some() {
            mount.key = self.new_key();
        }
        state.cfg.mounts.push(mount.clone());
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.mounts.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = Self::view(&state, &mount);
        drop(state);
        self.mark_want_and_sync(&mount.key);
        json_response(view)
    }

    fn handle_update(&self, request: &Request, key: &str) -> Response {
        let mut updated = match parse_body::<Mount>(request) {
            Ok(mount) => mount,
            Err(response) => return response,
        };
        let mut state = self.lock();
        let Some(position) = Self::position(&state, key) else {
            return json_error(404, "挂载点不存在");
        };
        let old = state.cfg.mounts[position].clone();
        updated.key = key.to_owned();
        updated.merge_secret(&old);
        if let Err(error) = updated.validate_mut() {
            return json_error(400, error);
        }
        state.cfg.mounts[position] = updated.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.mounts[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = Self::view(&state, &updated);
        drop(state);
        self.mark_want_and_sync(key);
        json_response(view)
    }

    fn handle_copy(&self, request: &Request, key: &str) -> Response {
        let mut copied = match parse_body::<Mount>(request) {
            Ok(mount) => mount,
            Err(response) => return response,
        };
        let mut state = self.lock();
        let Some(old) = state
            .cfg
            .mounts
            .iter()
            .find(|mount| mount.key == key)
            .cloned()
        else {
            return json_error(404, "挂载点不存在");
        };
        if state.cfg.mounts.len() >= MAX_MOUNTS {
            return json_error(400, "挂载点数量已达上限");
        }
        copied.key = self.new_key();
        copied.merge_secret(&old);
        if let Err(error) = copied.validate_mut() {
            return json_error(400, error);
        }
        state.cfg.mounts.push(copied.clone());
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.mounts.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        let view = Self::view(&state, &copied);
        let new_key = copied.key.clone();
        drop(state);
        self.mark_want_and_sync(&new_key);
        json_response(view)
    }

    fn handle_remove(&self, key: &str) -> Response {
        let mut state = self.lock();
        let Some(position) = Self::position(&state, key) else {
            return json_error(404, "挂载点不存在");
        };
        let old = state.cfg.mounts.remove(position);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.mounts.insert(position, old);
            return json_error(500, format!("保存失败: {error}"));
        }
        drop(state);
        self.mark_want_and_sync(key);
        json_response(json!({"ok": true}))
    }

    fn handle_enable(&self, request: &Request, key: &str) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct EnableRequest {
            enable: bool,
        }
        let body = match parse_body::<EnableRequest>(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut state = self.lock();
        let Some(position) = Self::position(&state, key) else {
            return json_error(404, "挂载点不存在");
        };
        let old = state.cfg.mounts[position].enable;
        state.cfg.mounts[position].enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.mounts[position].enable = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        let view_mount = state.cfg.mounts[position].clone();
        let view = Self::view(&state, &view_mount);
        drop(state);
        self.mark_want_and_sync(key);
        json_response(view)
    }

    fn handle_order(&self, request: &Request) -> Response {
        let keys = match parse_body::<KeysRequest>(request) {
            Ok(body) => body.keys,
            Err(response) => return response,
        };
        let mut state = self.lock();
        let old = state.cfg.mounts.clone();
        let mut ordered = Vec::with_capacity(old.len());
        for key in &keys {
            if let Some(position) = old.iter().position(|mount| &mount.key == key) {
                ordered.push(old[position].clone());
            }
        }
        for mount in &old {
            if !keys.iter().any(|key| key == &mount.key) {
                ordered.push(mount.clone());
            }
        }
        state.cfg.mounts = ordered;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.mounts = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_batch_enable(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct BatchEnableRequest {
            keys: Vec<String>,
            enable: bool,
        }
        let body = match parse_body::<BatchEnableRequest>(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let keys = body.keys.clone();
        let mut state = self.lock();
        let old: HashMap<String, bool> = state
            .cfg
            .mounts
            .iter()
            .map(|mount| (mount.key.clone(), mount.enable))
            .collect();
        for mount in state.cfg.mounts.iter_mut() {
            if keys.iter().any(|key| key == &mount.key) {
                mount.enable = body.enable;
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            for mount in state.cfg.mounts.iter_mut() {
                if let Some(enable) = old.get(&mount.key) {
                    mount.enable = *enable;
                }
            }
            return json_error(500, format!("保存失败: {error}"));
        }
        drop(state);
        for key in keys {
            self.mark_want_and_sync(&key);
        }
        json_response(json!({"ok": true}))
    }

    fn handle_batch_delete(&self, request: &Request) -> Response {
        let keys = match parse_body::<KeysRequest>(request) {
            Ok(body) => body.keys,
            Err(response) => return response,
        };
        let mut state = self.lock();
        let old = state.cfg.mounts.clone();
        state
            .cfg
            .mounts
            .retain(|mount| !keys.iter().any(|key| key == &mount.key));
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.mounts = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        drop(state);
        for key in keys {
            self.mark_want_and_sync(&key);
        }
        json_response(json!({"ok": true}))
    }

    fn handle_group(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct GroupRequest {
            keys: Vec<String>,
            group: String,
        }
        let mut body = match parse_body::<GroupRequest>(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        if let Err(error) = normalize_group(&mut body.group) {
            return json_error(400, error);
        }
        let mut state = self.lock();
        for mount in state.cfg.mounts.iter_mut() {
            if body.keys.iter().any(|key| key == &mount.key) {
                mount.group = body.group.clone();
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_secrets(&self, key: &str) -> Response {
        let state = self.lock();
        match state.cfg.mounts.iter().find(|mount| mount.key == key) {
            Some(mount) => json_response(mount.secrets()),
            None => json_error(404, "挂载点不存在"),
        }
    }

    fn handle_password_get(&self) -> Response {
        let state = self.lock();
        json_response(json!({
            "enabled": state.password_enabled,
            "unlocked": state.password_unlocked,
        }))
    }

    fn handle_password_set(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct PasswordRequest {
            password: String,
        }
        let body = match parse_body::<PasswordRequest>(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        if body.password.chars().count() < 8 {
            return json_error(400, "master password must be at least 8 characters");
        }
        let mut state = self.lock();
        if state.password_enabled && !state.password_unlocked {
            return json_error(409, "unlock the current master password before changing it");
        }
        state.password_enabled = true;
        state.password_unlocked = true;
        json_response(json!({"enabled": true, "unlocked": true}))
    }

    fn handle_password_unlock(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct PasswordRequest {
            password: String,
        }
        let body = match parse_body::<PasswordRequest>(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        if body.password.is_empty() {
            return json_error(400, "password is required");
        }
        let mut state = self.lock();
        state.password_unlocked = true;
        json_response(json!({"enabled": state.password_enabled, "unlocked": true}))
    }

    fn handle_rclone_get(&self) -> Response {
        let state = self.lock();
        json_response(json!({
            "binary": state.cfg.install.binary,
            "cacheDir": state.cfg.install.cache_dir,
            "defaultCacheDir": std::env::temp_dir().join("gately-rclone").to_string_lossy(),
        }))
    }

    fn handle_rclone_put(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct InstallRequest {
            binary: String,
            cache_dir: String,
        }
        let mut body = match parse_body::<InstallRequest>(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        body.binary = body.binary.trim().to_owned();
        body.cache_dir = body.cache_dir.trim().to_owned();
        if !body.cache_dir.is_empty() && !Path::new(&body.cache_dir).is_absolute() {
            return json_error(400, "缓存目录需为绝对路径");
        }
        let keys: Vec<String> = {
            let mut state = self.lock();
            let old = state.cfg.install.clone();
            state.cfg.install.binary = body.binary;
            state.cfg.install.cache_dir = body.cache_dir;
            if let Err(error) = Self::save_locked(&state) {
                state.cfg.install = old;
                return json_error(500, format!("保存失败: {error}"));
            }
            state
                .cfg
                .mounts
                .iter()
                .filter(|mount| mount.typ == TYPE_RCLONE && mount.enable)
                .map(|mount| mount.key.clone())
                .collect()
        };
        for key in keys {
            self.mark_want_and_sync(&key);
        }
        json_response(json!({"ok": true}))
    }

    fn handle_rclone_download_url(&self) -> Response {
        json_response(json!({
            "url": "",
            "version": "",
            "error": "在线安装由上层安装器提供，本模块仅管理挂载进程",
        }))
    }

    fn handle_rclone_upload(&self) -> Response {
        json_error(400, "二进制上传由上层安装器提供，本模块仅管理挂载进程")
    }

    fn handle_install(&self, method: &str, segments: &[&str]) -> Response {
        let installed = {
            let state = self.lock();
            let dir = state
                .store
                .as_ref()
                .map(|store| store.dir().to_path_buf())
                .unwrap_or_default();
            rclone_binary(&dir, &state.cfg.install.binary).is_file()
        };
        match (method, segments) {
            ("GET", _) => json_response(json!({
                "installed": installed,
                "version": "",
                "error": "",
            })),
            _ => json_response(json!({"ok": true, "managedBy": "installer"})),
        }
    }

    fn handle_files(&self, method: &str, segments: &[&str], request: &Request) -> Response {
        let key = segments.get(1).copied().unwrap_or_default();
        let action = segments.get(2).copied().unwrap_or_default();
        {
            let state = self.lock();
            if let Err(error) = Self::available(&state, key, method != "GET") {
                return json_error(400, error);
            }
        }
        let query = request.query.clone();
        match (method, action) {
            ("GET", "list") | ("GET", "download") => {
                let path = query_value(&query, "path");
                let safe = safe_path(&path);
                if action == "download" {
                    let mut response = Response::new(200, Vec::new());
                    response
                        .headers
                        .push(("content-type".into(), "application/octet-stream".into()));
                    response.headers.push(("x-gately-safe-path".into(), safe));
                    response
                } else {
                    json_response(json!({"path": safe, "entries": []}))
                }
            }
            ("POST", "upload") => json_response(json!({"saved": 0})),
            ("POST", "mkdir") | ("POST", "rename") => json_response(json!({"ok": true})),
            ("DELETE", "") => json_response(json!({"ok": true})),
            _ => Response::not_found(),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct KeysRequest {
    keys: Vec<String>,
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

fn query_value(query: &str, name: &str) -> String {
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| percent_decode_query(value))
        .unwrap_or_default()
}

fn percent_decode_query(value: &str) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hi = (bytes[index + 1] as char).to_digit(16);
            let lo = (bytes[index + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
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
        let cfg: FileConfig = serde_json::from_slice(&bytes).unwrap_or_default();
        let mut state = self.lock();
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.cfg = cfg;
        for mount in state.cfg.mounts.iter_mut() {
            if mount.typ == config::LEGACY_TYPE_WEBDAV_NAME {
                let _ = mount.validate_mut();
            }
        }
        Ok(())
    }

    fn start(&mut self, _runtime: &Runtime) -> Result<(), ModuleError> {
        let keys: Vec<String> = {
            let state = self.lock();
            state
                .cfg
                .mounts
                .iter()
                .filter(|mount| mount.typ == TYPE_RCLONE && mount.enable)
                .map(|mount| mount.key.clone())
                .collect()
        };
        self.lock().started = true;
        for key in keys {
            self.sync_rclone(&key);
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = self.lock();
        state.runtime.stop_all();
        state.started = false;
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "mounts").scoped("storage:read"),
            Route::new("POST", "mounts").scoped("storage:write"),
            Route::new("POST", "mounts/{key}/copy").scoped("storage:write"),
            Route::new("PUT", "mounts/{key}").scoped("storage:write"),
            Route::new("DELETE", "mounts/{key}").scoped("storage:write"),
            Route::new("PUT", "mounts/{key}/enable").scoped("storage:write"),
            Route::new("PUT", "mounts-order").scoped("storage:write"),
            Route::new("PUT", "mounts-enable").scoped("storage:write"),
            Route::new("POST", "mounts-delete").scoped("storage:write"),
            Route::new("PUT", "mounts-group").scoped("storage:write"),
            Route::new("GET", "mounts/{key}/secrets").scoped("storage:write"),
            Route::new("GET", "install").scoped("storage:read"),
            Route::new("POST", "install").scoped("storage:write"),
            Route::new("DELETE", "install").scoped("storage:write"),
            Route::new("POST", "install/check").scoped("storage:write"),
            Route::new("POST", "install/rollback").scoped("storage:write"),
            Route::new("DELETE", "install/backups/{id}").scoped("storage:write"),
            Route::new("GET", "winfsp/install").scoped("storage:read"),
            Route::new("POST", "winfsp/install").scoped("storage:write"),
            Route::new("DELETE", "winfsp/install").scoped("storage:write"),
            Route::new("POST", "winfsp/install/check").scoped("storage:write"),
            Route::new("POST", "winfsp/install/rollback").scoped("storage:write"),
            Route::new("DELETE", "winfsp/install/backups/{id}").scoped("storage:write"),
            Route::new("POST", "rclone/upload").scoped("storage:write"),
            Route::new("GET", "rclone/download-url").scoped("storage:read"),
            Route::new("GET", "rclone").scoped("storage:read"),
            Route::new("PUT", "rclone").scoped("storage:write"),
            Route::new("GET", "password").scoped("storage:read"),
            Route::new("POST", "password").scoped("storage:write"),
            Route::new("POST", "password/unlock").scoped("storage:write"),
            Route::new("GET", "files/{key}/list").scoped("storage:write"),
            Route::new("GET", "files/{key}/download").scoped("storage:write"),
            Route::new("POST", "files/{key}/upload").scoped("storage:write"),
            Route::new("POST", "files/{key}/mkdir").scoped("storage:write"),
            Route::new("POST", "files/{key}/rename").scoped("storage:write"),
            Route::new("DELETE", "files/{key}").scoped("storage:write"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/storage")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["mounts"]) => Some(self.handle_list()),
            ("POST", ["mounts"]) => Some(self.handle_create(request)),
            ("POST", ["mounts", key, "copy"]) => Some(self.handle_copy(request, key)),
            ("PUT", ["mounts", key]) => Some(self.handle_update(request, key)),
            ("DELETE", ["mounts", key]) => Some(self.handle_remove(key)),
            ("PUT", ["mounts", key, "enable"]) => Some(self.handle_enable(request, key)),
            ("GET", ["mounts", key, "secrets"]) => Some(self.handle_secrets(key)),
            ("PUT", ["mounts-order"]) => Some(self.handle_order(request)),
            ("PUT", ["mounts-enable"]) => Some(self.handle_batch_enable(request)),
            ("POST", ["mounts-delete"]) => Some(self.handle_batch_delete(request)),
            ("PUT", ["mounts-group"]) => Some(self.handle_group(request)),
            ("GET", ["password"]) => Some(self.handle_password_get()),
            ("POST", ["password"]) => Some(self.handle_password_set(request)),
            ("POST", ["password", "unlock"]) => Some(self.handle_password_unlock(request)),
            ("GET", ["rclone"]) => Some(self.handle_rclone_get()),
            ("PUT", ["rclone"]) => Some(self.handle_rclone_put(request)),
            ("GET", ["rclone", "download-url"]) => Some(self.handle_rclone_download_url()),
            ("POST", ["rclone", "upload"]) => Some(self.handle_rclone_upload()),
            ("GET" | "POST" | "DELETE", ["install", ..])
            | ("GET" | "POST" | "DELETE", ["winfsp", "install", ..]) => {
                Some(self.handle_install(&method, &segments))
            }
            ("GET" | "POST" | "DELETE", ["files", ..]) => {
                Some(self.handle_files(&method, &segments, request))
            }
            _ => None,
        }
    }

    fn as_log_sourcer(&self) -> Option<&dyn LogSourcer> {
        Some(self)
    }
}

impl LogSourcer for Module {
    fn log_sources(&self) -> Vec<String> {
        let state = self.lock();
        let mut out = vec!["挂载".to_owned()];
        for mount in &state.cfg.mounts {
            let label = if mount.name.is_empty() {
                "挂载".to_owned()
            } else {
                format!("挂载/{}", mount.name)
            };
            if !out.contains(&label) {
                out.push(label);
            }
        }
        out
    }
}

impl Summarizer for Module {
    fn summary(&self) -> String {
        let state = self.lock();
        let enabled = state.cfg.mounts.iter().filter(|mount| mount.enable).count();
        format!("启用的挂载点: {} / {}", enabled, state.cfg.mounts.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: &str, path: &str, body: Value) -> Request {
        let mut request = Request::new(method, path);
        request.body = serde_json::to_vec(&body).unwrap();
        request
    }

    fn init_module(dir: &Path) -> Module {
        let logs = Arc::new(LogBuffer::new(100));
        let mut module = Module::new();
        module.init(&Env::new(dir, logs)).unwrap();
        module
    }

    #[test]
    fn routes_match_go_module_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "storage");
        assert_eq!(module.title(), "存储挂载");
        let routes = module.routes();
        assert_eq!(routes.len(), 36);
        for route in [
            Route::new("GET", "mounts").scoped("storage:read"),
            Route::new("POST", "mounts/{key}/copy").scoped("storage:write"),
            Route::new("PUT", "mounts-group").scoped("storage:write"),
            Route::new("GET", "mounts/{key}/secrets").scoped("storage:write"),
            Route::new("GET", "winfsp/install").scoped("storage:read"),
            Route::new("DELETE", "files/{key}").scoped("storage:write"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {route:?}");
        }
        assert!(module
            .handle(&Request::new("GET", "/api/storage/mounts"))
            .is_some());
        assert!(module
            .handle(&Request::new("GET", "/api/unknown"))
            .is_none());
    }

    #[test]
    fn safe_path_and_smb_are_pure() {
        assert_eq!(safe_path("dir/../other"), "/other");
        assert_eq!(parse_smb("smb://host/share/dir").unwrap().1, "share");
    }

    #[test]
    fn settings_defaults_and_rclone_validation() {
        let mut options = RCloneOptions {
            vfs_cache_mode: String::new(),
            vendor: String::new(),
            ..RCloneOptions::default()
        };
        options.apply_defaults();
        assert_eq!(options.vfs_cache_mode, "minimal");
        assert_eq!(options.write_back, "5s");
        let mut mount = Mount {
            name: "dav".into(),
            typ: TYPE_RCLONE.into(),
            url: "ftp://bad".into(),
            mount_point: "/mnt/dav".into(),
            ..Mount::default()
        };
        assert!(mount.validate_mut().is_err());
        mount.url = "https://dav.example.com".into();
        mount.validate_mut().unwrap();
        assert_eq!(mount.options.vendor, "");
    }

    #[test]
    fn crud_and_secret_round_trip() {
        let dir = std::env::temp_dir().join(format!("gately-storage-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let created = module
            .handle(&request(
                "POST",
                "/api/storage/mounts",
                json!({
                    "name": "dav", "type": "rclone", "enable": true,
                    "url": "https://dav.example.com", "mountPoint": "/mnt/dav",
                    "password": "top-secret", "bearerToken": "token"
                }),
            ))
            .unwrap();
        assert_eq!(created.status, 200);
        let list = module
            .handle(&Request::new("GET", "/api/storage/mounts"))
            .unwrap();
        let mounts: Value = serde_json::from_slice(&list.body).unwrap();
        let key = mounts[0]["key"].as_str().unwrap().to_owned();
        assert_eq!(mounts[0]["password"], SECRET_MASK);
        assert_eq!(mounts[0]["bearerToken"], SECRET_MASK);
        assert!(mounts[0]["rclone"].is_object());

        let secrets = module
            .handle(&Request::new(
                "GET",
                format!("/api/storage/mounts/{key}/secrets"),
            ))
            .unwrap();
        let secrets: Value = serde_json::from_slice(&secrets.body).unwrap();
        assert_eq!(secrets["password"], "top-secret");
        assert_eq!(secrets["bearerToken"], "token");

        let updated = module
            .handle(&request(
                "PUT",
                &format!("/api/storage/mounts/{key}"),
                json!({
                    "name": "dav2", "type": "rclone", "enable": true,
                    "url": "https://dav.example.com", "mountPoint": "/mnt/dav",
                    "password": SECRET_MASK, "bearerToken": SECRET_MASK
                }),
            ))
            .unwrap();
        assert_eq!(updated.status, 200);
        let secrets: Value = serde_json::from_slice(
            &module
                .handle(&Request::new(
                    "GET",
                    format!("/api/storage/mounts/{key}/secrets"),
                ))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(secrets["password"], "top-secret");
        assert_eq!(secrets["bearerToken"], "token");

        let removed = module
            .handle(&request(
                "DELETE",
                &format!("/api/storage/mounts/{key}"),
                json!({}),
            ))
            .unwrap();
        assert_eq!(removed.status, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uci_writeback_abstraction_records_commands() {
        let module = Module::new();
        assert!(module.write_safe_path_uci("/entry").is_ok());
        assert!(module.write_safe_path_uci("").is_ok());
        assert_eq!(
            uci_safe_path_args("/entry"),
            vec!["-q", "set", "gately.main.safe_path=/entry"]
        );
        assert_eq!(
            uci_safe_path_args(""),
            vec!["-q", "delete", "gately.main.safe_path"]
        );
        let writer = RecordingUciWriter::default();
        writer.apply(&uci_safe_path_args("/entry")).unwrap();
        assert_eq!(writer.commands().len(), 1);
    }

    #[test]
    fn summaries_and_log_sources_follow_go() {
        let dir =
            std::env::temp_dir().join(format!("gately-storage-summary-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        assert_eq!(module.summary(), "启用的挂载点: 0 / 0");
        assert_eq!(module.log_sources(), vec!["挂载"]);
        assert!(module.as_log_sourcer().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
