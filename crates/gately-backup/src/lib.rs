//! Go `internal/modules/backup` 的 Rust 实现：目标 CRUD、设置与口令脱敏、
//! 备份执行状态机、本地备份列表与下载，以及来自通知中心的邮件渠道视图。

mod config;
mod runtime;

pub use config::{
    backup_name, format_time, is_backup_name, keep_secret, mask, pick, validate_download_name,
    validate_schedule, BackupResult, BackupStatus, FileConfig, LocalFile, Settings, SettingsView,
    Target, DEFAULT_KEEP, DEFAULT_SCHEDULE, KIND_MAIL, KIND_MOUNT, MAX_KEEP, SECRET_MASK,
};
#[allow(deprecated)]
pub use runtime::{
    build_archive, build_placeholder, local_dir, local_files, next_run, run_backup, MailSender,
    StorageBridge,
};

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{Env, Module as ModuleTrait, ModuleError, Request, Response, Route, Runtime};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

const ID: &str = "backup";
const TITLE: &str = "配置备份";
const MAX_TARGETS: usize = 500;

#[derive(Default)]
struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    config_dir: Option<PathBuf>,
    cfg: FileConfig,
    status: BackupStatus,
    running: bool,
    storage: Option<Arc<dyn StorageBridge>>,
    mail: Option<Arc<dyn MailSender>>,
    label: String,
}

/// 配置备份模块。存储写入与邮件发送通过端口注入，默认只启用本地备份。
#[derive(Clone)]
pub struct Module {
    state: Arc<Mutex<State>>,
    counter: Arc<AtomicU64>,
}

impl Default for Module {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            counter: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl Module {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_storage(&mut self, storage: Arc<dyn StorageBridge>) {
        self.lock().storage = Some(storage);
    }

    pub fn set_mail(&mut self, mail: Arc<dyn MailSender>) {
        self.lock().mail = Some(mail);
    }

    pub fn set_label(&mut self, label: impl Into<String>) {
        self.lock().label = label.into();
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
        format!("bk{nanos:x}{counter:x}")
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
        state
            .cfg
            .targets
            .iter()
            .position(|target| target.key == key)
    }

    fn view(state: &State) -> SettingsView {
        let mut view = state.cfg.settings.masked();
        view.effective_name = state.label.clone();
        view
    }

    fn reschedule_locked(state: &mut State) {
        state.status.next_run = if state.cfg.settings.enable {
            next_run(&state.cfg.settings.schedule, SystemTime::now())
        } else {
            None
        };
    }

    fn handle_target_list(&self) -> Response {
        let state = self.lock();
        json_response(json!(state.cfg.targets))
    }

    fn handle_target_create(&self, request: &Request) -> Response {
        let mut target = match parse_body::<Target>(request) {
            Ok(target) => target,
            Err(response) => return response,
        };
        if target.key.trim().is_empty() {
            target.key = self.new_key();
        }
        if let Err(error) = target.validate_mut() {
            return json_error(400, error);
        }
        let mut state = self.lock();
        if state.cfg.targets.len() >= MAX_TARGETS {
            return json_error(400, "备份目的地数量已达上限");
        }
        if Self::position(&state, &target.key).is_some() {
            target.key = self.new_key();
        }
        state.cfg.targets.push(target.clone());
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.targets.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!(target))
    }

    fn handle_target_update(&self, request: &Request, key: &str) -> Response {
        let mut updated = match parse_body::<Target>(request) {
            Ok(target) => target,
            Err(response) => return response,
        };
        let mut state = self.lock();
        let Some(position) = Self::position(&state, key) else {
            return json_error(404, "备份目的地不存在");
        };
        let old = state.cfg.targets[position].clone();
        updated.key = key.to_owned();
        if let Err(error) = updated.validate_mut() {
            return json_error(400, error);
        }
        let _ = old;
        state.cfg.targets[position] = updated.clone();
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.targets[position] = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!(updated))
    }

    fn handle_target_copy(&self, request: &Request, key: &str) -> Response {
        let mut copied = match parse_body::<Target>(request) {
            Ok(target) => target,
            Err(response) => return response,
        };
        let mut state = self.lock();
        if Self::position(&state, key).is_none() {
            return json_error(404, "备份目的地不存在");
        }
        if state.cfg.targets.len() >= MAX_TARGETS {
            return json_error(400, "备份目的地数量已达上限");
        }
        copied.key = self.new_key();
        if let Err(error) = copied.validate_mut() {
            return json_error(400, error);
        }
        state.cfg.targets.push(copied.clone());
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.targets.pop();
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!(copied))
    }

    fn handle_target_remove(&self, key: &str) -> Response {
        let mut state = self.lock();
        let Some(position) = Self::position(&state, key) else {
            return json_error(404, "备份目的地不存在");
        };
        let old = state.cfg.targets.remove(position);
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.targets.insert(position, old);
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_target_enable(&self, request: &Request, key: &str) -> Response {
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
            return json_error(404, "备份目的地不存在");
        };
        let old = state.cfg.targets[position].enable;
        state.cfg.targets[position].enable = body.enable;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.targets[position].enable = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!(state.cfg.targets[position].clone()))
    }

    fn handle_target_order(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct KeysRequest {
            keys: Vec<String>,
        }
        let keys = match parse_body::<KeysRequest>(request) {
            Ok(body) => body.keys,
            Err(response) => return response,
        };
        let mut state = self.lock();
        let old = state.cfg.targets.clone();
        let mut ordered = Vec::with_capacity(old.len());
        for key in &keys {
            if let Some(position) = old.iter().position(|target| &target.key == key) {
                ordered.push(old[position].clone());
            }
        }
        for target in &old {
            if !keys.iter().any(|key| key == &target.key) {
                ordered.push(target.clone());
            }
        }
        state.cfg.targets = ordered;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.targets = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_target_batch_enable(&self, request: &Request) -> Response {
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
        let mut state = self.lock();
        for target in state.cfg.targets.iter_mut() {
            if body.keys.iter().any(|key| key == &target.key) {
                target.enable = body.enable;
            }
        }
        if let Err(error) = Self::save_locked(&state) {
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_target_batch_delete(&self, request: &Request) -> Response {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct KeysRequest {
            keys: Vec<String>,
        }
        let keys = match parse_body::<KeysRequest>(request) {
            Ok(body) => body.keys,
            Err(response) => return response,
        };
        let mut state = self.lock();
        let old = state.cfg.targets.clone();
        state
            .cfg
            .targets
            .retain(|target| !keys.iter().any(|key| key == &target.key));
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.targets = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        json_response(json!({"ok": true}))
    }

    fn handle_get_settings(&self) -> Response {
        json_response(json!(Self::view(&self.lock())))
    }

    fn handle_put_settings(&self, request: &Request) -> Response {
        let mut settings = match parse_body::<Settings>(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        let mut state = self.lock();
        settings.merge_secret(&state.cfg.settings);
        if let Err(error) = settings.validate_mut() {
            return json_error(400, error);
        }
        let old = state.cfg.settings.clone();
        state.cfg.settings = settings;
        if let Err(error) = Self::save_locked(&state) {
            state.cfg.settings = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::reschedule_locked(&mut state);
        json_response(json!(Self::view(&state)))
    }

    fn handle_secrets(&self) -> Response {
        json_response(json!({"password": self.lock().cfg.settings.password}))
    }

    fn handle_run(&self) -> Response {
        let (config_dir, settings, targets, label) = {
            let state = self.lock();
            if state.running {
                let mut status = state.status.clone();
                status.running = true;
                return json_response(json!(status));
            }
            (
                state.config_dir.clone(),
                state.cfg.settings.clone(),
                state.cfg.targets.clone(),
                state.label.clone(),
            )
        };
        let Some(config_dir) = config_dir else {
            return json_error(500, "模块尚未初始化");
        };
        let now = SystemTime::now();
        let storage = self.lock().storage.clone();
        let mail = self.lock().mail.clone();
        let storage_ref = storage.as_deref();
        let mail_ref = mail.as_deref();
        {
            let mut state = self.lock();
            state.running = true;
            state.status.running = true;
        }
        let mut status = run_backup(
            &config_dir,
            &settings,
            &targets,
            &label,
            storage_ref,
            mail_ref,
            now,
        );
        let mut state = self.lock();
        state.running = false;
        status.running = false;
        status.manual = true;
        status.last_run = Some(format_time(now));
        state.status = status.clone();
        Self::reschedule_locked(&mut state);
        drop(state);
        json_response(json!(status))
    }

    fn handle_status(&self) -> Response {
        let state = self.lock();
        let mut status = state.status.clone();
        status.running = state.running;
        json_response(json!(status))
    }

    fn handle_mounts(&self) -> Response {
        let Some(config_dir) = self.lock().config_dir.clone() else {
            return json_response(json!([]));
        };
        let Ok(store) = Store::open(&config_dir) else {
            return json_response(json!([]));
        };
        let Ok(bytes) = store.load_raw("storage") else {
            return json_response(json!([]));
        };
        let Some(bytes) = bytes else {
            return json_response(json!([]));
        };
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct StorageConfig {
            mounts: Vec<MountRef>,
        }
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct MountRef {
            key: String,
            name: String,
            enable: bool,
        }
        let Ok(cfg) = serde_json::from_slice::<StorageConfig>(&bytes) else {
            return json_response(json!([]));
        };
        let mounts: Vec<Value> = cfg
            .mounts
            .into_iter()
            .filter(|mount| mount.enable)
            .map(|mount| json!({"key": mount.key, "name": mount.name}))
            .collect();
        json_response(Value::Array(mounts))
    }

    fn handle_mail_channels(&self) -> Response {
        let Some(config_dir) = self.lock().config_dir.clone() else {
            return json_response(json!([]));
        };
        let Ok(store) = Store::open(&config_dir) else {
            return json_response(json!([]));
        };
        let Ok(Some(bytes)) = store.load_raw("notify") else {
            return json_response(json!([]));
        };
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct NotifyConfig {
            channels: Vec<gately_notify::Channel>,
        }
        let Ok(cfg) = serde_json::from_slice::<NotifyConfig>(&bytes) else {
            return json_response(json!([]));
        };
        let channels: Vec<Value> = cfg
            .channels
            .into_iter()
            .filter(|channel| channel.kind == gately_notify::KIND_SMTP && channel.enable)
            .map(|channel| {
                let view = gately_notify::channel_view(&channel);
                json!({
                    "key": view.channel.key,
                    "name": view.channel.name,
                    "to": view.channel.target,
                })
            })
            .collect();
        json_response(Value::Array(channels))
    }

    fn handle_local_list(&self) -> Response {
        let Some(config_dir) = self.lock().config_dir.clone() else {
            return json_response(json!([]));
        };
        json_response(json!(local_files(&config_dir)))
    }

    fn handle_local_download(&self, name: &str) -> Response {
        if let Err(error) = validate_download_name(name) {
            return json_error(400, error);
        }
        let Some(config_dir) = self.lock().config_dir.clone() else {
            return json_error(500, "模块尚未初始化");
        };
        match std::fs::read(local_dir(&config_dir).join(name)) {
            Ok(data) => {
                let mut response = Response::new(200, data);
                response
                    .headers
                    .push(("content-type".into(), "application/octet-stream".into()));
                response.headers.push((
                    "content-disposition".into(),
                    format!("attachment; filename=\"{name}\""),
                ));
                response
                    .headers
                    .push(("cache-control".into(), "no-store".into()));
                response
            }
            Err(_) => json_error(404, "备份不存在"),
        }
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
        cfg.settings.validate_mut().map_err(ModuleError)?;
        let mut state = self.lock();
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.config_dir = Some(env.config_dir.clone());
        state.cfg = cfg;
        Ok(())
    }

    fn start(&mut self, _runtime: &Runtime) -> Result<(), ModuleError> {
        let mut state = self.lock();
        Self::reschedule_locked(&mut state);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        self.lock().status.next_run = None;
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "targets").scoped("backup:read"),
            Route::new("POST", "targets").scoped("backup:write"),
            Route::new("POST", "targets/{key}/copy").scoped("backup:write"),
            Route::new("PUT", "targets/{key}").scoped("backup:write"),
            Route::new("DELETE", "targets/{key}").scoped("backup:write"),
            Route::new("PUT", "targets/{key}/enable").scoped("backup:write"),
            Route::new("PUT", "targets-order").scoped("backup:write"),
            Route::new("PUT", "targets-enable").scoped("backup:write"),
            Route::new("POST", "targets-delete").scoped("backup:write"),
            Route::new("GET", "settings").scoped("backup:read"),
            Route::new("PUT", "settings").scoped("backup:write"),
            Route::new("GET", "secrets").scoped("!denied"),
            Route::new("POST", "run").scoped("backup:write"),
            Route::new("GET", "status").scoped("backup:read"),
            Route::new("GET", "mounts").scoped("backup:read"),
            Route::new("GET", "mail-channels").scoped("backup:read"),
            Route::new("GET", "local").scoped("!denied"),
            Route::new("GET", "local/{name}").scoped("!denied"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/backup")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|segment| !segment.is_empty())
            .collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["targets"]) => Some(self.handle_target_list()),
            ("POST", ["targets"]) => Some(self.handle_target_create(request)),
            ("POST", ["targets", key, "copy"]) => Some(self.handle_target_copy(request, key)),
            ("PUT", ["targets", key]) => Some(self.handle_target_update(request, key)),
            ("DELETE", ["targets", key]) => Some(self.handle_target_remove(key)),
            ("PUT", ["targets", key, "enable"]) => Some(self.handle_target_enable(request, key)),
            ("PUT", ["targets-order"]) => Some(self.handle_target_order(request)),
            ("PUT", ["targets-enable"]) => Some(self.handle_target_batch_enable(request)),
            ("POST", ["targets-delete"]) => Some(self.handle_target_batch_delete(request)),
            ("GET", ["settings"]) => Some(self.handle_get_settings()),
            ("PUT", ["settings"]) => Some(self.handle_put_settings(request)),
            ("GET", ["secrets"]) => Some(self.handle_secrets()),
            ("POST", ["run"]) => Some(self.handle_run()),
            ("GET", ["status"]) => Some(self.handle_status()),
            ("GET", ["mounts"]) => Some(self.handle_mounts()),
            ("GET", ["mail-channels"]) => Some(self.handle_mail_channels()),
            ("GET", ["local"]) => Some(self.handle_local_list()),
            ("GET", ["local", name]) => Some(self.handle_local_download(name)),
            _ => None,
        }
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

    fn init_module(dir: &std::path::Path) -> Module {
        let logs = Arc::new(LogBuffer::new(100));
        let mut module = Module::new();
        module.init(&Env::new(dir, logs)).unwrap();
        module
    }

    #[test]
    fn routes_match_go_module_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "backup");
        assert_eq!(module.title(), "配置备份");
        let routes = module.routes();
        assert_eq!(routes.len(), 18);
        for route in [
            Route::new("GET", "targets").scoped("backup:read"),
            Route::new("POST", "targets-delete").scoped("backup:write"),
            Route::new("GET", "secrets").scoped("!denied"),
            Route::new("POST", "run").scoped("backup:write"),
            Route::new("GET", "mail-channels").scoped("backup:read"),
            Route::new("GET", "local/{name}").scoped("!denied"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {route:?}");
        }
        assert!(module
            .handle(&Request::new("GET", "/api/backup/status"))
            .is_some());
        assert!(module
            .handle(&Request::new("GET", "/api/unknown"))
            .is_none());
    }

    #[test]
    fn settings_view_masks_and_keeps_password() {
        let dir =
            std::env::temp_dir().join(format!("gately-backup-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let first = module
            .handle(&request(
                "PUT",
                "/api/backup/settings",
                json!({"enable": true, "schedule": "@daily", "keep": 5, "password": "top-secret"}),
            ))
            .unwrap();
        assert_eq!(first.status, 200);
        let view: Value = serde_json::from_slice(&first.body).unwrap();
        assert_eq!(view["password"], SECRET_MASK);
        assert_eq!(view["hasPassword"], true);
        assert_eq!(view["keep"], 5);

        let second = module
            .handle(&request(
                "PUT",
                "/api/backup/settings",
                json!({"enable": true, "schedule": "@daily", "keep": 5, "password": SECRET_MASK}),
            ))
            .unwrap();
        assert_eq!(second.status, 200);
        let secrets: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/backup/secrets"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(secrets["password"], "top-secret");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn target_crud_round_trip() {
        let dir = std::env::temp_dir().join(format!("gately-backup-target-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let created = module
            .handle(&request(
                "POST",
                "/api/backup/targets",
                json!({"name": "nas", "enable": true, "mount": "store1", "dir": "/bak"}),
            ))
            .unwrap();
        assert_eq!(created.status, 200);
        let list: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/backup/targets"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(list.as_array().unwrap().len(), 1);
        let key = list[0]["key"].as_str().unwrap().to_owned();
        assert_eq!(list[0]["kind"], KIND_MOUNT);
        let updated = module
            .handle(&request(
                "PUT",
                &format!("/api/backup/targets/{key}"),
                json!({"name": "nas2", "enable": false, "mount": "store1"}),
            ))
            .unwrap();
        assert_eq!(updated.status, 200);
        let removed = module
            .handle(&request(
                "DELETE",
                &format!("/api/backup/targets/{key}"),
                json!({}),
            ))
            .unwrap();
        assert_eq!(removed.status, 200);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_produces_status_and_local_files() {
        let dir = std::env::temp_dir().join(format!("gately-backup-run-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let status: Value = serde_json::from_slice(
            &module
                .handle(&request("POST", "/api/backup/run", json!({})))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(status["manual"], true);
        assert_eq!(status["results"][0]["ok"], true);
        assert!(status["lastRun"].is_string());
        let files: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/backup/local"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(files.as_array().unwrap().len(), 1);
        let name = files[0]["name"].as_str().unwrap();
        let downloaded = module
            .handle(&Request::new("GET", format!("/api/backup/local/{name}")))
            .unwrap();
        assert_eq!(downloaded.status, 200);
        assert!(!downloaded.body.is_empty());
        assert!(
            downloaded.body.starts_with(b"PK"),
            "下载到本地的备份必须是真实 ZIP 归档"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mounts_and_mail_channels_come_from_sibling_configs() {
        let dir = std::env::temp_dir().join(format!("gately-backup-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        std::fs::write(
            dir.join("storage.json"),
            r#"{"mounts":[{"key":"s1","name":"nas","enable":true},{"key":"s2","name":"off","enable":false}]}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("notify.json"),
            r#"{"channels":[{"key":"m1","name":"邮箱","enable":true,"kind":"smtp","target":"a@b.c"},{"key":"t1","name":"tg","enable":true,"kind":"telegram"}]}"#,
        )
        .unwrap();
        let mounts: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/backup/mounts"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(mounts.as_array().unwrap().len(), 1);
        assert_eq!(mounts[0]["key"], "s1");
        let channels: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/backup/mail-channels"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(channels.as_array().unwrap().len(), 1);
        assert_eq!(channels[0]["to"], "a@b.c");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn schedule_and_next_run_are_deterministic() {
        assert!(validate_schedule("0 3 * * *").is_ok());
        assert!(validate_schedule("@daily").is_ok());
        assert!(validate_schedule("nope").is_err());
        let now = UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        assert!(next_run("@daily", now).is_some());
        assert!(next_run("* * * * *", now).is_none());
    }
}
