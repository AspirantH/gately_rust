//! Go `internal/modules/ftp` 的 Rust 实现：单例设置、用户列表、共享用户与运行状态视图。
//! 协议服务本身以配置 + 启动状态机表示，不内置完整的 FTP 文件系统服务器。

mod config;
mod lucky;

pub use config::{
    count_shared, inside_dir, is_abs_path, keep_secrets, mask, normalize_remark, password_changed,
    shape, user_passwords, validate_mounts, validate_shared, Mount, Settings, SharedFile, User,
    DEFAULT_PORT, SECRET_MASK, TLSIMPLICIT, TLSMANDATORY, TLSOPTIONAL,
};
pub use lucky::{convert_file_users, convert_lucky_document, LuckyOptions, LuckyReport};

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{Env, Module as ModuleTrait, ModuleError, Request, Response, Route, Runtime};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex, MutexGuard};

const ID: &str = "ftp";
const TITLE: &str = "FTP 服务";

#[derive(Default)]
struct State {
    store: Option<Store>,
    logs: Option<Arc<LogBuffer>>,
    settings: Settings,
    started: bool,
    running: bool,
    error: String,
    shared: SharedFile,
}

/// FTP 模块；registry 以 `gately_ftp::Module::new()` 构造。
#[derive(Clone)]
pub struct Module {
    state: Arc<Mutex<State>>,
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
        }
    }

    fn lock(state: &Arc<Mutex<State>>) -> MutexGuard<'_, State> {
        state.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn log(state: &State, message: impl Into<String>) {
        if let Some(logs) = &state.logs {
            logs.push("info", ID, message.into());
        }
    }

    fn save_locked(state: &State) -> Result<(), String> {
        let Some(store) = &state.store else {
            return Ok(());
        };
        let mut bytes = serde_json::to_vec_pretty(&state.settings).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        store.save_raw(ID, &bytes).map_err(|error| error.0)
    }

    fn load_shared(store: &Store) -> SharedFile {
        match store.load_or_empty("fileusers") {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
            Err(_) => SharedFile::default(),
        }
    }

    fn save_shared(store: &Store, shared: &SharedFile) -> Result<(), String> {
        let mut bytes = serde_json::to_vec_pretty(shared).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        store.save_raw("fileusers", &bytes).map_err(|error| error.0)
    }

    fn refresh_locked(state: &mut State) {
        if !state.started || !state.settings.enable {
            state.running = false;
            state.error.clear();
            return;
        }
        let mut settings = state.settings.clone();
        match settings.validate() {
            Ok(()) => {
                state.running = true;
                state.error.clear();
            }
            Err(error) => {
                state.running = false;
                state.error = error;
            }
        }
    }

    fn shared_view(shared: &SharedFile) -> Value {
        let mut out = Map::new();
        out.insert(
            "users".into(),
            serde_json::to_value(config::masked_shared(&shared.users)).unwrap_or(Value::Null),
        );
        out.insert("selfService".into(), Value::Bool(shared.self_service));
        if shared.users.is_empty() {
            // 空列表保持与 Go 一致：不返回 error 字段（配置无效时由 PUT 拒绝）。
        }
        Value::Object(out)
    }

    fn handle_settings(&self, request: &Request) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let state = Self::lock(&self.state);
            return Response::json(
                200,
                state.settings.view(state.running, &state.error).to_string(),
            );
        }
        let mut settings: Settings = match parse_body(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        config::keep_secrets(&state.settings.users, &mut settings.users);
        if let Err(error) = settings.validate() {
            return json_error(400, error);
        }
        if settings.enable
            && settings.users.is_empty()
            && settings.shared_users
            && state
                .store
                .as_ref()
                .map(Self::load_shared)
                .is_some_and(|shared| {
                    count_shared(
                        &settings
                            .users
                            .iter()
                            .map(|u| u.name.clone())
                            .collect::<Vec<_>>(),
                        &shared.users,
                        false,
                    ) == 0
                })
        {
            return json_error(400, "启用 FTP 时至少添加一个用户");
        }
        if let Err(error) = settings.check_dirs(state.store.as_ref().map(Store::dir)) {
            return json_error(400, error);
        }
        let old = state.settings.clone();
        state.settings = settings;
        if let Err(error) = Self::save_locked(&state) {
            state.settings = old;
            return json_error(500, format!("保存失败: {error}"));
        }
        Self::refresh_locked(&mut state);
        Self::log(&state, "FTP 设置已保存");
        json_response(json!({
            "running": state.running,
            "error": state.error,
        }))
    }

    fn handle_settings_secrets(&self) -> Response {
        let state = Self::lock(&self.state);
        json_response(Value::Object(user_passwords(&state.settings.users)))
    }

    fn handle_shared_users(&self, request: &Request) -> Response {
        let mut state = Self::lock(&self.state);
        if request.method.eq_ignore_ascii_case("GET") {
            let shared = state
                .store
                .as_ref()
                .map(Self::load_shared)
                .unwrap_or_else(|| state.shared.clone());
            state.shared = shared.clone();
            return json_response(Self::shared_view(&shared));
        }
        #[derive(Default, Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        struct Body {
            #[serde(default)]
            users: Vec<User>,
            #[serde(default)]
            self_service: Option<bool>,
        }
        let mut body: Body = match parse_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let old = state.shared.clone();
        config::keep_secrets(&old.users, &mut body.users);
        if let Err(error) = validate_shared(&mut body.users) {
            return json_error(400, error);
        }
        if state.settings.enable
            && state.settings.users.is_empty()
            && state.settings.shared_users
            && body.users.is_empty()
        {
            return json_error(400, "FTP 已启用且只使用共享用户，至少保留一个共享用户");
        }
        let updated = SharedFile {
            users: body.users,
            self_service: body.self_service.unwrap_or(old.self_service),
        };
        if let Some(store) = &state.store {
            if let Err(error) = Self::save_shared(store, &updated) {
                return json_error(500, format!("保存失败: {error}"));
            }
        }
        state.shared = updated.clone();
        Self::refresh_locked(&mut state);
        json_response(Self::shared_view(&updated))
    }
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

fn json_error(status: u16, message: impl Into<String>) -> Response {
    Response::json(status, json!({"error": message.into()}).to_string())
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
        let mut settings: Settings =
            serde_json::from_slice(&bytes).unwrap_or_else(|_| Settings::default());
        settings.normalize();
        let shared = Self::load_shared(&store);
        let mut state = Self::lock(&self.state);
        state.store = Some(store);
        state.logs = Some(Arc::clone(&env.logs));
        state.settings = settings;
        state.shared = shared;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        let _ = runtime;
        let mut state = Self::lock(&self.state);
        state.started = true;
        Self::refresh_locked(&mut state);
        // 被动端口范围登记给入侵防护，避免数据连接被当作端口扫描；未指定范围时标记为动态端口。
        if state.running && state.settings.passive_start != 0 {
            gately_openports::set(
                ID,
                gately_openports::Entry {
                    ranges: vec![gately_openports::Range {
                        lo: state.settings.passive_start as u16,
                        hi: state.settings.passive_end as u16,
                    }],
                    dynamic: false,
                },
            );
        } else if state.running {
            gately_openports::set(
                ID,
                gately_openports::Entry {
                    ranges: Vec::new(),
                    dynamic: true,
                },
            );
        }
        Self::log(&state, "FTP 服务已启动");
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.started = false;
        state.running = false;
        state.error.clear();
        gately_openports::clear(ID);
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "settings").scoped("ftp:read"),
            Route::new("GET", "settings/secrets").scoped("ftp:write"),
            Route::new("GET", "shared-users").scoped("ftp:read"),
            Route::new("PUT", "shared-users").scoped("ftp:write"),
            Route::new("PUT", "settings").scoped("ftp:write"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/ftp")?;
        let method = request.method.to_ascii_uppercase();
        let segments: Vec<&str> = path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        match (method.as_str(), segments.as_slice()) {
            ("GET", ["settings"]) | ("PUT", ["settings"]) => Some(self.handle_settings(request)),
            ("GET", ["settings", "secrets"]) => Some(self.handle_settings_secrets()),
            ("GET" | "PUT", ["shared-users"]) => Some(self.handle_shared_users(request)),
            _ => None,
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

    #[test]
    fn id_title_and_routes_match_go_contract() {
        let module = Module::new();
        assert_eq!(module.id(), "ftp");
        assert_eq!(module.title(), "FTP 服务");
        let routes = module.routes();
        assert_eq!(routes.len(), 5);
        let keys: Vec<String> = routes
            .iter()
            .map(|route| format!("{} {}", route.method, route.path))
            .collect();
        assert!(keys.contains(&"GET settings".into()));
        assert!(keys.contains(&"GET settings/secrets".into()));
        assert!(keys.contains(&"GET shared-users".into()));
        assert!(keys.contains(&"PUT shared-users".into()));
        assert!(keys.contains(&"PUT settings".into()));
        assert!(module
            .handle(&Request::new("GET", "/api/unknown"))
            .is_none());
    }

    #[test]
    fn settings_defaults_and_normalize() {
        let mut settings = Settings::default();
        assert_eq!(settings.port, DEFAULT_PORT);
        settings.listen_ip = " [::1] ".into();
        settings.mdns_name = " 客厅 ".into();
        settings.port = 0;
        settings.normalize();
        assert_eq!(settings.listen_ip, "::1");
        assert_eq!(settings.mdns_name, "客厅");
        assert_eq!(settings.port, DEFAULT_PORT);
    }

    #[test]
    fn settings_validate_rejects_bad_values() {
        let mut settings = Settings {
            port: 70000,
            ..Settings::default()
        };
        assert!(settings.validate().is_err());
        settings.port = 18800;
        settings.listen_ip = "bad ip".into();
        assert!(settings.validate().is_err());
        settings.listen_ip.clear();
        settings.mdns_name = "a.b".into();
        assert!(settings.validate().is_err());
    }

    #[test]
    fn settings_validate_users_and_mounts() {
        let mut settings = Settings {
            enable: true,
            users: vec![
                User {
                    name: " alice ".into(),
                    password: "pw".into(),
                    root: "/data".into(),
                    ..User::default()
                },
                User {
                    name: "alice".into(),
                    password: "pw".into(),
                    root: "/data2".into(),
                    ..User::default()
                },
            ],
            ..Settings::default()
        };
        assert!(settings.validate().is_err());
        settings.users[1].name = "bob".into();
        assert!(settings.validate().is_ok());
        settings.users[1].mounts = vec![Mount {
            name: " media ".into(),
            path: " /mnt/media ".into(),
            read_only: true,
        }];
        settings.users[1].root = "/ignored".into();
        settings.users[1].read_only = false;
        settings.validate().unwrap();
        assert_eq!(settings.users[1].name, "bob");
        assert_eq!(settings.users[1].mounts[0].name, "media");
        assert_eq!(settings.users[1].mounts[0].path, "/mnt/media");
        assert!(settings.users[1].root.is_empty());
        assert!(!settings.users[1].read_only);
    }

    #[test]
    fn requires_user_when_enabled() {
        let mut settings = Settings {
            enable: true,
            ..Settings::default()
        };
        assert!(settings.validate().is_err());
        settings.shared_users = true;
        assert!(settings.validate().is_ok());
    }

    #[test]
    fn masks_and_keeps_passwords() {
        assert_eq!(mask(""), "");
        assert_eq!(mask("secret"), SECRET_MASK);
        let old = vec![
            User {
                name: "alice".into(),
                password: "one".into(),
                ..User::default()
            },
            User {
                name: "bob".into(),
                password: "two".into(),
                ..User::default()
            },
        ];
        let mut updated = old.clone();
        for user in &mut updated {
            user.password = SECRET_MASK.into();
        }
        keep_secrets(&old, &mut updated);
        assert_eq!(updated[0].password, "one");
        assert_eq!(updated[1].password, "two");
        // 改名时按位置沿用原密码。
        updated[0].name = "carol".into();
        updated[0].password = SECRET_MASK.into();
        keep_secrets(&old, &mut updated);
        assert_eq!(updated[0].password, "one");
    }

    #[test]
    fn user_passwords_and_shared_helpers() {
        let users = vec![User {
            name: "alice".into(),
            password: "pw".into(),
            ..User::default()
        }];
        let passwords = user_passwords(&users);
        assert_eq!(passwords["alice"], serde_json::Value::String("pw".into()));
        let local = vec!["alice".to_owned()];
        assert_eq!(count_shared(&local, &users, false), 0);
        assert_eq!(count_shared(&[], &users, false), 1);
        let mut same = users.clone();
        same[0].name = "ALICE".into();
        assert_eq!(count_shared(&local, &same, true), 0);
        assert_ne!(shape(&users), shape(&same));
        same[0].name = "alice".into();
        same[0].password = "new".into();
        assert_eq!(shape(&users), shape(&same));
        assert_eq!(password_changed(&users, &same), vec!["alice".to_owned()]);
    }

    #[test]
    fn shared_users_get_put_and_secrets() {
        let dir = std::env::temp_dir().join(format!("gately-ftp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let put = request(
            "PUT",
            "/api/ftp/shared-users",
            json!({"users": [{"name": "guest", "password": "pw", "root": "/data"}], "selfService": true}),
        );
        let response = module.handle(&put).unwrap();
        assert_eq!(response.status, 200);
        let view: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(view["users"][0]["password"], SECRET_MASK);
        assert_eq!(view["selfService"], true);
        let get = module
            .handle(&Request::new("GET", "/api/ftp/shared-users"))
            .unwrap();
        let view: Value = serde_json::from_slice(&get.body).unwrap();
        assert_eq!(view["users"].as_array().unwrap().len(), 1);
        let bad = request(
            "PUT",
            "/api/ftp/shared-users",
            json!({"users": [{"name": "a:b", "password": "pw", "root": "/data"}]}),
        );
        assert_eq!(module.handle(&bad).unwrap().status, 400);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_view_masks_and_state_machine() {
        let dir = std::env::temp_dir().join(format!("gately-ftp-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut module = init_module(&dir);
        let body = json!({
            "enable": true, "port": 18888,
            "users": [{"name": "u", "password": "secret", "root": "/data"}]
        });
        let response = module
            .handle(&request("PUT", "/api/ftp/settings", body))
            .unwrap();
        assert_eq!(response.status, 200);
        let view: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/ftp/settings"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(view["settings"]["users"][0]["password"], SECRET_MASK);
        assert_eq!(view["settings"]["port"], 18888);
        let secrets: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/ftp/settings/secrets"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(secrets["u"], "secret");
        module.start(&Runtime::new()).unwrap();
        assert!(module
            .handle(&Request::new("GET", "/api/ftp/settings"))
            .unwrap()
            .body
            .windows(9)
            .any(|w| w == b"\"running\""));
        module.stop().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lucky_import_maps_fields_and_skips_duplicates() {
        let doc = json!({
            "Conf": {
                "Enable": true,
                "Port": 2121,
                "PassivePortStart": 50000,
                "PassivePortEnd": 50100,
                "TLSRequired": 1,
                "IdleTimeout": 600,
                "ConnectionTimeout": 20,
                "DisableActiveMode": true,
                "Users": [{
                    "Username": "lucky",
                    "Password": "pw",
                    "MountList": [
                        {"Type": "local", "Param": "/srv/movies", "DisplayName": "影视", "Writable": false},
                        {"Type": "store", "Param": "cloud", "DisplayName": "云", "Writable": true}
                    ]
                }]
            }
        });
        let base = Settings {
            listen_ip: "127.0.0.1".into(),
            public_host: "203.0.113.5".into(),
            users: vec![User {
                name: "lucky".into(),
                password: "old".into(),
                root: "/old".into(),
                ..User::default()
            }],
            ..Settings::default()
        };
        let (report, settings) = convert_lucky_document(
            &doc,
            LuckyOptions {
                keep_enabled: true,
                dry_run: true,
            },
            &base,
        );
        assert_eq!(report.module, "ftp");
        assert_eq!(report.found, 1);
        let settings = settings.unwrap();
        assert_eq!(settings.users.len(), 1);
        assert_eq!(settings.listen_ip, "127.0.0.1");
        assert_eq!(settings.public_host, "203.0.113.5");
        assert_eq!(settings.port, 2121);
        assert_eq!(settings.passive_start, 50000);
        assert_eq!(settings.passive_end, 50100);
        assert_eq!(settings.tls_mode, 1);
        assert_eq!(settings.idle_timeout, 600);
        assert_eq!(settings.connection_timeout, 20);
        assert!(settings.disable_active_mode);
        assert!(report.warnings.iter().any(|w| w.contains("跳过用户 lucky")));
        let (_, settings) = convert_lucky_document(
            &doc,
            LuckyOptions {
                keep_enabled: false,
                dry_run: true,
            },
            &Settings::default(),
        );
        let settings = settings.unwrap();
        assert!(!settings.enable);
        assert!(settings.users[0].mounts[0].read_only);
        // 其他模块的配置也带 Conf，但没有 PassivePortStart 字段时不应导入。
        let other = json!({"Conf": {"Enable": true, "Port": 1}});
        let (report, settings) =
            convert_lucky_document(&other, LuckyOptions::default(), &Settings::default());
        assert_eq!(report.found, 0);
        assert!(settings.is_none());
    }

    #[test]
    fn mount_and_shared_validation_errors() {
        let mut mounts = vec![Mount {
            name: "..".into(),
            path: "/data".into(),
            read_only: false,
        }];
        assert!(validate_mounts(&mut mounts).is_err());
        let mut users = vec![
            User {
                name: "A".into(),
                password: "p".into(),
                root: "/a".into(),
                ..User::default()
            },
            User {
                name: "a".into(),
                password: "p".into(),
                root: "/b".into(),
                ..User::default()
            },
        ];
        assert!(validate_shared(&mut users).is_err());
    }

    #[test]
    fn ftp_specific_validation() {
        let mut settings = Settings {
            public_host: "not an ip".into(),
            ..Settings::default()
        };
        assert!(settings.validate().is_err());
        settings.public_host.clear();
        settings.passive_start = 60000;
        settings.passive_end = 50000;
        assert!(settings.validate().is_err());
        settings.passive_start = 0;
        settings.passive_end = 0;
        settings.tls_mode = 9;
        assert!(settings.validate().is_err());
        settings.tls_mode = TLSOPTIONAL;
        settings.idle_timeout = -1;
        assert!(settings.validate().is_err());
        settings.idle_timeout = 0;
        settings.connection_timeout = 0;
        settings.validate().unwrap();
        assert_eq!(settings.idle_timeout, 900);
        assert_eq!(settings.connection_timeout, 30);
    }

    #[test]
    fn config_dir_protection() {
        let dir = std::path::Path::new("/etc/gately");
        assert!(inside_dir("/etc/gately", dir));
        assert!(inside_dir("/etc/gately/data", dir));
        assert!(!inside_dir("/etc/gately-backup", dir));
    }
}
