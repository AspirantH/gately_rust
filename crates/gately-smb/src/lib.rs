//! Go `internal/modules/smb` 的 Rust 实现：单例设置、用户与共享、共享用户及运行状态视图。
//! 协议服务以配置 + 启动状态机表示，不内置完整的 SMB 协议栈。

mod config;

pub use config::{
    accounts_shape, build_accounts, count_shared, inside_dir, is_abs_path, keep_secrets, mask,
    normalize_remark, password_changed, shape, shared_issue, user_passwords, valid_name,
    validate_mounts, validate_shared, Issue, Mount, Settings, Share, SharedFile, User,
    DEFAULT_PORT, ISSUE_BCRYPT, ISSUE_NAME, ISSUE_SHARE, SECRET_MASK, SUPPORTED,
};

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{Env, Module as ModuleTrait, ModuleError, Request, Response, Route, Runtime};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::sync::{Arc, Mutex, MutexGuard};

const ID: &str = "smb";
const TITLE: &str = "SMB 服务";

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

/// SMB 模块；registry 以 `gately_smb::Module::new()` 构造。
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
        if !state.started || !state.settings.enable || !SUPPORTED {
            state.running = false;
            if !SUPPORTED && state.settings.enable {
                state.error = "当前系统不支持 SMB 服务，仅支持 Linux 与 macOS".into();
            } else {
                state.error.clear();
            }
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

    /// 共享用户视图：密码脱敏，附加无法用于 SMB 的用户（不区分大小写地排除本地同名用户）。
    fn shared_view(settings: &Settings, shared: &SharedFile) -> Value {
        let mut probe = settings.clone();
        probe.shared_users = true;
        let (_, issues, _) = build_accounts(&probe, &shared.users);
        let mut out = Map::new();
        out.insert(
            "users".into(),
            serde_json::to_value(config::masked_shared(&shared.users)).unwrap_or(Value::Null),
        );
        out.insert("selfService".into(), Value::Bool(shared.self_service));
        out.insert(
            "issues".into(),
            serde_json::to_value(issues).unwrap_or(Value::Null),
        );
        Value::Object(out)
    }

    fn handle_settings(&self, request: &Request) -> Response {
        if request.method.eq_ignore_ascii_case("GET") {
            let state = Self::lock(&self.state);
            return Response::json(
                200,
                state
                    .settings
                    .view(state.running, &state.error, SUPPORTED)
                    .to_string(),
            );
        }
        let mut settings: Settings = match parse_body(request) {
            Ok(settings) => settings,
            Err(response) => return response,
        };
        let mut state = Self::lock(&self.state);
        keep_secrets(&state.settings.users, &mut settings.users);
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
                        true,
                    ) == 0
                })
        {
            return json_error(400, "启用 SMB 时至少添加一个用户");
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
        Self::log(&state, "SMB 设置已保存");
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
            return json_response(Self::shared_view(&state.settings, &shared));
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
        keep_secrets(&old.users, &mut body.users);
        if let Err(error) = validate_shared(&mut body.users) {
            return json_error(400, error);
        }
        if state.settings.enable
            && state.settings.users.is_empty()
            && state.settings.shared_users
            && body.users.is_empty()
        {
            return json_error(400, "SMB 已启用且只使用共享用户，至少保留一个共享用户");
        }
        // 只靠共享用户启用时，至少要有一个能用于 SMB 的共享用户（按不区分大小写排除本地同名）。
        if state.settings.enable && state.settings.users.is_empty() && state.settings.shared_users {
            let (accounts, _, disabled) = build_accounts(&state.settings, &body.users);
            if accounts.len() + disabled == 0 {
                return json_error(
                    400,
                    "SMB 已启用且只使用共享用户，至少保留一个能用于 SMB 的共享用户",
                );
            }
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
        json_response(Self::shared_view(&state.settings, &updated))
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
        // Go 版启动时按保存时的规则校验并规范化；失败时保留原配置但不启动服务。
        if let Err(error) = settings.validate() {
            Self::log(
                &State {
                    logs: Some(Arc::clone(&env.logs)),
                    ..State::default()
                },
                &error,
            );
        } else {
            settings.normalize();
        }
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
        Self::log(&state, "SMB 服务已启动");
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        let mut state = Self::lock(&self.state);
        state.started = false;
        state.running = false;
        state.error.clear();
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![
            Route::new("GET", "settings").scoped("smb:read"),
            Route::new("GET", "settings/secrets").scoped("smb:write"),
            Route::new("GET", "shared-users").scoped("smb:read"),
            Route::new("PUT", "shared-users").scoped("smb:write"),
            Route::new("PUT", "settings").scoped("smb:write"),
        ]
    }

    fn handle(&self, request: &Request) -> Option<Response> {
        let path = request.path.strip_prefix("/api/smb")?;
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
        assert_eq!(module.id(), "smb");
        assert_eq!(module.title(), "SMB 服务");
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
        settings.port = 445;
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
                    name: "bob".into(),
                    password: "pw".into(),
                    root: "/data2".into(),
                    ..User::default()
                },
            ],
            ..Settings::default()
        };
        assert!(settings.validate().is_ok());
        settings.users[1].mounts = vec![Mount {
            name: " media ".into(),
            path: " /mnt/media ".into(),
            read_only: true,
        }];
        settings.users[1].root = "/ignored".into();
        settings.users[1].read_only = false;
        settings.validate().unwrap();
        assert_eq!(settings.users[1].mounts[0].name, "media");
        assert_eq!(settings.users[1].mounts[0].path, "/mnt/media");
        assert!(settings.users[1].root.is_empty());
        assert!(!settings.users[1].read_only);
    }

    #[test]
    fn smb_names_are_case_insensitive_and_restricted() {
        assert!(valid_name("media"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name("IPC$"));
        assert!(!valid_name(".hidden"));
        assert!(!valid_name("trailing."));
        let mut settings = Settings {
            enable: true,
            users: vec![
                User {
                    name: "Alice".into(),
                    password: "pw".into(),
                    root: "/a".into(),
                    ..User::default()
                },
                User {
                    name: "alice".into(),
                    password: "pw".into(),
                    root: "/b".into(),
                    ..User::default()
                },
            ],
            ..Settings::default()
        };
        assert!(settings.validate().is_err());
        settings.users[1].name = "bob".into();
        settings.users[1].password =
            "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy".into();
        assert!(settings.validate().is_err());
    }

    #[test]
    fn user_shares_match_go_semantics() {
        let single = User {
            name: "alice".into(),
            password: "pw".into(),
            root: "/data".into(),
            read_only: true,
            ..User::default()
        };
        assert_eq!(
            single.shares(),
            vec![Share {
                name: "alice".into(),
                path: "/data".into(),
                read_only: true
            }]
        );
        let multi = User {
            mounts: vec![Mount {
                name: "media".into(),
                path: "/mnt".into(),
                read_only: false,
            }],
            ..single
        };
        assert_eq!(multi.shares()[0].name, "media");
        assert_eq!(multi.shares().len(), 1);
    }

    #[test]
    fn build_accounts_reports_issues_and_folds_case() {
        let settings = Settings {
            shared_users: true,
            users: vec![User {
                name: "Local".into(),
                password: "pw".into(),
                root: "/local".into(),
                ..User::default()
            }],
            ..Settings::default()
        };
        let shared = vec![
            User {
                name: "local".into(),
                password: "pw".into(),
                root: "/shadow".into(),
                ..User::default()
            },
            User {
                name: "bad/name".into(),
                password: "pw".into(),
                root: "/bad".into(),
                ..User::default()
            },
            User {
                name: "hashed".into(),
                password: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy".into(),
                root: "/hash".into(),
                ..User::default()
            },
        ];
        let (accounts, issues, disabled) = build_accounts(&settings, &shared);
        assert_eq!(accounts.len(), 1);
        assert!(disabled == 0);
        assert_eq!(issues.len(), 2);
        assert!(issues
            .iter()
            .any(|issue| issue.name == "bad/name" && issue.reason == ISSUE_NAME));
        assert!(issues
            .iter()
            .any(|issue| issue.name == "hashed" && issue.reason == ISSUE_BCRYPT));
        assert_eq!(count_shared(&["Local".into()], &shared, true), 2);
        assert_eq!(count_shared(&["Local".into()], &shared, false), 3);
    }

    #[test]
    fn account_shape_and_password_change_are_case_insensitive() {
        let old = User {
            name: "Alice".into(),
            password: "one".into(),
            root: "/data".into(),
            ..User::default()
        };
        let mut updated = old.clone();
        updated.name = "ALICE".into();
        assert_eq!(
            accounts_shape(std::slice::from_ref(&old)),
            accounts_shape(std::slice::from_ref(&updated))
        );
        assert!(
            password_changed(std::slice::from_ref(&old), std::slice::from_ref(&updated)).is_empty()
        );
        updated.password = "two".into();
        assert_eq!(
            password_changed(&[old], &[updated]),
            vec!["ALICE".to_owned()]
        );
    }

    #[test]
    fn masks_and_keeps_passwords() {
        assert_eq!(mask(""), "");
        assert_eq!(mask("secret"), SECRET_MASK);
        let old = vec![User {
            name: "alice".into(),
            password: "one".into(),
            ..User::default()
        }];
        let mut updated = old.clone();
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
        assert_eq!(count_shared(&["alice".into()], &users, true), 0);
        assert_eq!(count_shared(&[], &users, true), 1);
        assert_eq!(shape(&users), shape(&users));
        assert_eq!(shared_issue(&users[0]), "");
    }

    #[test]
    fn settings_view_exposes_supported_and_masks_password() {
        let dir = std::env::temp_dir().join(format!("gately-smb-view-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut module = init_module(&dir);
        let body = json!({
            "enable": true, "port": 445,
            "users": [{"name": "u", "password": "secret", "root": "/data"}]
        });
        let response = module
            .handle(&request("PUT", "/api/smb/settings", body))
            .unwrap();
        assert_eq!(response.status, 200);
        let view: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/smb/settings"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(view["settings"]["users"][0]["password"], SECRET_MASK);
        assert_eq!(view["settings"]["port"], 445);
        assert_eq!(view["supported"], SUPPORTED);
        let secrets: Value = serde_json::from_slice(
            &module
                .handle(&Request::new("GET", "/api/smb/settings/secrets"))
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(secrets["u"], "secret");
        module.start(&Runtime::new()).unwrap();
        module.stop().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_users_get_put_and_issues() {
        let dir = std::env::temp_dir().join(format!("gately-smb-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let module = init_module(&dir);
        let put = request(
            "PUT",
            "/api/smb/shared-users",
            json!({"users": [
                {"name": "guest", "password": "pw", "root": "/data"},
                {"name": "bad/name", "password": "pw", "root": "/data2"}
            ], "selfService": true}),
        );
        let response = module.handle(&put).unwrap();
        assert_eq!(response.status, 200);
        let view: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(view["users"][0]["password"], SECRET_MASK);
        assert_eq!(view["selfService"], true);
        assert_eq!(view["issues"].as_array().unwrap().len(), 1);
        assert_eq!(view["issues"][0]["reason"], ISSUE_NAME);
        let bad = request(
            "PUT",
            "/api/smb/shared-users",
            json!({"users": [{"name": "a:b", "password": "pw", "root": "/data"}]}),
        );
        assert_eq!(module.handle(&bad).unwrap().status, 400);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_dir_protection() {
        let dir = std::path::Path::new("/etc/gately");
        assert!(inside_dir("/etc/gately", dir));
        assert!(inside_dir("/etc/gately/data", dir));
        assert!(!inside_dir("/etc/gately-backup", dir));
    }
}
