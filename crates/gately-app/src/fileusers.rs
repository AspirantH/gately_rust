//! WebDAV、FTP、SMB 共用的文件服务共享用户。
//!
//! 对应 Go `internal/fileusers`：配置统一保存在 `<config_dir>/fileusers.json`，
//! 中央管理接口为 `GET/PUT /api/fileusers` 与 `GET /api/fileusers/secrets`；
//! 各文件服务的旧接口 `/api/<服务>/shared-users` 仍读写同一份文件。

use super::{json_error, json_response, App, Response};
use gately_config::Store;
use gately_ftp as ftp;
use gately_module::Request;
use gately_smb as smb;
use gately_webdav as webdav;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::path::Path;
use std::sync::Mutex;

const STORE_NAME: &str = "fileusers";
const SERVICE_IDS: [&str; 3] = ["webdav", "ftp", "smb"];

/// `PUT /api/fileusers` 的请求体；`selfService` 省略时沿用原值。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct PutBody {
    #[serde(default)]
    users: Vec<webdav::User>,
    self_service: Option<bool>,
}

/// 共享用户注册表：持有配置目录的 `Store` 与内存快照（列表 + 加载错误文本）。
pub(crate) struct FileUsersRegistry {
    store: Store,
    state: Mutex<(webdav::SharedFile, String)>,
}

impl FileUsersRegistry {
    pub(crate) fn new(config_dir: &Path) -> Self {
        // App 构造时配置目录已确定；打开失败意味着进程无法读写任何配置，直接失败启动。
        let store = Store::open(config_dir).expect("打开 fileusers 配置目录失败");
        let registry = Self {
            store,
            state: Mutex::new((webdav::SharedFile::default(), String::new())),
        };
        registry.reload();
        registry
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (webdav::SharedFile, String)> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// 从文件重新载入。解析或校验失败时保留列表供界面修改，但错误文本非空（共享用户全部禁用）。
    fn reload(&self) {
        let raw = match self.store.load_raw(STORE_NAME) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return,
            Err(error) => {
                self.lock().1 = error.0;
                return;
            }
        };
        let file: webdav::SharedFile = match serde_json::from_slice(&raw) {
            Ok(file) => file,
            Err(error) => {
                self.lock().1 = error.to_string();
                return;
            }
        };
        let mut normalized = file.users.clone();
        let error = webdav::validate_shared(&mut normalized)
            .err()
            .unwrap_or_default();
        *self.lock() = (file, error);
    }

    fn load_settings<T: Default + DeserializeOwned>(&self, name: &str) -> T {
        match self.store.load_raw(name) {
            Ok(Some(bytes)) => serde_json::from_slice(&bytes).unwrap_or_default(),
            _ => T::default(),
        }
    }

    /// `GET /api/fileusers`：脱敏列表、自助开关、加载错误与已启用服务的聚合视图。
    pub(crate) fn view(&self, app: &App) -> Response {
        // 旧接口 /api/<服务>/shared-users 也会直接写同一份文件，读取时重新载入以保持一致。
        self.reload();
        let (file, error) = self.lock().clone();
        let users: Vec<webdav::User> = file
            .users
            .iter()
            .map(|user| webdav::User {
                password: webdav::mask(&user.password),
                ..user.clone()
            })
            .collect();
        let mut out = json!({
            "users": users,
            "selfService": file.self_service,
            "services": self.services(app, &file.users),
        });
        if !error.is_empty() {
            out["error"] = json!(error);
        }
        json_response(out)
    }

    /// `GET /api/fileusers/secrets`：明文密码按用户名索引；bcrypt 哈希原样返回。
    pub(crate) fn secrets(&self) -> Response {
        self.reload();
        let (file, _) = self.lock().clone();
        let mut out = Map::new();
        for user in file.users {
            out.insert(user.name, json!(user.password));
        }
        json_response(Value::Object(out))
    }

    /// `PUT /api/fileusers`：恢复掩码密码、校验、目录与服务检查通过后落盘并返回视图。
    pub(crate) fn put(&self, app: &App, request: &Request) -> Response {
        let mut next: PutBody = match serde_json::from_slice(&request.body) {
            Ok(body) => body,
            Err(error) => return json_error(400, &error.to_string()),
        };
        let self_service = next.self_service;
        let old = self.lock().0.clone();
        webdav::keep_secrets(&old.users, &mut next.users);
        if let Err(error) = webdav::validate_shared(&mut next.users) {
            return json_error(400, &error);
        }
        // 目录检查与各服务本地用户检查使用同一份用户列表，按保存时的规则执行。
        let settings = webdav::Settings {
            users: next.users.clone(),
            ..Default::default()
        };
        if let Err(error) = settings.check_dirs(Some(self.store.dir())) {
            return json_error(400, &error);
        }
        if let Err(error) = self.check_services(&next.users) {
            return json_error(400, &error);
        }
        let file = webdav::SharedFile {
            users: next.users,
            self_service: self_service.unwrap_or(old.self_service),
        };
        let mut bytes = match serde_json::to_vec_pretty(&file) {
            Ok(bytes) => bytes,
            Err(error) => return json_error(500, &error.to_string()),
        };
        bytes.push(b'\n');
        if let Err(error) = self.store.save_raw(STORE_NAME, &bytes) {
            return json_error(500, &format!("保存失败: {}", error.0));
        }
        *self.lock() = (file, String::new());
        self.view(app)
    }

    /// 服务保存前检查：只靠共享用户运行的服务不允许把可用共享用户删光。
    fn check_services(&self, users: &[webdav::User]) -> Result<(), String> {
        let webdav_settings: webdav::Settings = self.load_settings("webdav");
        if webdav_settings.enable
            && webdav_settings.shared_users
            && webdav::count_shared(
                &webdav_settings
                    .users
                    .iter()
                    .map(|u| u.name.clone())
                    .collect::<Vec<_>>(),
                users,
                false,
            ) == 0
        {
            return Err("WebDAV 已启用且只使用共享用户，至少保留一个共享用户".into());
        }
        let ftp_settings: ftp::Settings = self.load_settings("ftp");
        if ftp_settings.enable
            && ftp_settings.shared_users
            && ftp::count_shared(
                &ftp_settings
                    .users
                    .iter()
                    .map(|u| u.name.clone())
                    .collect::<Vec<_>>(),
                &users.iter().map(to_ftp_user).collect::<Vec<_>>(),
                false,
            ) == 0
        {
            return Err("FTP 已启用且只使用共享用户，至少保留一个共享用户".into());
        }
        let smb_settings: smb::Settings = self.load_settings("smb");
        if smb_settings.enable && smb_settings.shared_users {
            // 与 Go 一致：即使开关未打开也按打开计算；同时检查停用的共享用户。
            let mut probe = smb_settings.clone();
            probe.shared_users = true;
            let shared: Vec<smb::User> = users.iter().map(to_smb_user).collect();
            let (accounts, _, disabled) = smb::build_accounts(&probe, &shared);
            if accounts.len() + disabled == 0 {
                return Err("SMB 已启用且只使用共享用户，至少保留一个能用于 SMB 的共享用户".into());
            }
        }
        Ok(())
    }

    /// 按侧边栏顺序聚合已启用文件服务对共享用户的使用情况。
    fn services(&self, app: &App, users: &[webdav::User]) -> Vec<Value> {
        let enabled: std::collections::HashSet<&str> = app
            .modules()
            .iter()
            .filter(|entry| entry.enabled())
            .map(|entry| entry.id())
            .collect();
        let mut out = Vec::new();
        if enabled.contains(SERVICE_IDS[0]) {
            let settings: webdav::Settings = self.load_settings(SERVICE_IDS[0]);
            out.push(json!({
                "id": SERVICE_IDS[0],
                "enable": settings.enable,
                "sharedUsers": settings.shared_users,
                "localUsers": settings.users.iter().map(|u| u.name.clone()).collect::<Vec<_>>(),
            }));
        }
        if enabled.contains(SERVICE_IDS[1]) {
            let settings: ftp::Settings = self.load_settings(SERVICE_IDS[1]);
            out.push(json!({
                "id": SERVICE_IDS[1],
                "enable": settings.enable,
                "sharedUsers": settings.shared_users,
                "localUsers": settings.users.iter().map(|u| u.name.clone()).collect::<Vec<_>>(),
            }));
        }
        if enabled.contains(SERVICE_IDS[2]) {
            let settings: smb::Settings = self.load_settings(SERVICE_IDS[2]);
            let mut probe = settings.clone();
            probe.shared_users = true;
            let shared: Vec<smb::User> = users.iter().map(to_smb_user).collect();
            let (_, issues, _) = smb::build_accounts(&probe, &shared);
            let mut service = json!({
                "id": SERVICE_IDS[2],
                "enable": settings.enable,
                "sharedUsers": settings.shared_users,
                "localUsers": settings.users.iter().map(|u| u.name.clone()).collect::<Vec<_>>(),
                "caseInsensitive": true,
            });
            if !issues.is_empty() {
                service["issues"] = json!(issues);
            }
            out.push(service);
        }
        out
    }
}

/// 三个服务的用户结构一致，这里显式转换以调用各服务自己的检查。
fn to_ftp_user(user: &webdav::User) -> ftp::User {
    ftp::User {
        name: user.name.clone(),
        password: user.password.clone(),
        root: user.root.clone(),
        read_only: user.read_only,
        mounts: user
            .mounts
            .iter()
            .map(|mount| ftp::Mount {
                name: mount.name.clone(),
                path: mount.path.clone(),
                read_only: mount.read_only,
            })
            .collect(),
        remark: user.remark.clone(),
        disabled: user.disabled,
    }
}

fn to_smb_user(user: &webdav::User) -> smb::User {
    smb::User {
        name: user.name.clone(),
        password: user.password.clone(),
        root: user.root.clone(),
        read_only: user.read_only,
        mounts: user
            .mounts
            .iter()
            .map(|mount| smb::Mount {
                name: mount.name.clone(),
                path: mount.path.clone(),
                read_only: mount.read_only,
            })
            .collect(),
        remark: user.remark.clone(),
        disabled: user.disabled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{App, AppHandler, Options};
    use gately_apitoken::{Input, Manager as TokenManager};
    use gately_auth::{AccountManager, DEFAULT_PASSWORD};
    use gately_config::Store;
    use gately_http::Handler;
    use gately_module::{Request, Response};
    use serde_json::{json, Value};
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-fileusers-{name}-{stamp}"));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn app(dir: &Path, disabled: &[&str]) -> App {
        let mut opts = Options::new(dir);
        opts.settings = Some(gately_core::Settings {
            disabled_modules: disabled.iter().map(|id| (*id).to_owned()).collect(),
            ..gately_core::Settings::default()
        });
        opts.modules = vec![
            Box::new(gately_webdav::Module::new()),
            Box::new(gately_ftp::Module::new()),
            Box::new(gately_smb::Module::new()),
        ];
        App::new(opts).unwrap()
    }

    fn get(handler: &AppHandler, path: &str) -> Response {
        handler.handle(&Request::new("GET", path))
    }

    fn put(handler: &AppHandler, body: Value) -> Response {
        let mut request = Request::new("PUT", "/api/fileusers");
        request.body = serde_json::to_vec(&body).unwrap();
        handler.handle(&request)
    }

    fn body(response: &Response) -> Value {
        serde_json::from_slice(&response.body).unwrap()
    }

    fn user(name: &str, password: &str) -> Value {
        json!({"name": name, "password": password, "root": "/data"})
    }

    fn store(dir: &Path, name: &str, value: Value) {
        let bytes = serde_json::to_vec(&value).unwrap();
        Store::open(dir).unwrap().save_raw(name, &bytes).unwrap();
    }

    #[test]
    fn put_masks_get_and_persists_plain() {
        let dir = temp_dir("put-get");
        let handler = AppHandler::new(app(&dir, &[]));
        let saved = put(
            &handler,
            json!({"users": [user("bob", "secret")], "selfService": true}),
        );
        assert_eq!(
            saved.status,
            200,
            "{}",
            String::from_utf8_lossy(&saved.body)
        );
        let out = body(&saved);
        assert_eq!(out["users"][0]["password"], "********");
        assert_eq!(out["selfService"], true);
        assert!(out.get("error").is_none());
        assert!(out["services"].as_array().is_some());

        let raw: Value =
            serde_json::from_slice(&std::fs::read(dir.join("fileusers.json")).unwrap()).unwrap();
        assert_eq!(raw["users"][0]["password"], "secret");
        // 新旧字段名都按 selfService 输出与读取。
        assert_eq!(raw["selfService"], true);
        assert!(raw.get("self_service").is_none());

        let view = body(&get(&handler, "/api/fileusers"));
        assert_eq!(view["users"][0]["password"], "********");
        assert_eq!(view["selfService"], true);
    }

    #[test]
    fn self_service_roundtrip_and_legacy_alias() {
        let dir = temp_dir("self-service");
        store(
            &dir,
            "fileusers",
            json!({"users": [user("a", "p")], "self_service": true}),
        );
        let handler = AppHandler::new(app(&dir, &[]));
        let view = body(&get(&handler, "/api/fileusers"));
        assert_eq!(view["selfService"], true, "旧 self_service 字段应可读");
        // 省略字段保持原值。
        let kept = body(&put(&handler, json!({"users": [user("a", "p")]})));
        assert_eq!(kept["selfService"], true);
        let disabled = body(&put(
            &handler,
            json!({"users": [user("a", "p")], "selfService": false}),
        ));
        assert_eq!(disabled["selfService"], false);
        let raw: Value =
            serde_json::from_slice(&std::fs::read(dir.join("fileusers.json")).unwrap()).unwrap();
        // 与 Go 的 omitempty 一致：false 不写入文件，且绝不写回旧字段名。
        assert!(raw.get("selfService").is_none());
        assert!(raw.get("self_service").is_none());
        let enabled = body(&put(
            &handler,
            json!({"users": [user("a", "p")], "selfService": true}),
        ));
        assert_eq!(enabled["selfService"], true);
        let raw: Value =
            serde_json::from_slice(&std::fs::read(dir.join("fileusers.json")).unwrap()).unwrap();
        assert_eq!(raw["selfService"], true);
        assert!(raw.get("self_service").is_none());
    }

    #[test]
    fn services_follow_enabled_modules_and_shape() {
        let dir = temp_dir("services");
        store(
            &dir,
            "webdav",
            json!({"enable": true, "users": [{"name":"alice","password":"p","root":"/tmp"}]}),
        );
        store(&dir, "ftp", json!({"enable": true}));
        store(&dir, "smb", json!({"enable": true}));
        let handler = AppHandler::new(app(&dir, &["ftp"]));
        let view = body(&get(&handler, "/api/fileusers"));
        let services = view["services"].as_array().unwrap();
        assert_eq!(services.len(), 2);
        assert_eq!(services[0]["id"], "webdav");
        assert_eq!(services[0]["enable"], true);
        assert_eq!(services[0]["sharedUsers"], false);
        assert_eq!(services[0]["localUsers"], json!(["alice"]));
        assert!(services[0].get("caseInsensitive").is_none());
        assert!(services[0].get("issues").is_none());
        assert_eq!(services[1]["id"], "smb");
        assert_eq!(services[1]["caseInsensitive"], true);
        assert_eq!(services[1]["localUsers"], json!([]));
        assert!(services[1].get("issues").is_none());
    }

    #[test]
    fn smb_issues_shape() {
        let dir = temp_dir("smb-issues");
        store(
            &dir,
            "smb",
            json!({
                "enable": true,
                "sharedUsers": false,
                "users": [{"name":"local","password":"p","root":"/tmp"}]
            }),
        );
        let handler = AppHandler::new(app(&dir, &[]));
        let saved = put(&handler, json!({"users": [user("bad*name", "p")]}));
        assert_eq!(
            saved.status,
            200,
            "{}",
            String::from_utf8_lossy(&saved.body)
        );
        let services = body(&saved)["services"].as_array().unwrap().clone();
        let smb_service = services
            .iter()
            .find(|service| service["id"] == "smb")
            .unwrap();
        assert_eq!(smb_service["caseInsensitive"], true);
        assert_eq!(
            smb_service["issues"],
            json!([{"name": "bad*name", "reason": "name"}])
        );
        let webdav_service = services
            .iter()
            .find(|service| service["id"] == "webdav")
            .unwrap();
        assert!(webdav_service.get("issues").is_none());
        assert!(webdav_service.get("caseInsensitive").is_none());
    }

    #[test]
    fn masked_password_and_rename_keep_secret() {
        let dir = temp_dir("mask-rename");
        let handler = AppHandler::new(app(&dir, &[]));
        assert_eq!(
            put(&handler, json!({"users": [user("alice", "plain")]})).status,
            200
        );
        let kept = put(&handler, json!({"users": [user("alice", "********")]}));
        assert_eq!(kept.status, 200);
        assert_eq!(
            body(&get(&handler, "/api/fileusers/secrets")),
            json!({"alice": "plain"})
        );
        // 改名后按位置沿用原密码。
        let renamed = put(&handler, json!({"users": [user("bob", "********")]}));
        assert_eq!(renamed.status, 200);
        assert_eq!(
            body(&get(&handler, "/api/fileusers/secrets")),
            json!({"bob": "plain"})
        );
    }

    #[test]
    fn invalid_users_are_rejected() {
        let dir = temp_dir("invalid");
        let handler = AppHandler::new(app(&dir, &[]));
        let cases = vec![
            (
                "空用户名",
                json!([{"name": " ", "password": "p", "root": "/a"}]),
            ),
            (
                "空密码",
                json!([{"name": "a", "password": "", "root": "/a"}]),
            ),
            (
                "含冒号",
                json!([{"name": "a:b", "password": "p", "root": "/a"}]),
            ),
            (
                "重名",
                json!([user("Ann", "p"), {"name": "ann", "password": "p", "root": "/b"}]),
            ),
            (
                "相对路径",
                json!([{"name": "a", "password": "p", "root": "data"}]),
            ),
            (
                "备注超长",
                json!([{"name": "a", "password": "p", "root": "/a", "remark": "备".repeat(201)}]),
            ),
            (
                "目录在配置目录内",
                json!([{"name": "a", "password": "p", "root": dir.to_string_lossy()}]),
            ),
        ];
        for (name, users) in cases {
            let response = put(&handler, json!({"users": users}));
            assert_eq!(
                response.status,
                400,
                "{name}: {}",
                String::from_utf8_lossy(&response.body)
            );
        }
        assert_eq!(put(&handler, json!({"users": "not-an-array"})).status, 400);
        let mut bad_json = Request::new("PUT", "/api/fileusers");
        bad_json.body = b"{not-json".to_vec();
        assert_eq!(handler.handle(&bad_json).status, 400);
    }

    #[test]
    fn service_guards_reject_empty_shared_users() {
        let dir = temp_dir("service-guards");
        store(&dir, "webdav", json!({"enable": true, "sharedUsers": true}));
        let handler = AppHandler::new(app(&dir, &[]));
        let response = put(&handler, json!({"users": []}));
        assert_eq!(response.status, 400);
        assert!(
            String::from_utf8_lossy(&response.body).contains("WebDAV 已启用且只使用共享用户"),
            "{}",
            String::from_utf8_lossy(&response.body)
        );
    }

    #[test]
    fn bad_file_reports_error_but_still_returns_ok() {
        let dir = temp_dir("bad-file");
        Store::open(&dir)
            .unwrap()
            .write_raw(STORE_NAME, b"{not-json")
            .unwrap();
        let handler = AppHandler::new(app(&dir, &[]));
        let response = get(&handler, "/api/fileusers");
        assert_eq!(response.status, 200);
        let out = body(&response);
        assert!(out["error"].as_str().is_some_and(|error| !error.is_empty()));
        assert_eq!(out["users"], json!([]));
        assert!(out["services"].as_array().is_some());
        // 保存有效数据后错误消失。
        let fixed = put(&handler, json!({"users": [user("a", "p")]}));
        assert_eq!(fixed.status, 200);
        assert!(body(&fixed).get("error").is_none());
    }

    #[test]
    fn legacy_shared_users_endpoint_reads_same_list() {
        let dir = temp_dir("legacy");
        let mut application = app(&dir, &[]);
        application.init_all();
        let handler = AppHandler::new(application);
        assert_eq!(
            put(&handler, json!({"users": [user("bob", "secret")]})).status,
            200
        );
        let legacy = get(&handler, "/api/webdav/shared-users");
        assert_eq!(legacy.status, 200);
        assert_eq!(body(&legacy)["users"][0]["name"], "bob");
        assert_eq!(body(&legacy)["users"][0]["password"], "********");

        // 反向也互通：旧接口写入后中央接口重新载入同一份文件。
        let mut legacy_put = Request::new("PUT", "/api/webdav/shared-users");
        legacy_put.body = serde_json::to_vec(&json!({"users": [user("carol", "pw")]})).unwrap();
        assert_eq!(handler.handle(&legacy_put).status, 200);
        let central = body(&get(&handler, "/api/fileusers"));
        assert_eq!(central["users"][0]["name"], "carol");
        assert_eq!(central["users"][0]["password"], "********");
        assert_eq!(
            body(&get(&handler, "/api/fileusers/secrets")),
            json!({"carol": "pw"})
        );
    }

    struct AuthFixture {
        handler: AppHandler,
        admin: String,
        viewer: String,
        write: String,
        read: String,
        webdav: String,
    }

    fn auth_fixture() -> AuthFixture {
        let dir = temp_dir("auth");
        let store = Store::open(&dir).unwrap();
        let mut accounts = AccountManager::open(store.clone()).unwrap();
        accounts.set_password_cost(4);
        accounts.ensure_initialized(None).unwrap();
        accounts.add_user("viewer", "RiverBlue42!").unwrap();
        let admin = accounts
            .login("1.2.3.4", "admin", DEFAULT_PASSWORD)
            .unwrap()
            .token;
        let viewer = accounts
            .login("1.2.3.4", "viewer", "RiverBlue42!")
            .unwrap()
            .token;
        let mut tokens = TokenManager::open(store, &["fileusers".into(), "webdav".into()]).unwrap();
        let (_, write) = tokens
            .create(Input::new("fu-write", vec!["fileusers:write".into()]))
            .unwrap();
        let (_, read) = tokens
            .create(Input::new("fu-read", vec!["fileusers:read".into()]))
            .unwrap();
        let (_, webdav) = tokens
            .create(Input::new("wd", vec!["webdav:write".into()]))
            .unwrap();
        AuthFixture {
            handler: AppHandler::with_managers(app(&dir, &[]), accounts, tokens),
            admin,
            viewer,
            write,
            read,
            webdav,
        }
    }

    fn bearer(handler: &AppHandler, method: &str, path: &str, token: &str) -> Response {
        let mut request = Request::new(method, path);
        request
            .headers
            .push(("authorization".into(), format!("Bearer {token}")));
        handler.handle(&request)
    }

    fn bearer_put(handler: &AppHandler, path: &str, token: &str) -> Response {
        let mut request = Request::new("PUT", path);
        request
            .headers
            .push(("authorization".into(), format!("Bearer {token}")));
        request.body = serde_json::to_vec(&json!({"users": [user("a", "p")]})).unwrap();
        handler.handle(&request)
    }

    #[test]
    fn auth_matrix() {
        let fixture = auth_fixture();
        let handler = &fixture.handler;
        // 管理员会话可读写全部三个端点。
        assert_eq!(
            bearer(handler, "GET", "/api/fileusers", &fixture.admin).status,
            200
        );
        assert_eq!(
            bearer_put(handler, "/api/fileusers", &fixture.admin).status,
            200
        );
        assert_eq!(
            bearer(handler, "GET", "/api/fileusers/secrets", &fixture.admin).status,
            200
        );
        // fileusers:write 令牌可读写，且可查看明文。
        assert_eq!(
            bearer(handler, "GET", "/api/fileusers", &fixture.write).status,
            200
        );
        assert_eq!(
            bearer_put(handler, "/api/fileusers", &fixture.write).status,
            200
        );
        assert_eq!(
            bearer(handler, "GET", "/api/fileusers/secrets", &fixture.write).status,
            200
        );
        // fileusers:read 令牌只读。
        assert_eq!(
            bearer(handler, "GET", "/api/fileusers", &fixture.read).status,
            200
        );
        assert_eq!(
            bearer_put(handler, "/api/fileusers", &fixture.read).status,
            403
        );
        assert_eq!(
            bearer(handler, "GET", "/api/fileusers/secrets", &fixture.read).status,
            403
        );
        // 其他模块的写令牌与匿名请求均被拒绝。
        assert_eq!(
            bearer_put(handler, "/api/fileusers", &fixture.webdav).status,
            403
        );
        assert_eq!(get(handler, "/api/fileusers").status, 401);
        assert_eq!(put(handler, json!({"users": []})).status, 401);
        assert_eq!(get(handler, "/api/fileusers/secrets").status, 401);
        // 只读账号可读列表，不能写或查看明文。
        assert_eq!(
            bearer(handler, "GET", "/api/fileusers", &fixture.viewer).status,
            200
        );
        assert_eq!(
            bearer_put(handler, "/api/fileusers", &fixture.viewer).status,
            403
        );
        assert_eq!(
            bearer(handler, "GET", "/api/fileusers/secrets", &fixture.viewer).status,
            403
        );
    }
}
