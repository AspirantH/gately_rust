//! Go 版 `internal/app` 的 Rust 阶段 2 骨架：设置、模块生命周期与依赖闭包。
//!
//! HTTP 服务尚未接入；这里先把 `Init → enabled 解析 → Start(正序) → Stop(逆序)`、
//! disabled 403 / absent 404 的状态判断和 GitHubToken 动态读取固定下来。

use gately_apitoken::{
    matches_scopes, required_scope, Manager as TokenManager, ANY, DENIED, LEVEL_READ,
};
use gately_auth::{token_from_request, AccountManager, Role, Snapshot, ROLE_ADMIN, ROLE_READONLY};
use gately_config::Store;
use gately_core::{normalize_safe_path, GitHubTokenProvider, Settings};
use gately_http::{match_path, Handler};
use gately_logbuf::LogBuffer;
use gately_module::{Env, Identity, Module, Request, Response, Runtime};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppError(pub String);

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AppError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteStatus {
    Ok,
    Disabled,
    Absent,
}

struct AuthState {
    accounts: Mutex<AccountManager>,
    tokens: Mutex<TokenManager>,
}

/// 传给 HTTP 服务器的线程安全句柄；认证与业务处理都在这里完成。
pub struct AppHandler {
    app: Arc<Mutex<App>>,
    auth: Option<AuthState>,
}

impl AppHandler {
    pub fn new(app: App) -> Self {
        Self {
            app: Arc::new(Mutex::new(app)),
            auth: None,
        }
    }

    /// 用配置目录中的账号与 API 令牌存储构造带认证的处理器。
    pub fn with_auth(app: App, config_dir: impl AsRef<Path>) -> Result<Self, AppError> {
        let store =
            Store::open(config_dir.as_ref().to_path_buf()).map_err(|error| AppError(error.0))?;
        let mut accounts =
            AccountManager::open(store.clone()).map_err(|error| AppError(error.to_string()))?;
        accounts
            .ensure_initialized(None)
            .map_err(|error| AppError(error.to_string()))?;
        let tokens = TokenManager::open(store, &[]).map_err(|error| AppError(error.to_string()))?;
        Ok(Self::with_managers(app, accounts, tokens))
    }

    pub fn with_managers(app: App, accounts: AccountManager, tokens: TokenManager) -> Self {
        Self {
            app: Arc::new(Mutex::new(app)),
            auth: Some(AuthState {
                accounts: Mutex::new(accounts),
                tokens: Mutex::new(tokens),
            }),
        }
    }

    pub fn app(&self) -> Arc<Mutex<App>> {
        Arc::clone(&self.app)
    }

    fn authenticate(&self, request: &Request) -> Result<Request, Response> {
        let Some(auth) = self.auth.as_ref() else {
            return Ok(request.clone());
        };
        if is_public_route(&request.method, &request.path) {
            return Ok(request.clone());
        }

        if let Some(raw) = bearer_token(request) {
            let mut tokens = auth
                .tokens
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Ok(token) = tokens.authenticate(raw, client_ip(request)) {
                let need = required_scope(&request.method, &request.path);
                if !matches_scopes(&token.scopes, &need) {
                    let message = if need == DENIED {
                        "该接口不允许使用 API 令牌访问，请使用登录会话"
                    } else {
                        "令牌权限不足"
                    };
                    return Err(json_error(403, message));
                }
                let user = format!("api-token:{}", token.name);
                return Ok(request.clone().with_identity(Identity {
                    user,
                    role: String::new(),
                }));
            }
        }

        let accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let Some(identity) = accounts.identify(token_from_request(request)) else {
            return Err(json_error(401, "未登录或登录已过期"));
        };
        let role = match identity.role {
            Role::Admin => ROLE_ADMIN,
            Role::Readonly => ROLE_READONLY,
        };
        drop(accounts);

        let authenticated = request.clone().with_identity(Identity {
            user: identity.user,
            role: role.to_owned(),
        });
        if role == ROLE_READONLY && !readonly_allowed(&authenticated) {
            return Err(json_error(403, "只读账号不能执行此操作"));
        }
        Ok(authenticated)
    }

    /// 管理端只读接口：`/api/session` 需要认证管理器，其余视图由 `App` 生成。
    fn handle_admin(&self, request: &Request) -> Option<Response> {
        if !request.method.eq_ignore_ascii_case("GET") {
            return None;
        }
        let app = self.app.lock().unwrap_or_else(|error| error.into_inner());
        let path = app.strip_safe_path(&request.path)?.to_owned();
        match path.as_str() {
            "/api/session" => {
                let identity = request.identity.clone().unwrap_or(Identity {
                    user: "admin".into(),
                    role: ROLE_ADMIN.into(),
                });
                let issue = if identity.role == ROLE_ADMIN {
                    self.auth
                        .as_ref()
                        .map(|auth| {
                            auth.accounts
                                .lock()
                                .unwrap_or_else(|error| error.into_inner())
                                .snapshot()
                                .password_issue
                        })
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                let body = json!({
                    "username": identity.user,
                    "role": identity.role,
                    "disabledModules": app.disabled_module_ids(),
                    "absentModules": app.absent_module_ids(),
                    "defaultPassword": issue == "default",
                    "passwordIssue": issue,
                });
                Some(Response::json(200, body.to_string()))
            }
            "/api/status" => Some(Response::json(200, app.status_view().to_string())),
            "/api/system/info" => Some(Response::json(200, app.system_info_view().to_string())),
            "/api/system/security" => {
                let snapshot = self
                    .auth
                    .as_ref()
                    .map(|auth| {
                        auth.accounts
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .snapshot()
                    })
                    .unwrap_or_default();
                Some(Response::json(
                    200,
                    security_view(&app, &snapshot, request).to_string(),
                ))
            }
            _ => None,
        }
    }
}

fn is_public_route(method: &str, path: &str) -> bool {
    if !path.starts_with("/api/") || path.split('/').any(|segment| segment == "public") {
        return true;
    }
    matches!(
        (method, path),
        ("POST", "/api/login")
            | ("POST", "/api/logout")
            | ("POST", "/api/login/passkey/begin")
            | ("POST", "/api/login/passkey/finish")
            | ("GET", "/api/login/providers")
            | ("GET", "/api/demo")
            | ("POST", "/api/login/demo")
            | ("POST", "/api/login/fnos")
            | ("GET", "/api/third/start")
            | ("GET", "/api/third/callback")
    )
}

fn bearer_token(request: &Request) -> Option<&str> {
    let header = request.header("authorization")?;
    if !header.get(..7)?.eq_ignore_ascii_case("Bearer ") {
        return None;
    }
    Some(header[7..].trim())
}

fn client_ip(request: &Request) -> &str {
    request
        .header("x-forwarded-for")
        .and_then(|value| value.split(',').next())
        .or_else(|| request.header("x-real-ip"))
        .unwrap_or("")
        .trim()
}

fn json_error(status: u16, message: &str) -> Response {
    Response::json(status, format!("{{\"error\":\"{message}\"}}"))
}

fn readonly_allowed(request: &Request) -> bool {
    if request.method.eq_ignore_ascii_case("GET") && request.path == "/api/account/ui-theme" {
        return true;
    }
    let need = required_scope(&request.method, &request.path);
    need == ANY || need.ends_with(&format!(":{LEVEL_READ}"))
}

impl Handler for AppHandler {
    fn handle(&self, request: &Request) -> Response {
        let request = match self.authenticate(request) {
            Ok(request) => request,
            Err(response) => return response,
        };
        if let Some(response) = self.handle_admin(&request) {
            return response;
        }
        self.app
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .handle_request(&request)
    }
}

pub struct Options {
    pub config_dir: PathBuf,
    pub settings: Option<Settings>,
    /// 命令行 `-listen` 覆盖。
    pub listen: Option<String>,
    /// 命令行 `-safe-path` 覆盖；无效值忽略，不阻断启动。
    pub safe_path: Option<String>,
    pub modules: Vec<Box<dyn Module>>,
    pub requires: HashMap<String, Vec<String>>,
    pub absent: HashSet<String>,
}

impl Options {
    pub fn new(config_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            settings: None,
            listen: None,
            safe_path: None,
            modules: Vec::new(),
            requires: HashMap::new(),
            absent: HashSet::new(),
        }
    }
}

pub struct ModuleEntry {
    id: &'static str,
    title: &'static str,
    module: Box<dyn Module>,
    enabled: bool,
    running: bool,
}

impl ModuleEntry {
    pub fn id(&self) -> &'static str {
        self.id
    }

    pub fn title(&self) -> &'static str {
        self.title
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn running(&self) -> bool {
        self.running
    }
}

pub struct App {
    settings: Settings,
    boot_settings: Settings,
    config_dir: PathBuf,
    entries: Vec<ModuleEntry>,
    requires: HashMap<String, Vec<String>>,
    absent: HashSet<String>,
    token_provider: GitHubTokenProvider,
    logs: Arc<LogBuffer>,
    started_at: i64,
}

impl App {
    pub fn new(mut opts: Options) -> Result<Self, AppError> {
        let config_dir = absolute_path(&opts.config_dir);
        let logs = Arc::new(LogBuffer::new(2000));
        let mut settings = opts.settings.take().unwrap_or_default();
        if let Some(listen) = opts
            .listen
            .as_deref()
            .filter(|value| !value.trim().is_empty())
        {
            settings.listen = listen.to_string();
        }
        if let Some(value) = opts.safe_path.as_deref() {
            match normalize_safe_path(value) {
                Some(normalized) => settings.safe_path = normalized,
                None => logs.push(
                    "warn",
                    "app",
                    format!("忽略无效的安全入口命令行覆盖: {value}"),
                ),
            }
        }
        settings.normalize();
        settings.validate().map_err(|err| AppError(err.0))?;
        let boot_settings = settings.clone();
        let token_provider = GitHubTokenProvider::new(settings.github_token.clone());

        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for module in opts.modules {
            let id = module.id();
            if id.is_empty() || matches!(id, "gately" | "account") {
                return Err(AppError(format!("保留模块 ID: {id}")));
            }
            if !seen.insert(id) {
                return Err(AppError(format!("重复模块 ID: {id}")));
            }
            entries.push(ModuleEntry {
                id,
                title: module.title(),
                module,
                enabled: false,
                running: false,
            });
        }

        let module_ids: Vec<&str> = entries.iter().map(|entry| entry.id).collect();
        let enabled = resolve_enabled(
            &module_ids,
            &settings.disabled_modules,
            &opts.requires,
            settings.https_requires_ssl(),
        );
        let enabled: HashSet<&str> = enabled.iter().map(String::as_str).collect();
        for entry in &mut entries {
            entry.enabled = enabled.contains(entry.id);
        }

        Ok(Self {
            settings,
            boot_settings,
            config_dir,
            entries,
            requires: opts.requires,
            absent: opts.absent,
            token_provider,
            logs,
            started_at: unix_now(),
        })
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn boot_settings(&self) -> &Settings {
        &self.boot_settings
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    pub fn logs(&self) -> &Arc<LogBuffer> {
        &self.logs
    }

    pub fn token_provider(&self) -> &GitHubTokenProvider {
        &self.token_provider
    }

    pub fn modules(&self) -> &[ModuleEntry] {
        &self.entries
    }

    pub fn init_all(&mut self) {
        let env = Env::new(self.config_dir.clone(), self.logs.clone());
        for entry in &mut self.entries {
            if let Err(err) = entry.module.init(&env) {
                self.logs.push(
                    "error",
                    "app",
                    format!("模块 {} 初始化失败: {}", entry.id, err.0),
                );
            }
        }
    }

    pub fn start_all(&mut self, runtime: &Runtime) {
        let admin =
            gately_openports::admin_ports(&self.settings.listen, &self.settings.https_listen);
        gately_openports::set_ports("admin", &admin);
        gately_openports::begin_startup();
        for entry in &mut self.entries {
            if !entry.enabled {
                continue;
            }
            match entry.module.start(runtime) {
                Ok(()) => entry.running = true,
                Err(err) => self.logs.push(
                    "error",
                    "app",
                    format!("模块 {} 启动失败: {}", entry.id, err.0),
                ),
            }
        }
        gately_openports::end_startup();
    }

    pub fn stop_all(&mut self) {
        for entry in self.entries.iter_mut().rev() {
            if !entry.running {
                continue;
            }
            if let Err(err) = entry.module.stop() {
                self.logs.push(
                    "error",
                    "app",
                    format!("模块 {} 停止失败: {}", entry.id, err.0),
                );
            }
            entry.running = false;
        }
        gately_openports::clear("admin");
    }

    pub fn route_status(&self, id: &str) -> RouteStatus {
        if self.absent.contains(id) {
            return RouteStatus::Absent;
        }
        match self.entries.iter().find(|entry| entry.id == id) {
            Some(entry) if entry.enabled => RouteStatus::Ok,
            Some(_) => RouteStatus::Disabled,
            None => RouteStatus::Absent,
        }
    }

    fn disabled_module_ids(&self) -> Vec<&'static str> {
        self.entries
            .iter()
            .filter(|entry| !entry.enabled)
            .map(|entry| entry.id)
            .collect()
    }

    fn absent_module_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.absent.iter().cloned().collect();
        ids.sort();
        ids
    }

    fn build_profile(&self) -> Value {
        let absent = self.absent_module_ids();
        let custom = !absent.is_empty();
        let absent: Vec<Value> = absent
            .iter()
            .map(|id| json!({"id": id, "title": id}))
            .collect();
        json!({
            "custom": custom,
            "modules": self.entries.iter().map(|entry| entry.id).collect::<Vec<_>>(),
            "absent": absent,
            "languages": ["zh-CN"],
        })
    }

    fn status_view(&self) -> Value {
        let modules: Vec<Value> = self
            .entries
            .iter()
            .map(|entry| {
                json!({
                    "id": entry.id,
                    "title": entry.title,
                    "enabled": entry.enabled,
                })
            })
            .collect();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "commit": option_env!("GATELY_COMMIT").unwrap_or(""),
            "buildDate": option_env!("GATELY_BUILD_DATE").unwrap_or(""),
            "goVersion": "",
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "startTime": self.started_at,
            "goroutines": 0,
            "memAlloc": 0,
            "modules": modules,
            "build": self.build_profile(),
            "timeZone": "UTC",
            "configDir": self.config_dir.to_string_lossy().into_owned(),
            "host": {"managed": []},
            "serverName": "",
            "customServerName": "",
        })
    }

    fn system_info_view(&self) -> Value {
        let hostname = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .unwrap_or_default();
        let cpus = std::thread::available_parallelism()
            .map(|value| value.get() as u64)
            .unwrap_or(1);
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "commit": option_env!("GATELY_COMMIT").unwrap_or(""),
            "buildDate": option_env!("GATELY_BUILD_DATE").unwrap_or(""),
            "goVersion": "",
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "hostname": hostname,
            "serverName": "",
            "customServerName": "",
            "pid": std::process::id(),
            "startTime": self.started_at,
            "configDir": self.config_dir.to_string_lossy().into_owned(),
            "goroutines": 0,
            "memSys": 0,
            "memAlloc": 0,
            "numCPU": cpus,
            "maxProcs": cpus,
            "timeZone": "UTC",
            "inDocker": false,
            "selfUpgrade": false,
            "build": self.build_profile(),
        })
    }

    /// 按模块前缀分发请求：未编译模块 404，已禁用模块 403，已路由但未实现 501。
    pub fn handle_request(&self, request: &Request) -> Response {
        let Some(path) = self.strip_safe_path(&request.path) else {
            return Response::not_found();
        };
        if request.method.eq_ignore_ascii_case("GET") && path == "/" {
            return Response::text(200, "Gately Rust");
        }
        let Some(rest) = path.strip_prefix("/api/") else {
            return Response::not_found();
        };
        let id = rest.split('/').next().unwrap_or("");
        if id.is_empty() {
            return Response::not_found();
        }
        match self.route_status(id) {
            RouteStatus::Absent => return Response::not_found(),
            RouteStatus::Disabled => return Response::forbidden(),
            RouteStatus::Ok => {}
        }

        let Some(entry) = self.entries.iter().find(|entry| entry.id == id) else {
            return Response::not_found();
        };
        let mut params = None;
        for route in entry.module.routes() {
            if !route.method.eq_ignore_ascii_case(&request.method) {
                continue;
            }
            let pattern = if route.path.is_empty() {
                format!("/api/{id}")
            } else if route.path.starts_with('/') {
                route.path.clone()
            } else {
                format!("/api/{id}/{}", route.path)
            };
            if let Some(found) = match_path(&pattern, path) {
                params = Some(found);
                break;
            }
        }
        let Some(params) = params else {
            return Response::not_found();
        };

        let mut routed = request.clone();
        routed.path = path.to_owned();
        routed.params = params;
        entry
            .module
            .handle(&routed)
            .unwrap_or_else(|| Response::text(501, "501 Not Implemented"))
    }

    fn strip_safe_path<'a>(&self, path: &'a str) -> Option<&'a str> {
        let prefix = self.settings.safe_path.trim();
        if prefix.is_empty() {
            return Some(path);
        }
        if path == prefix {
            return Some("/");
        }
        path.strip_prefix(prefix)
            .filter(|rest| rest.is_empty() || rest.starts_with('/'))
    }

    /// 保存设置：校验依赖、更新 GitHubToken provider 并返回是否需要重启。
    pub fn update_settings(&mut self, mut next: Settings) -> Result<bool, AppError> {
        next.normalize();
        next.validate().map_err(|err| AppError(err.0))?;
        let module_ids: Vec<&str> = self.entries.iter().map(|entry| entry.id).collect();
        validate_disabled(
            &module_ids,
            &self.absent,
            &next.disabled_modules,
            &self.requires,
            next.https_requires_ssl(),
        )?;
        let restart = self.settings.restart_required(&next);
        self.token_provider.set(next.github_token.clone());
        self.settings = next;
        Ok(restart)
    }
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    }
}

fn requirements<'a>(id: &str, requires: &'a HashMap<String, Vec<String>>) -> &'a [String] {
    requires.get(id).map_or(&[], Vec::as_slice)
}

/// 迭代到不动点：被已开启模块依赖的模块强制保持开启。
pub fn resolve_enabled(
    modules: &[&str],
    disabled: &[String],
    requires: &HashMap<String, Vec<String>>,
    https_requires_ssl: bool,
) -> Vec<String> {
    let disabled: HashSet<&str> = disabled.iter().map(String::as_str).collect();
    let mut enabled: HashMap<&str, bool> = modules
        .iter()
        .map(|id| (*id, !disabled.contains(id)))
        .collect();
    if https_requires_ssl {
        if let Some(value) = enabled.get_mut("ssl") {
            *value = true;
        }
    }
    loop {
        let snapshot = enabled.clone();
        let mut changed = false;
        for id in modules {
            if !snapshot.get(*id).copied().unwrap_or(false) {
                continue;
            }
            for dep in requirements(id, requires) {
                if let Some(value) = enabled.get_mut(dep.as_str()) {
                    if !*value {
                        *value = true;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    modules
        .iter()
        .filter(|id| enabled.get(**id).copied().unwrap_or(false))
        .map(|id| (*id).to_string())
        .collect()
}

/// 保存设置时校验关闭项：未知模块、被仍开启模块依赖的模块都拒绝关闭。
pub fn validate_disabled(
    modules: &[&str],
    absent: &HashSet<String>,
    disabled: &[String],
    requires: &HashMap<String, Vec<String>>,
    https_requires_ssl: bool,
) -> Result<(), AppError> {
    let known: HashSet<&str> = modules.iter().copied().collect();
    let disabled_set: HashSet<&str> = disabled.iter().map(String::as_str).collect();
    for id in &disabled_set {
        if !known.contains(id) && !absent.contains(*id) {
            return Err(AppError(format!("未知模块: {id}")));
        }
    }
    if https_requires_ssl && disabled_set.contains("ssl") && known.contains("ssl") {
        return Err(AppError("管理界面 HTTPS 依赖 ssl 模块".into()));
    }
    for id in modules {
        if disabled_set.contains(id) {
            continue;
        }
        for dep in requirements(id, requires) {
            if disabled_set.contains(dep.as_str()) {
                return Err(AppError(format!("{dep} 被 {} 依赖，不能关闭", id)));
            }
        }
    }
    Ok(())
}

/// 生成 `uci set/delete gately.main.safe_path` 的参数，保持 Go 版写法。
pub fn uci_safe_path_args(safe_path: &str) -> Vec<String> {
    if safe_path.is_empty() {
        vec!["-q".into(), "delete".into(), "gately.main.safe_path".into()]
    } else {
        vec![
            "-q".into(),
            "set".into(),
            format!("gately.main.safe_path={safe_path}"),
        ]
    }
}

/// 在 OpenWrt 上把安全入口回写到 UCI；非 Linux、缺少 `uci` 或缺少配置文件时静默跳过。
pub fn sync_uci_safe_path(safe_path: &str) -> Result<bool, AppError> {
    if cfg!(not(target_os = "linux")) || !Path::new("/etc/config/gately").exists() {
        return Ok(false);
    }
    let Some(uci) = find_in_path("uci") else {
        return Ok(false);
    };
    let args = uci_safe_path_args(safe_path);
    let status = Command::new(&uci)
        .args(&args)
        .output()
        .map_err(|err| AppError(err.to_string()))?;
    if !status.status.success() {
        return Err(AppError(format!(
            "uci 写入 safe_path 失败: {}",
            String::from_utf8_lossy(&status.stderr).trim()
        )));
    }
    let commit = Command::new(uci)
        .args(["commit", "gately"])
        .output()
        .map_err(|err| AppError(err.to_string()))?;
    if !commit.status.success() {
        return Err(AppError(format!(
            "uci commit 失败: {}",
            String::from_utf8_lossy(&commit.stderr).trim()
        )));
    }
    Ok(true)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn listen_host(listen: &str) -> &str {
    let listen = listen.trim();
    if listen.parse::<IpAddr>().is_ok() {
        return listen;
    }
    if let Some(inside) = listen
        .strip_prefix('[')
        .and_then(|value| value.split_once(']').map(|(host, _)| host))
    {
        return inside;
    }
    if let Some((host, port)) = listen.rsplit_once(':') {
        if port.chars().all(|digit| digit.is_ascii_digit()) {
            return host;
        }
    }
    listen
}

fn listen_exposed(listen: &str) -> bool {
    let host = listen_host(listen);
    if host.is_empty() {
        return true;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return false;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => !ip.is_loopback(),
        Err(_) => true,
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
    {
        return false;
    }
    let octets = ip.octets();
    !(octets[0] == 100 && (octets[1] & 0xc0) == 64)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_unicast_link_local()
        && !ip.is_multicast()
        && segments[0] & 0xfe00 != 0xfc00
}

/// Go `netip.Addr.Unmap` 只处理 `::ffff:` 映射地址，不处理 `::` 兼容地址。
fn mapped_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let segments = ip.segments();
    if segments[..5].iter().all(|segment| *segment == 0) && segments[5] == 0xffff {
        Some(Ipv4Addr::new(
            (segments[6] >> 8) as u8,
            segments[6] as u8,
            (segments[7] >> 8) as u8,
            segments[7] as u8,
        ))
    } else {
        None
    }
}

fn request_from_public(ip: &str) -> bool {
    let Ok(address) = ip.trim().parse::<IpAddr>() else {
        return false;
    };
    match address {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match mapped_v4(v6) {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_trusted_peer(ip: &str) -> bool {
    match ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_private(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback() || mapped_v4(v6).is_some_and(|v4| v4.is_private()),
        Err(_) => false,
    }
}

fn request_secure(request: &Request) -> bool {
    request
        .header("x-forwarded-proto")
        .is_some_and(|value| value.eq_ignore_ascii_case("https"))
        && is_trusted_peer(client_ip(request))
}

fn common_admin_name(username: &str) -> bool {
    matches!(
        username.trim().to_lowercase().as_str(),
        "admin" | "administrator" | "root" | "gately" | "user" | "test"
    )
}

fn compute_security(
    snapshot: &Snapshot,
    settings: &gately_core::Settings,
    exposed: bool,
    secure: bool,
) -> Value {
    let mut items: Vec<Value> = Vec::new();
    let mut add = |id: &str, max: u32, points: u32, status: &str| {
        let (points, status) = if points == 0 {
            (0, "ok")
        } else {
            (points, status)
        };
        items.push(json!({
            "id": id,
            "status": status,
            "points": points,
            "max": max,
        }));
    };

    if snapshot.password_issue.is_empty() {
        add("password", 35, 0, "ok");
    } else {
        add("password", 35, 35, "risk");
    }
    if snapshot.totp || snapshot.passkeys > 0 {
        add("twoFactor", 20, 0, "ok");
    } else if exposed {
        add("twoFactor", 20, 20, "warn");
    } else {
        add("twoFactor", 20, 10, "warn");
    }
    if !settings.safe_path.is_empty() || !exposed {
        add("entry", 15, 0, "ok");
    } else {
        add("entry", 15, 15, "warn");
    }
    if snapshot.max_fail > 10 || snapshot.lock_duration_secs < 300 {
        add("lockout", 10, 10, "warn");
    } else {
        add("lockout", 10, 0, "ok");
    }
    if exposed && !secure {
        add("https", 10, 10, "warn");
    } else {
        add("https", 10, 0, "ok");
    }
    // Rust 设置暂无陌生来源预算开关，沿用 Go 默认（未关闭）状态。
    add("globalLimit", 5, 0, "ok");
    if exposed && common_admin_name(&snapshot.username) {
        add("username", 5, 5, "warn");
    } else {
        add("username", 5, 0, "ok");
    }

    let score = items
        .iter()
        .fold(100i32, |score, item| {
            score - item["points"].as_u64().unwrap_or(0) as i32
        })
        .max(0);
    let level = if !snapshot.password_issue.is_empty() || (exposed && score < 60) {
        "risk"
    } else if score < 90 {
        "warn"
    } else {
        "good"
    };
    json!({
        "score": score,
        "level": level,
        "exposed": exposed,
        "passwordIssue": snapshot.password_issue,
        "items": items,
        "acknowledged": false,
        "ackItems": [],
    })
}

fn security_view(app: &App, snapshot: &Snapshot, request: &Request) -> Value {
    let exposed = listen_exposed(&app.settings().listen) || request_from_public(client_ip(request));
    compute_security(snapshot, app.settings(), exposed, request_secure(request))
}

#[cfg(test)]
mod tests {
    use super::{
        compute_security, listen_exposed, request_from_public, resolve_enabled, validate_disabled,
        App, AppHandler, Options, RouteStatus, Snapshot,
    };
    use gately_apitoken::{Input, Manager as TokenManager};
    use gately_auth::{AccountManager, DEFAULT_PASSWORD};
    use gately_config::Store;
    use gately_http::Handler;
    use gately_module::{Module, ModuleError, Request, Response, Route, Runtime};
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn lifecycle_lock() -> MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|error| error.into_inner())
    }

    struct PingModule;

    impl Module for PingModule {
        fn id(&self) -> &'static str {
            "ping"
        }

        fn title(&self) -> &'static str {
            "ping"
        }

        fn init(&mut self, _: &gately_module::Env) -> Result<(), ModuleError> {
            Ok(())
        }

        fn start(&mut self, _: &Runtime) -> Result<(), ModuleError> {
            Ok(())
        }

        fn stop(&mut self) -> Result<(), ModuleError> {
            Ok(())
        }

        fn routes(&self) -> Vec<Route> {
            vec![Route::new("GET", "")]
        }

        fn handle(&self, _: &Request) -> Option<Response> {
            Some(Response::text(200, "pong"))
        }
    }

    struct RecordingModule {
        id: &'static str,
        events: Arc<Mutex<Vec<String>>>,
        fail_start: bool,
    }

    impl RecordingModule {
        fn new(id: &'static str, events: Arc<Mutex<Vec<String>>>) -> Self {
            Self {
                id,
                events,
                fail_start: false,
            }
        }
    }

    impl Module for RecordingModule {
        fn id(&self) -> &'static str {
            self.id
        }

        fn title(&self) -> &'static str {
            self.id
        }

        fn init(&mut self, _: &gately_module::Env) -> Result<(), ModuleError> {
            self.events
                .lock()
                .unwrap()
                .push(format!("init:{}", self.id));
            Ok(())
        }

        fn start(&mut self, _: &Runtime) -> Result<(), ModuleError> {
            self.events
                .lock()
                .unwrap()
                .push(format!("start:{}", self.id));
            if self.fail_start {
                Err(ModuleError("boom".into()))
            } else {
                Ok(())
            }
        }

        fn stop(&mut self) -> Result<(), ModuleError> {
            self.events
                .lock()
                .unwrap()
                .push(format!("stop:{}", self.id));
            Ok(())
        }

        fn routes(&self) -> Vec<Route> {
            Vec::new()
        }
    }

    #[test]
    fn uci_arguments_follow_openwrt_contract() {
        assert_eq!(
            super::uci_safe_path_args("/secret"),
            vec!["-q", "set", "gately.main.safe_path=/secret"]
        );
        assert_eq!(
            super::uci_safe_path_args(""),
            vec!["-q", "delete", "gately.main.safe_path"]
        );
    }

    fn requires_webservice() -> HashMap<String, Vec<String>> {
        HashMap::from([("webservice".into(), vec!["ssl".into(), "waf".into()])])
    }

    #[test]
    fn dependency_closure_keeps_required_modules_enabled() {
        let modules = ["webservice", "ssl", "waf", "backup"];
        let enabled = resolve_enabled(
            &modules,
            &["ssl".into(), "waf".into()],
            &requires_webservice(),
            false,
        );
        assert_eq!(enabled, vec!["webservice", "ssl", "waf", "backup"]);
    }

    #[test]
    fn https_requires_ssl_and_validation_rejects_conflict() {
        let modules = ["ssl", "webservice"];
        let enabled = resolve_enabled(&modules, &["ssl".into()], &HashMap::new(), true);
        assert!(enabled.contains(&"ssl".to_string()));
        let err = validate_disabled(
            &modules,
            &HashSet::new(),
            &["ssl".into()],
            &HashMap::new(),
            true,
        )
        .unwrap_err();
        assert!(err.0.contains("HTTPS"));
    }

    struct ReadyProbe {
        ready: Arc<Mutex<Vec<bool>>>,
    }

    impl Module for ReadyProbe {
        fn id(&self) -> &'static str {
            "ready-probe"
        }

        fn title(&self) -> &'static str {
            "ready-probe"
        }

        fn init(&mut self, _: &gately_module::Env) -> Result<(), ModuleError> {
            Ok(())
        }

        fn start(&mut self, _: &Runtime) -> Result<(), ModuleError> {
            self.ready.lock().unwrap().push(gately_openports::ready());
            Ok(())
        }

        fn stop(&mut self) -> Result<(), ModuleError> {
            Ok(())
        }
    }

    #[test]
    fn start_all_marks_openports_startup_window() {
        let _guard = lifecycle_lock();
        let ready = Arc::new(Mutex::new(Vec::new()));
        let mut opts = Options::new("data");
        opts.settings = Some(gately_core::Settings {
            listen: ":16680".into(),
            https_listen: ":16443".into(),
            ..gately_core::Settings::default()
        });
        opts.modules = vec![Box::new(ReadyProbe {
            ready: Arc::clone(&ready),
        })];
        let mut app = App::new(opts).unwrap();

        app.init_all();
        app.start_all(&Runtime::new());
        assert_eq!(*ready.lock().unwrap(), vec![false]);
        assert!(gately_openports::ready());
        let ports = gately_openports::ports();
        assert!(ports.contains(&16680));
        assert!(ports.contains(&16443));

        app.stop_all();
        let ports = gately_openports::ports();
        assert!(!ports.contains(&16680));
        assert!(!ports.contains(&16443));
    }

    #[test]
    fn lifecycle_runs_init_start_and_reverse_stop() {
        let _guard = lifecycle_lock();
        let events = Arc::new(Mutex::new(Vec::new()));
        let mut opts = Options::new("data");
        opts.modules = vec![
            Box::new(RecordingModule::new("a", events.clone())),
            Box::new(RecordingModule::new("b", events.clone())),
        ];
        let mut app = App::new(opts).unwrap();
        app.init_all();
        app.start_all(&Runtime::new());
        app.stop_all();
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "init:a".to_string(),
                "init:b".to_string(),
                "start:a".to_string(),
                "start:b".to_string(),
                "stop:b".to_string(),
                "stop:a".to_string(),
            ]
        );
    }

    #[test]
    fn disabled_and_absent_route_status() {
        let mut opts = Options::new("data");
        opts.modules = vec![Box::new(RecordingModule::new(
            "webservice",
            Arc::new(Mutex::new(Vec::new())),
        ))];
        opts.absent.insert("waf".into());
        opts.settings = Some(gately_core::Settings {
            disabled_modules: vec!["webservice".into()],
            ..gately_core::Settings::default()
        });
        let app = App::new(opts).unwrap();
        assert_eq!(app.route_status("webservice"), RouteStatus::Disabled);
        assert_eq!(app.route_status("waf"), RouteStatus::Absent);
        assert_eq!(app.route_status("missing"), RouteStatus::Absent);
    }

    #[test]
    fn handler_maps_module_routes_and_status() {
        let mut opts = Options::new("data");
        opts.modules = vec![
            Box::new(PingModule),
            Box::new(RecordingModule::new(
                "off",
                Arc::new(Mutex::new(Vec::new())),
            )),
        ];
        opts.settings = Some(gately_core::Settings {
            disabled_modules: vec!["off".into()],
            ..gately_core::Settings::default()
        });
        let handler = AppHandler::new(App::new(opts).unwrap());

        let pong = handler.handle(&Request::new("GET", "/api/ping"));
        assert_eq!(pong.status, 200);
        assert_eq!(pong.body, b"pong");

        let disabled = handler.handle(&Request::new("GET", "/api/off"));
        assert_eq!(disabled.status, 403);

        let absent = handler.handle(&Request::new("GET", "/api/missing"));
        assert_eq!(absent.status, 404);

        let missing_route = handler.handle(&Request::new("GET", "/api/ping/unknown"));
        assert_eq!(missing_route.status, 404);
    }

    #[test]
    fn handler_honors_safe_path_and_status_route() {
        let mut opts = Options::new("data");
        opts.modules = vec![Box::new(PingModule)];
        opts.settings = Some(gately_core::Settings {
            safe_path: "/entry".into(),
            ..gately_core::Settings::default()
        });
        let handler = AppHandler::new(App::new(opts).unwrap());

        assert_eq!(
            handler.handle(&Request::new("GET", "/api/ping")).status,
            404
        );
        assert_eq!(
            handler
                .handle(&Request::new("GET", "/entry/api/ping"))
                .status,
            200
        );
        let status = handler.handle(&Request::new("GET", "/entry/api/status"));
        assert_eq!(status.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&status.body).unwrap();
        assert_eq!(body["modules"][0]["id"], "ping");
        assert_eq!(body["build"]["modules"][0], "ping");
    }

    #[test]
    fn invalid_safe_path_override_is_ignored() {
        let mut opts = Options::new("data");
        opts.safe_path = Some("/api/admin".into());
        let app = App::new(opts).unwrap();
        assert!(app.settings().safe_path.is_empty());
        assert!(app
            .logs()
            .lines(10)
            .iter()
            .any(|entry| entry.level == "warn"));
    }

    #[test]
    fn update_settings_refreshes_token_provider() {
        let mut opts = Options::new("data");
        opts.settings = Some(gately_core::Settings {
            github_token: "old".into(),
            ..gately_core::Settings::default()
        });
        let mut app = App::new(opts).unwrap();
        assert_eq!(app.token_provider().current(), "old");
        let mut next = app.settings().clone();
        next.github_token = "new".into();
        assert!(!app.update_settings(next).unwrap());
        assert_eq!(app.token_provider().current(), "new");
    }

    struct AuthFixtures {
        handler: AppHandler,
        session: String,
        viewer: String,
        status_token: String,
        logs_token: String,
    }

    fn auth_fixtures() -> AuthFixtures {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-app-auth-{nanos}"));
        let store = Store::open(dir.clone()).unwrap();
        let mut accounts = AccountManager::open(store.clone()).unwrap();
        accounts.set_password_cost(4);
        accounts.ensure_initialized(None).unwrap();
        accounts.add_user("viewer", "RiverBlue42!").unwrap();
        let session = accounts
            .login("1.2.3.4", "admin", DEFAULT_PASSWORD)
            .unwrap()
            .token;
        let viewer = accounts
            .login("1.2.3.4", "viewer", "RiverBlue42!")
            .unwrap()
            .token;

        let mut tokens =
            TokenManager::open(store, &["status".to_owned(), "logs".to_owned()]).unwrap();
        let (_, status_token) = tokens
            .create(Input::new("status", vec!["status:read".into()]))
            .unwrap();
        let (_, logs_token) = tokens
            .create(Input::new("logs", vec!["logs:read".into()]))
            .unwrap();

        let mut opts = Options::new(dir);
        opts.modules = vec![Box::new(PingModule)];
        let app = App::new(opts).unwrap();
        AuthFixtures {
            handler: AppHandler::with_managers(app, accounts, tokens),
            session,
            viewer,
            status_token,
            logs_token,
        }
    }

    fn bearer(method: &str, path: &str, token: &str) -> Request {
        let mut request = Request::new(method, path);
        request
            .headers
            .push(("authorization".into(), format!("Bearer {token}")));
        request
    }

    #[test]
    fn auth_middleware_accepts_sessions_and_api_tokens() {
        let fixtures = auth_fixtures();
        assert_eq!(
            fixtures
                .handler
                .handle(&Request::new("GET", "/api/status"))
                .status,
            401
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/status", "invalid"))
                .status,
            401
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/status", &fixtures.session))
                .status,
            200
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/status", &fixtures.status_token))
                .status,
            200
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/status", &fixtures.logs_token))
                .status,
            403
        );

        let mut cookie = Request::new("GET", "/api/status");
        cookie.headers.push((
            "cookie".into(),
            format!("gately_token={}; other=1", fixtures.session),
        ));
        assert_eq!(fixtures.handler.handle(&cookie).status, 200);
        assert_eq!(
            fixtures
                .handler
                .handle(&Request::new("POST", "/api/login"))
                .status,
            404
        );
    }

    #[test]
    fn readonly_sessions_cannot_write() {
        let fixtures = auth_fixtures();
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/status", &fixtures.viewer))
                .status,
            200
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("POST", "/api/account", &fixtures.viewer))
                .status,
            403
        );
    }

    fn json_body(response: &Response) -> serde_json::Value {
        serde_json::from_slice(&response.body).unwrap()
    }

    #[test]
    fn session_view_exposes_identity_and_password_issue() {
        let fixtures = auth_fixtures();
        let admin = fixtures
            .handler
            .handle(&bearer("GET", "/api/session", &fixtures.session));
        assert_eq!(admin.status, 200);
        let body = json_body(&admin);
        assert_eq!(body["username"], "admin");
        assert_eq!(body["role"], "admin");
        assert_eq!(body["passwordIssue"], "default");
        assert_eq!(body["defaultPassword"], true);
        assert!(body["disabledModules"].as_array().unwrap().is_empty());
        assert!(body["absentModules"].as_array().unwrap().is_empty());

        let viewer = fixtures
            .handler
            .handle(&bearer("GET", "/api/session", &fixtures.viewer));
        let body = json_body(&viewer);
        assert_eq!(body["username"], "viewer");
        assert_eq!(body["role"], "readonly");
        assert_eq!(body["passwordIssue"], "");
        assert_eq!(body["defaultPassword"], false);
    }

    #[test]
    fn status_and_system_info_expose_full_contract_fields() {
        let mut opts = Options::new("data");
        opts.modules = vec![Box::new(PingModule)];
        let handler = AppHandler::new(App::new(opts).unwrap());

        let status = handler.handle(&Request::new("GET", "/api/status"));
        assert_eq!(status.status, 200);
        let body = json_body(&status);
        for key in [
            "version",
            "commit",
            "buildDate",
            "goVersion",
            "os",
            "arch",
            "startTime",
            "goroutines",
            "memAlloc",
            "modules",
            "build",
            "timeZone",
            "configDir",
            "host",
            "serverName",
            "customServerName",
        ] {
            assert!(
                body.as_object().unwrap().contains_key(key),
                "缺少字段 {key}"
            );
        }
        assert_eq!(body["modules"][0]["id"], "ping");
        assert_eq!(body["build"]["modules"][0], "ping");

        let info = handler.handle(&Request::new("GET", "/api/system/info"));
        assert_eq!(info.status, 200);
        let body = json_body(&info);
        for key in [
            "version",
            "commit",
            "buildDate",
            "goVersion",
            "os",
            "arch",
            "hostname",
            "serverName",
            "customServerName",
            "pid",
            "startTime",
            "configDir",
            "goroutines",
            "memSys",
            "memAlloc",
            "numCPU",
            "maxProcs",
            "timeZone",
            "inDocker",
            "selfUpgrade",
            "build",
        ] {
            assert!(
                body.as_object().unwrap().contains_key(key),
                "缺少字段 {key}"
            );
        }
    }

    #[test]
    fn security_view_uses_auth_snapshot() {
        let fixtures = auth_fixtures();
        let response =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/security", &fixtures.session));
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body["passwordIssue"], "default");
        assert_eq!(body["exposed"], true);
        assert_eq!(body["level"], "risk");
        assert_eq!(body["items"].as_array().unwrap().len(), 7);
        assert_eq!(body["acknowledged"], false);
    }

    #[test]
    fn security_scoring_matches_go_rules() {
        let snapshot = Snapshot {
            username: "admin".into(),
            password_issue: String::new(),
            totp: true,
            passkeys: 1,
            password_login_off: false,
            max_fail: 5,
            lock_duration_secs: 900,
        };
        let settings = gately_core::Settings {
            safe_path: "/entry".into(),
            ..gately_core::Settings::default()
        };
        let status = compute_security(&snapshot, &settings, true, true);
        assert_eq!(status["score"], 95);
        assert_eq!(status["level"], "good");
        assert_eq!(status["items"][6]["id"], "username");
        assert_eq!(status["items"][6]["points"], 5);

        let weak = Snapshot {
            password_issue: "weak".into(),
            totp: false,
            passkeys: 0,
            ..snapshot
        };
        let status = compute_security(&weak, &settings, false, false);
        assert_eq!(status["level"], "risk");
        assert_eq!(status["items"][0]["points"], 35);
        assert_eq!(status["items"][1]["points"], 10);
    }

    #[test]
    fn public_ip_classification_matches_go_boundaries() {
        assert!(listen_exposed(":16680"));
        assert!(listen_exposed("0.0.0.0:16680"));
        assert!(!listen_exposed("127.0.0.1:16680"));
        assert!(!listen_exposed("[::1]:16680"));
        assert!(request_from_public("203.0.113.8"));
        assert!(!request_from_public("192.168.1.1"));
        assert!(!request_from_public("100.64.0.1"));
        assert!(!request_from_public("::1"));
    }
}
