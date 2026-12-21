//! Go 版 `internal/app` 的 Rust 阶段 2 骨架：设置、模块生命周期与依赖闭包。
//!
//! HTTP 服务尚未接入；这里先把 `Init → enabled 解析 → Start(正序) → Stop(逆序)`、
//! disabled 403 / absent 404 的状态判断和 GitHubToken 动态读取固定下来。

mod audit_api;
mod fileusers;
mod geoip_api;
mod import_api;
mod log_api;
mod metrics_api;
mod storage_api;

use gately_apitoken::{
    matches_scopes, required_scope, Manager as TokenManager, TokenError, ANY, DENIED, LEVEL_READ,
};
use gately_auth::{
    check_password_strength, new_totp_secret, token_from_request, totp_url, validate_totp,
    webauthn, AccountManager, AuthError, Role, Snapshot, COOKIE_NAME, ROLE_ADMIN, ROLE_READONLY,
};
use gately_config::Store;
use gately_core::{
    crypto::{base64url_decode, base64url_encode, sha256, sha256_hex},
    normalize_safe_path, GitHubTokenProvider, Settings,
};
use gately_http::{
    is_websocket_upgrade, match_path, one_shot_websocket, websocket_response, Handler,
    WebSocketConnection, LOCAL_ADDR_HEADER, REMOTE_ADDR_HEADER, WEBSOCKET_HEADER,
};
use gately_i18n::Lang;
use gately_logbuf::LogBuffer;
use gately_module::{
    hops, CheckEnv, CheckResult, Env, Identity, Module, Request, Response, Runtime, CHECK_FAIL,
    CHECK_INFO, CHECK_OK, CHECK_WARN,
};
use gately_servername as server_name;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 构建期从 `web/dist` 生成，字段只包含逻辑请求路径与字节数据。
#[derive(Debug, Clone, Copy)]
pub(crate) struct WebAsset {
    path: &'static str,
    bytes: &'static [u8],
    content_type: &'static str,
    gzip: bool,
}

include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));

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

const PASSKEY_CHALLENGE_TTL_SECS: i64 = 180;
const PASSKEY_MAX_PENDING: usize = 4096;
const PASSKEY_CLEANUP_THRESHOLD: usize = 2048;
const PASSKEY_MAX_PER_SOURCE: usize = 16;

#[derive(Debug, Clone)]
struct ChallengeEntry {
    expires: i64,
    source: String,
}

#[derive(Debug, Default)]
struct ChallengeStore {
    pending: HashMap<String, ChallengeEntry>,
    per_source: HashMap<String, usize>,
}

impl ChallengeStore {
    fn issue(&mut self, source: &str) -> Option<String> {
        let now = unix_seconds();
        if self.pending.len() >= PASSKEY_CLEANUP_THRESHOLD
            || self.source_count(source) >= PASSKEY_MAX_PER_SOURCE
        {
            self.clean_expired(now);
        }
        if self.source_count(source) >= PASSKEY_MAX_PER_SOURCE {
            return None;
        }
        if self.pending.len() >= PASSKEY_MAX_PENDING {
            let oldest = self
                .pending
                .iter()
                .min_by_key(|(_, entry)| entry.expires)
                .map(|(challenge, _)| challenge.clone());
            if let Some(challenge) = oldest {
                self.drop_entry(&challenge);
            }
        }
        let challenge = webauthn::new_challenge();
        self.pending.insert(
            challenge.clone(),
            ChallengeEntry {
                expires: now + PASSKEY_CHALLENGE_TTL_SECS,
                source: source.to_owned(),
            },
        );
        *self.per_source.entry(source.to_owned()).or_default() += 1;
        Some(challenge)
    }

    fn consume(&mut self, challenge: &str) -> bool {
        let Some(entry) = self.pending.remove(challenge) else {
            return false;
        };
        self.release(&entry.source);
        unix_seconds() < entry.expires
    }

    fn clean_expired(&mut self, now: i64) {
        let expired: Vec<String> = self
            .pending
            .iter()
            .filter(|(_, entry)| entry.expires <= now)
            .map(|(challenge, _)| challenge.clone())
            .collect();
        for challenge in expired {
            self.drop_entry(&challenge);
        }
    }

    fn source_count(&self, source: &str) -> usize {
        self.per_source.get(source).copied().unwrap_or(0)
    }

    fn drop_entry(&mut self, challenge: &str) {
        if let Some(entry) = self.pending.remove(challenge) {
            self.release(&entry.source);
        }
    }

    fn release(&mut self, source: &str) {
        let Some(count) = self.per_source.get_mut(source) else {
            return;
        };
        if *count <= 1 {
            self.per_source.remove(source);
        } else {
            *count -= 1;
        }
    }
}

type RestartHook = Arc<dyn Fn() + Send + Sync>;
type ResolvedRoute<'a> = (&'a ModuleEntry, String, Vec<(String, String)>);

/// 传给 HTTP 服务器的线程安全句柄；认证与业务处理都在这里完成。
pub struct AppHandler {
    app: Arc<Mutex<App>>,
    auth: Option<AuthState>,
    pending_totp: Mutex<String>,
    passkey_challenges: Mutex<ChallengeStore>,
    passkey_reg_challenges: Mutex<ChallengeStore>,
    restart: Option<RestartHook>,
    /// `GET/POST /api/system/public-ip` 的进程内缓存；对应 Go 的 `publicIPCache`。
    /// 只存最近一次结果，不落盘；10 秒内的刷新直接复用。
    public_ip_cache: Mutex<Option<(Instant, PublicIPResult)>>,
    /// `POST /api/system/probe` 的并发闸门，对应 Go 的 `probeSlots`（容量 4）。
    probe_inflight: Mutex<usize>,
    /// probe 的外部依赖；生产使用真实 TCP/curl，测试注入假实现。
    probe_deps: Mutex<ProbeDeps>,
    /// `GET /api/system/update` 与 `GET /api/system/update/state` 的检查结果缓存；
    /// 首次使用时从配置目录的 `update-check.json` 读取。
    update_cache: Mutex<Option<UpdateCache>>,
    /// 更新检查的外部依赖；生产使用 curl 匿名 GET，测试注入假实现。
    update_deps: Mutex<UpdateDeps>,
    /// 更新检查互斥锁；对应 Go 的 `updCheckMu`，并发请求只访问一次 GitHub。
    update_check_lock: Mutex<()>,
    /// `POST /api/system/upgrade` 的进度快照；对应 Go 的 `upgradeSt`。
    upgrade_state: Arc<Mutex<UpgradeStatus>>,
    /// 当前在线升级的取消开关；只覆盖查询版本、下载与校验阶段。
    upgrade_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    /// 在线升级与上传升级共用的并发闸门；成功在线升级后保持占用直到重启。
    upgrading: Arc<AtomicBool>,
    /// 升级流程的外部依赖；生产使用 curl / minisign / 命令执行，测试注入假实现。
    upgrade_deps: Mutex<UpgradeDeps>,
    /// 测试用：允许默认密码会话调用升级接口，避免与全局默认密码闸门混淆。
    #[cfg(test)]
    upgrade_allow_default_password: Mutex<bool>,
    /// `GET/DELETE /api/system/nettraffic` 的小时桶记录器；后台采样写入，GET 只查询。
    net_traffic: Mutex<NetTrafficRecorder>,
    /// WebDAV/FTP/SMB 共用的文件服务共享用户注册表。
    fileusers: fileusers::FileUsersRegistry,
    /// 操作审计日志写入句柄；独立的 Mutex，不与 App 全局锁嵌套。
    audit: audit_api::AuditLog,
    /// `GET /api/webservice/listeners` 弱 ETag 的进程盐；重启后旧 ETag 立即失效。
    etag_salt: [u8; 16],
}

impl AppHandler {
    pub fn new(app: App) -> Self {
        let net_traffic = Self::new_net_traffic(&app);
        let fileusers = fileusers::FileUsersRegistry::new(app.config_dir());
        let audit = audit_api::AuditLog::new(app.config_dir());
        Self {
            app: Arc::new(Mutex::new(app)),
            auth: None,
            pending_totp: Mutex::new(String::new()),
            passkey_challenges: Mutex::new(ChallengeStore::default()),
            passkey_reg_challenges: Mutex::new(ChallengeStore::default()),
            restart: None,
            public_ip_cache: Mutex::new(None),
            probe_inflight: Mutex::new(0),
            probe_deps: Mutex::new(ProbeDeps::default()),
            update_cache: Mutex::new(None),
            update_deps: Mutex::new(UpdateDeps::default()),
            update_check_lock: Mutex::new(()),
            upgrade_state: Arc::new(Mutex::new(UpgradeStatus::default())),
            upgrade_cancel: Arc::new(Mutex::new(None)),
            upgrading: Arc::new(AtomicBool::new(false)),
            upgrade_deps: Mutex::new(UpgradeDeps::default()),
            #[cfg(test)]
            upgrade_allow_default_password: Mutex::new(false),
            net_traffic: Mutex::new(net_traffic),
            fileusers,
            audit,
            etag_salt: new_etag_salt(),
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
        let domains = scope_domain_ids(&app);
        let tokens =
            TokenManager::open(store, &domains).map_err(|error| AppError(error.to_string()))?;
        Ok(Self::with_managers(app, accounts, tokens))
    }

    pub fn with_managers(app: App, accounts: AccountManager, tokens: TokenManager) -> Self {
        let net_traffic = Self::new_net_traffic(&app);
        let fileusers = fileusers::FileUsersRegistry::new(app.config_dir());
        let audit = audit_api::AuditLog::new(app.config_dir());
        let mut tokens = tokens;
        tokens.set_domains(&scope_domain_ids(&app));
        Self {
            app: Arc::new(Mutex::new(app)),
            auth: Some(AuthState {
                accounts: Mutex::new(accounts),
                tokens: Mutex::new(tokens),
            }),
            pending_totp: Mutex::new(String::new()),
            passkey_challenges: Mutex::new(ChallengeStore::default()),
            passkey_reg_challenges: Mutex::new(ChallengeStore::default()),
            restart: None,
            public_ip_cache: Mutex::new(None),
            probe_inflight: Mutex::new(0),
            probe_deps: Mutex::new(ProbeDeps::default()),
            update_cache: Mutex::new(None),
            update_deps: Mutex::new(UpdateDeps::default()),
            update_check_lock: Mutex::new(()),
            upgrade_state: Arc::new(Mutex::new(UpgradeStatus::default())),
            upgrade_cancel: Arc::new(Mutex::new(None)),
            upgrading: Arc::new(AtomicBool::new(false)),
            upgrade_deps: Mutex::new(UpgradeDeps::default()),
            #[cfg(test)]
            upgrade_allow_default_password: Mutex::new(false),
            net_traffic: Mutex::new(net_traffic),
            fileusers,
            audit,
            etag_salt: new_etag_salt(),
        }
    }

    pub fn app(&self) -> Arc<Mutex<App>> {
        Arc::clone(&self.app)
    }

    /// 注入响应写出后触发的重启回调；主程序把它绑定到 Runtime::cancel。
    pub fn with_restart(mut self, restart: impl Fn() + Send + Sync + 'static) -> Self {
        self.restart = Some(Arc::new(restart));
        self
    }

    fn schedule_restart(&self) {
        let Some(restart) = self.restart.clone() else {
            return;
        };
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(500));
            restart();
        });
    }

    /// 启动网流量后台采样：立即采样一次，之后每 60 秒一次，直到 Runtime 取消。
    /// 与 GET 的按需采样共用 `maybe_sample` 的 60 秒门限，不会重复计数。
    pub fn start_net_traffic_sampler(self: &Arc<Self>, runtime: Arc<Runtime>) {
        self.start_net_traffic_sampler_with_interval(
            runtime,
            Duration::from_secs(NET_TRAFFIC_SAMPLE_INTERVAL as u64),
        );
    }

    /// 测试入口：用自定义间隔运行同一采样循环，避免等待 60 秒。
    fn start_net_traffic_sampler_with_interval(
        self: &Arc<Self>,
        runtime: Arc<Runtime>,
        interval: Duration,
    ) {
        let handler = Arc::clone(self);
        thread::spawn(move || {
            handler.sample_net_traffic_once();
            while !runtime.is_cancelled() {
                let deadline = Instant::now() + interval;
                loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() || runtime.is_cancelled() {
                        break;
                    }
                    thread::sleep(remaining.min(Duration::from_millis(200)));
                }
                if runtime.is_cancelled() {
                    break;
                }
                handler.sample_net_traffic_once();
            }
        });
    }

    /// 采样一次：先复制设置并释放 app 锁，再加记录器锁复用现有 `maybe_sample` 逻辑。
    fn sample_net_traffic_once(&self) {
        let (enabled, retention_days) = {
            let app = self.app.lock().unwrap_or_else(|error| error.into_inner());
            (
                !app.settings().disable_net_traffic,
                app.settings().net_traffic_days,
            )
        };
        self.net_traffic
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .maybe_sample(enabled, retention_days);
    }

    /// 退出前把尚未到落盘间隔的增量写入文件；对应 Go 的 `netTraffic.Flush()`。
    pub fn flush_net_traffic(&self) {
        let mut recorder = self
            .net_traffic
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let now = recorder.clock.now();
        recorder.flush(now);
    }

    /// 测试注入点：替换记录器（含假计数器来源与时钟）。
    #[cfg(test)]
    fn set_net_traffic_recorder(&self, recorder: NetTrafficRecorder) {
        *self
            .net_traffic
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = recorder;
    }

    /// 非 API 的 GET 请求交给嵌入式前端处理；安全入口前缀沿用 `strip_safe_path`。
    fn is_static_get(&self, request: &Request) -> bool {
        if !request.method.eq_ignore_ascii_case("GET") {
            return false;
        }
        let app = self.app.lock().unwrap_or_else(|error| error.into_inner());
        app.strip_safe_path(&request.path)
            .is_some_and(|path| !path.starts_with("/api/"))
    }

    /// 提供前端静态资源与 SPA 回退；API 路径不会进入这里。
    fn handle_static(&self, request: &Request) -> Response {
        if !request.method.eq_ignore_ascii_case("GET") {
            return Response::not_found();
        }
        let Some(path) = self
            .app
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .strip_safe_path(&request.path)
            .map(str::to_owned)
        else {
            return Response::not_found();
        };
        serve_static(request, &path)
    }

    fn auth_path(&self, request: &Request) -> String {
        let app = self.app.lock().unwrap_or_else(|error| error.into_inner());
        app.strip_safe_path(&request.path)
            .unwrap_or(&request.path)
            .to_owned()
    }

    /// 与 Go i18n 中间件一致：在输出边界翻译 API 错误响应及允许翻译的 JSON 响应。
    fn finish_response(&self, request: &Request, mut response: Response) -> Response {
        let path = self.auth_path(request);
        let lang = log_lang(request);
        if lang == Lang::ZhCN || !path.starts_with("/api/") {
            return response;
        }
        let content_type = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.as_str())
            .unwrap_or("");
        // 日志成功响应已在处理器内按请求语言翻译；错误响应不受 skip 影响，仍在这里翻译。
        let is_log = path == "/api/logs"
            || path.starts_with("/api/logs/")
            || path.ends_with("/logs")
            || path.contains("/logs/");
        let is_get = request.method.eq_ignore_ascii_case("GET");
        if !gately_i18n::should_capture(response.status, content_type, &path, is_get, is_log) {
            return response;
        }
        let body = match String::from_utf8(response.body) {
            Ok(body) => body,
            Err(error) => {
                response.body = error.into_bytes();
                return response;
            }
        };
        if let Some(translated) = gately_i18n::translate_response_body(
            lang,
            &path,
            content_type,
            response.status,
            &body,
            is_get,
            is_log,
        ) {
            response.body = translated.into_bytes();
        } else {
            response.body = body.into_bytes();
        }
        response
    }

    /// 与 Go `withETag` 一致：只处理 200 的监听列表，命中 If-None-Match 时返回空体 304。
    fn with_listeners_etag(
        &self,
        request: &Request,
        path: &str,
        mut response: Response,
    ) -> Response {
        if request.method != "GET" || path != "/api/webservice/listeners" || response.status != 200
        {
            return response;
        }
        let write_allowed = request
            .identity
            .as_ref()
            .is_some_and(|identity| matches_scopes(&identity.scopes, "webservice:write"));
        let tag = list_etag(
            &self.etag_salt,
            log_lang(request).as_str(),
            write_allowed,
            &response.body,
        );
        if etag_matches(request.header("if-none-match"), &tag) {
            response.status = 304;
            response.headers.clear();
            response.body.clear();
            response.headers.push(("etag".into(), tag));
            response
                .headers
                .push(("vary".into(), "Accept-Language".into()));
            response
                .headers
                .push(("cache-control".into(), "no-store".into()));
        } else {
            response.headers.push(("etag".into(), tag));
            response
                .headers
                .push(("vary".into(), "Accept-Language".into()));
        }
        response
    }

    /// 中心请求审计，对应 Go `audit.Log.Middleware`：只记经认证（有 identity）的 `/api/` 请求。
    /// 变更类方法与敏感读取才记，公开路由与 401/403 拒绝的请求天然不记。
    /// WebSocket 升级不经过这里，由 `websocket()` 在握手成功后按 101 单独记录。
    fn record_api_audit(&self, request: &Request, response: &Response) {
        let Some(identity) = request.identity.as_ref() else {
            return;
        };
        let path = self.auth_path(request);
        if !path.starts_with("/api/") {
            return;
        }
        let method = request.method.to_ascii_uppercase();
        let (category, should_record) = if matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS") {
            (audit_api::CATEGORY_ACCESS, audit_api::sensitive_read(&path))
        } else {
            (
                audit_api::CATEGORY_CHANGE,
                !audit_api::skipped(&method, &path),
            )
        };
        if !should_record {
            return;
        }
        self.audit.record(audit_api::AuditEntry {
            time: String::new(),
            actor: identity.user.clone(),
            ip: access_remote_addr(request),
            // Go 的 ViaOf 依赖可信代理配置，本版无法 1:1 还原，合法降级为空串。
            via: String::new(),
            category: category.to_owned(),
            module: audit_api::module_of(&path),
            method,
            path,
            status: i64::from(response.status),
            detail: String::new(),
        });
    }

    /// WebSocket 升级审计：Go 的 statusWriter 在 Hijack 后把状态码固定为 101，
    /// 中间件只对敏感 GET 路径记录。这里在确认拿到长连接后写同一条 access 记录。
    fn record_websocket_audit(&self, request: &Request) {
        let Some(identity) = request.identity.as_ref() else {
            return;
        };
        let path = self.auth_path(request);
        if !path.starts_with("/api/") || !audit_api::sensitive_read(&path) {
            return;
        }
        self.audit.record(audit_api::AuditEntry {
            time: String::new(),
            actor: identity.user.clone(),
            ip: access_remote_addr(request),
            via: String::new(),
            category: audit_api::CATEGORY_ACCESS.to_owned(),
            module: audit_api::module_of(&path),
            method: request.method.to_ascii_uppercase(),
            path,
            status: 101,
            detail: String::new(),
        });
    }

    /// 显式登录/登出审计：这些是公开路由，中心链因没有 identity 不会重复记录。
    /// 缺口：third / fnOS / gateway / cli 的显式登录点尚无对应认证入口。
    fn record_login_audit(
        &self,
        actor: String,
        status: u16,
        detail: &str,
        path: &str,
        request: &Request,
    ) {
        self.audit.record(audit_api::AuditEntry {
            time: String::new(),
            actor,
            ip: client_ip(request).to_owned(),
            via: String::new(),
            category: audit_api::CATEGORY_LOGIN.to_owned(),
            module: String::new(),
            method: "POST".to_owned(),
            path: path.to_owned(),
            status: i64::from(status),
            detail: detail.to_owned(),
        });
    }

    fn authenticate(&self, request: &Request) -> Result<Request, Response> {
        let Some(auth) = self.auth.as_ref() else {
            return Ok(request.clone());
        };
        let path = self.auth_path(request);
        if is_public_route(&request.method, &path) {
            return Ok(request.clone());
        }

        if let Some(raw) = bearer_token(request) {
            let mut tokens = auth
                .tokens
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Ok(token) = tokens.authenticate(raw, client_ip(request)) {
                let need = required_scope(&request.method, &path);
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
                    scopes: token.scopes.clone(),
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
            scopes: if role == ROLE_ADMIN {
                vec!["*".to_string()]
            } else {
                Vec::new()
            },
        });
        if role == ROLE_READONLY {
            let mut scope_request = authenticated.clone();
            scope_request.path = path;
            if !readonly_allowed(&scope_request) {
                return Err(json_error(403, "只读账号不能执行此操作"));
            }
        }
        Ok(authenticated)
    }

    /// 管理端核心接口；认证已在 `handle` 中完成，这里负责路由与视图。
    fn handle_admin(&self, request: &Request) -> Option<Response> {
        let method = request.method.to_ascii_uppercase();
        // probe 最长可等待 5 秒，先在短锁内识别并直接处理，避免占住全局 App 锁。
        let path = self.auth_path(request);
        if method == "POST" && path == "/api/system/probe" {
            return Some(self.handle_probe(request));
        }
        let mut app = self.app.lock().unwrap_or_else(|error| error.into_inner());
        let path = app.strip_safe_path(&request.path)?.to_owned();
        match method.as_str() {
            "GET" => {
                return match path.as_str() {
                    "/api/session" => Some(self.session_view(&app, request)),
                    "/api/openapi.json" => {
                        Some(Response::json(200, gately_openapi::openapi_json()))
                    }
                    "/api/status" => Some(Response::json(200, app.status_view().to_string())),
                    "/api/tokens" => Some(self.handle_token_list()),
                    "/api/tokens/scopes" => Some(json_response(json!(scope_domains(&app)))),
                    "/api/fileusers" => Some(self.fileusers.view(&app)),
                    "/api/fileusers/secrets" => Some(self.fileusers.secrets()),
                    "/api/geoip/lookup" => Some(self.handle_geo_lookup(&app, request)),
                    "/api/metrics" => Some(self.handle_metrics(&app)),
                    "/api/system/storage" => Some(self.handle_storage(&app)),
                    "/api/system/info" => {
                        Some(Response::json(200, app.system_info_view().to_string()))
                    }
                    "/api/system/public-ip" => Some(self.handle_public_ip()),
                    "/api/system/nettraffic" => Some(self.handle_nettraffic(&app, request)),
                    "/api/system/access-path" => Some(self.handle_access_path(&app, request)),
                    "/api/system/update" => Some(self.handle_check_update(&app, request)),
                    "/api/system/update/state" => Some(self.handle_update_state(&app)),
                    "/api/system/upgrade/status" => Some(self.handle_upgrade_status()),
                    "/api/system/onboarding" => Some(self.handle_onboarding(&app)),
                    "/api/system/security" => {
                        let snapshot = self.account_snapshot();
                        Some(Response::json(
                            200,
                            security_view(&app, &snapshot, request).to_string(),
                        ))
                    }
                    "/api/system/settings" => Some(self.settings_view(&app)),
                    "/api/system/settings/secrets" => Some(Response::json(
                        200,
                        third_login_secrets(&app.settings().third_login).to_string(),
                    )),
                    "/api/system/backup" => Some(self.handle_backup(&app)),
                    "/api/system/diagnostics" => Some(self.handle_diagnostics(&app, request)),
                    "/api/account/ui-theme" => match load_ui_theme(app.config_dir()) {
                        Ok(theme) => Some(json_response(serde_json::to_value(theme).unwrap())),
                        Err(error) => Some(json_error(500, &error.0)),
                    },
                    "/api/account/password-login" => Some(self.password_login_view()),
                    "/api/account/totp" => Some(self.totp_status()),
                    "/api/account/users" => Some(self.user_list_view()),
                    "/api/account/passkeys" => Some(self.passkey_list_view()),
                    "/api/system/confirm" => Some(json_response(app.confirm_view())),
                    "/api/system/confirm/connect" => {
                        if !is_websocket_upgrade(request) {
                            Some(json_error(400, "需要 WebSocket 连接"))
                        } else {
                            let arrived = unix_seconds();
                            match app.confirm_pending(arrived) {
                                Ok(status) => {
                                    Some(websocket_response(json!({"status": status}).to_string()))
                                }
                                Err(error) => Some(websocket_response(
                                    json!({"status": "error", "error": error.0}).to_string(),
                                )),
                            }
                        }
                    }
                    "/api/history" => Some(self.handle_history_list(&app)),
                    "/api/audit" => Some(self.handle_audit(&app, request)),
                    path if match_path("/api/history/{name}/{id}/diff", path).is_some() => {
                        let params = match_path("/api/history/{name}/{id}/diff", path).unwrap();
                        Some(self.handle_history_diff(&app, &params[0].1, &params[1].1))
                    }
                    _ => None,
                };
            }
            "POST" => return self.handle_admin_post(&mut app, &path, request),
            "DELETE" => return self.handle_admin_delete(&mut app, &path, request),
            "PUT" => {}
            _ => return None,
        }
        match path.as_str() {
            "/api/fileusers" => Some(self.fileusers.put(&app, request)),
            "/api/system/settings" => {
                let confirm_requested = request
                    .header("x-gately-confirm")
                    .is_some_and(|value| value.trim() == "1");
                let old_settings = if confirm_requested {
                    fs::read(app.config_dir().join("gately.json")).ok()
                } else {
                    None
                };
                let mut body = match parse_json_body(request) {
                    Ok(body) => body,
                    Err(response) => return Some(response),
                };
                restore_third_login_secrets(&mut body, &app.settings().third_login);
                let mut next: Settings = match serde_json::from_value(body.clone()) {
                    Ok(settings) => settings,
                    Err(error) => return Some(json_error(400, &error.to_string())),
                };
                next.normalize();
                if let Err(error) = validate_third_login(&next.third_login) {
                    return Some(json_error(400, &error.0));
                }
                if let Some(hours) = body.get("sessionHours").and_then(Value::as_i64) {
                    if hours != 0 {
                        if let Some(auth) = self.auth.as_ref() {
                            let mut accounts = auth
                                .accounts
                                .lock()
                                .unwrap_or_else(|error| error.into_inner());
                            if let Err(error) = accounts.set_token_ttl(hours) {
                                return Some(json_error(400, &error.to_string()));
                            }
                        }
                    }
                }
                match app.update_settings(next) {
                    Ok(_) => {
                        if confirm_requested {
                            let current = fs::read(app.config_dir().join("gately.json")).ok();
                            if old_settings.as_deref() != current.as_deref() {
                                let files = HashMap::from([(
                                    "gately".to_owned(),
                                    old_settings.and_then(|bytes| String::from_utf8(bytes).ok()),
                                )]);
                                if let Err(error) = app.begin_confirm(files) {
                                    return Some(json_error(500, &error.0));
                                }
                            }
                        }
                        Some(self.settings_view(&app))
                    }
                    Err(error) => Some(json_error(400, &error.0)),
                }
            }
            "/api/system/server-name" => {
                let body = match parse_json_body(request) {
                    Ok(body) => body,
                    Err(response) => return Some(response),
                };
                let Some(raw) = body.get("serverName").and_then(Value::as_str) else {
                    return Some(json_error(400, "serverName 不能为空"));
                };
                let name = match server_name::normalize(raw) {
                    Ok(name) => name,
                    Err(error) => return Some(json_error(400, &error.to_string())),
                };
                if let Err(error) = app.set_server_name(&name) {
                    return Some(json_error(500, &error.0));
                }
                Some(json_response(json!({
                    "serverName": server_name::get(),
                    "custom": name,
                })))
            }
            "/api/account/ui-theme" => {
                let body = match parse_json_body(request) {
                    Ok(body) => body,
                    Err(response) => return Some(response),
                };
                let theme: UiTheme = match serde_json::from_value(body) {
                    Ok(theme) => theme,
                    Err(error) => return Some(json_error(400, &error.to_string())),
                };
                if !valid_ui_theme(&theme) {
                    return Some(json_error(400, "主题偏好无效"));
                }
                if let Err(error) = save_ui_theme(app.config_dir(), &theme) {
                    return Some(json_error(500, &error.0));
                }
                Some(json_response(serde_json::to_value(theme).unwrap()))
            }
            "/api/account/ui-language" => {
                let body = match parse_json_body(request) {
                    Ok(body) => body,
                    Err(response) => return Some(response),
                };
                let Some(raw) = body.get("language").and_then(Value::as_str) else {
                    return Some(json_error(400, "不支持的语言"));
                };
                let Some(lang) = Lang::normalize(raw) else {
                    return Some(json_error(400, "不支持的语言"));
                };
                let language = lang.as_str().to_owned();
                if let Err(error) = app.set_ui_language(&language) {
                    return Some(json_error(500, &error.0));
                }
                Some(json_response(json!({"uiLanguage": language})))
            }
            "/api/account" => Some(self.handle_account_put(request)),
            "/api/account/password-login" => Some(self.handle_password_login_put(request)),
            "/api/system/security/ack" => Some(self.handle_security_ack(&mut app, request)),
            "/api/tokens/order" => Some(self.handle_token_order(request)),
            "/api/tokens/group" => Some(self.handle_token_group(request)),
            path if match_path("/api/tokens/{id}", path).is_some() => {
                let params = match_path("/api/tokens/{id}", path).unwrap();
                Some(self.handle_token_update(&app, request, &params[0].1))
            }
            _ => match_path("/api/account/users/{name}", path.as_str())
                .map(|params| self.handle_user_password(request, &params[0].1)),
        }
    }

    fn password_login_view(&self) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        json_response(json!({
            "disabled": accounts.password_login_off(),
            "passkeys": accounts.passkeys().len(),
        }))
    }

    fn totp_status(&self) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        json_response(json!({"enabled": accounts.totp_enabled()}))
    }

    fn user_list_view(&self) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        json_response(serde_json::to_value(accounts.users()).unwrap())
    }

    fn passkey_list_view(&self) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        json_response(serde_json::to_value(accounts.passkeys()).unwrap())
    }

    fn handle_passkey_begin(&self, request: &Request) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let (ids, username) = {
            let accounts = auth
                .accounts
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            (accounts.passkey_ids(), accounts.username().to_owned())
        };
        let challenge = {
            let mut store = self
                .passkey_reg_challenges
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match store.issue("") {
                Some(challenge) => challenge,
                None => return json_error(429, "请求过于频繁，请稍后再试"),
            }
        };
        let host = request.header("host").unwrap_or("localhost");
        json_response(json!({
            "challenge": challenge,
            "rp": {"id": webauthn::rp_id(host), "name": "Gately"},
            "user": {
                "id": passkey_user_handle(),
                "name": username.clone(),
                "displayName": username,
            },
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "excludeCredentials": ids
                .into_iter()
                .map(|id| json!({"type": "public-key", "id": id}))
                .collect::<Vec<_>>(),
            "authenticatorSelection": {
                "residentKey": "required",
                "userVerification": "required",
            },
            "attestation": "none",
            "timeout": 120000,
        }))
    }

    fn handle_passkey_register(&self, request: &Request) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let challenge = body
            .get("challenge")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        {
            let mut store = self
                .passkey_reg_challenges
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if !store.consume(&challenge) {
                return json_error(400, "挑战已过期，请重新开始");
            }
        }
        let supplied_name = body.get("name").and_then(Value::as_str).unwrap_or_default();
        let name = if supplied_name.is_empty() {
            "Passkey"
        } else {
            supplied_name
        };
        if name.chars().count() > 40 {
            return json_error(400, "名称过长");
        }
        let password = body
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let fallback = Value::Null;
        let credential = body.get("credential").unwrap_or(&fallback);
        let host = request.header("host").unwrap_or("localhost");
        let parsed = match webauthn::parse_registration(credential, &challenge, host, name) {
            Ok(parsed) => parsed,
            Err(error) => return json_error(400, &error),
        };
        let view = {
            let mut accounts = auth
                .accounts
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match accounts.add_passkey(password, parsed) {
                Ok(()) => serde_json::to_value(accounts.passkeys()).unwrap(),
                Err(error) => return auth_error_response(error),
            }
        };
        json_response(view)
    }

    fn handle_passkey_delete(&self, request: &Request, id: &str) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let password = body
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let view = {
            let mut accounts = auth
                .accounts
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match accounts.remove_passkey(password, id) {
                Ok(()) => serde_json::to_value(accounts.passkeys()).unwrap(),
                Err(AuthError::InvalidInput(text)) if text == "Passkey 不存在" => {
                    return json_error(404, &text)
                }
                Err(error) => return auth_error_response(error),
            }
        };
        json_response(view)
    }

    fn handle_passkey_login_begin(&self, request: &Request) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let has_passkey = {
            let accounts = auth
                .accounts
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            !accounts.passkey_ids().is_empty()
        };
        if !has_passkey {
            return json_error(400, "尚未注册 Passkey");
        }
        let source = challenge_source(client_ip(request));
        let challenge = {
            let mut store = self
                .passkey_challenges
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            match store.issue(&source) {
                Some(challenge) => challenge,
                None => return json_error(429, "请求过于频繁，请稍后再试"),
            }
        };
        let host = request.header("host").unwrap_or("localhost");
        json_response(json!({
            "challenge": challenge,
            "rpId": webauthn::rp_id(host),
            "userVerification": "required",
            "timeout": 120000,
            "allowCredentials": [],
        }))
    }

    fn handle_passkey_login_finish(&self, request: &Request) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let challenge = body
            .get("challenge")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        {
            let mut store = self
                .passkey_challenges
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if !store.consume(&challenge) {
                return json_error(400, "挑战已过期，请重新开始");
            }
        }
        let fallback = Value::Null;
        let credential = body.get("credential").unwrap_or(&fallback);
        let credential_id = credential
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let host = request.header("host").unwrap_or("localhost");
        let (username, result) = {
            let mut accounts = auth
                .accounts
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let username = accounts.username().to_owned();
            let result = accounts.login_passkey(client_ip(request), &credential_id, |stored| {
                webauthn::verify_assertion(stored, credential, &challenge, host)
                    .map_err(AuthError::InvalidInput)
            });
            (username, result)
        };
        let session = match result {
            Ok(session) => session,
            Err(error) => {
                let throttled = matches!(&error, AuthError::Locked | AuthError::Busy);
                let message = error.to_string();
                // 与 Go 一致：429 响应仍以 401 写入审计，限流错误只改 HTTP 状态。
                self.record_login_audit(
                    username,
                    401,
                    &message,
                    "/api/login/passkey/finish",
                    request,
                );
                return json_error(if throttled { 429 } else { 401 }, &message);
            }
        };
        self.record_login_audit(
            username.clone(),
            200,
            "Passkey 登录",
            "/api/login/passkey/finish",
            request,
        );
        let mut response = json_response(json!({
            "username": username,
            "expires": rfc3339_from_unix(session.expires),
        }));
        let secure = if request_secure(request) {
            "; Secure"
        } else {
            ""
        };
        response.headers.push((
            "set-cookie".into(),
            format!(
                "{COOKIE_NAME}={}; Path=/; Expires={}; HttpOnly; SameSite=Strict{secure}",
                session.token,
                http_date_from_unix(session.expires)
            ),
        ));
        response
    }

    fn handle_password_login(&self, request: &Request) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let username = body
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let password = body
            .get("password")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let code = body
            .get("code")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        let result = {
            let mut accounts = auth
                .accounts
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            accounts.login_with_code(client_ip(request), &username, &password, code.as_deref())
        };
        let session = match result {
            Ok(session) => session,
            Err(error) if matches!(error, AuthError::TotpRequired) => {
                let message = error.to_string();
                // 密码正确但缺少验证码：对齐 Go :734-738，不记审计。
                return Response::json(
                    401,
                    json!({"error": message, "totpRequired": true}).to_string(),
                );
            }
            Err(error) if matches!(error, AuthError::Locked | AuthError::Busy) => {
                let message = error.to_string();
                // 响应 429，但审计沿用 Go 的固定 401（见 Go :741/:744-748）。
                self.record_login_audit(
                    clip_actor(&username),
                    401,
                    &message,
                    "/api/login",
                    request,
                );
                return json_error(429, &message);
            }
            Err(error) => {
                let message = error.to_string();
                self.record_login_audit(
                    clip_actor(&username),
                    401,
                    &message,
                    "/api/login",
                    request,
                );
                return json_error(401, &message);
            }
        };
        self.record_login_audit(
            clip_actor(&username),
            200,
            "密码登录",
            "/api/login",
            request,
        );
        let mut response = json_response(json!({
            "username": username,
            "expires": rfc3339_from_unix(session.expires),
        }));
        let secure = if request_secure(request) {
            "; Secure"
        } else {
            ""
        };
        response.headers.push((
            "set-cookie".into(),
            format!(
                "{COOKIE_NAME}={}; Path=/; Expires={}; HttpOnly; SameSite=Strict{secure}",
                session.token,
                http_date_from_unix(session.expires)
            ),
        ));
        response
    }

    fn handle_logout(&self, request: &Request) -> Response {
        let token = token_from_request(request).to_owned();
        let verified_user = if let Some(auth) = self.auth.as_ref() {
            if !token.is_empty() {
                let mut accounts = auth
                    .accounts
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                // Go 只在 Verify 成功后记一条退出登录审计；identify 即这里的 Verify。
                let user = accounts.identify(&token).map(|identity| identity.user);
                let _ = accounts.revoke(&token);
                user
            } else {
                None
            }
        } else {
            None
        };
        if let Some(user) = verified_user {
            self.record_login_audit(user, 200, "退出登录", "/api/logout", request);
        }
        let mut response = json_response(json!({"ok": true}));
        response.headers.push((
            "set-cookie".into(),
            format!("{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"),
        ));
        response
    }

    fn handle_account_put(&self, request: &Request) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let Some(old_password) = body.get("oldPassword").and_then(Value::as_str) else {
            return json_error(400, "oldPassword 不能为空");
        };
        let Some(username) = body.get("username").and_then(Value::as_str) else {
            return json_error(400, "username 不能为空");
        };
        let Some(new_password) = body.get("newPassword").and_then(Value::as_str) else {
            return json_error(400, "newPassword 不能为空");
        };
        let mut accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match accounts.change_credentials(old_password, username, new_password) {
            Ok(()) => json_response(json!({"ok": true})),
            Err(error) => auth_error_response(error),
        }
    }

    fn handle_password_login_put(&self, request: &Request) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let Some(password) = body.get("password").and_then(Value::as_str) else {
            return json_error(400, "password 不能为空");
        };
        let Some(disabled) = body.get("disabled").and_then(Value::as_bool) else {
            return json_error(400, "disabled 无效");
        };
        let mut accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match accounts.set_password_login_off(password, disabled) {
            Ok(()) => json_response(json!({"disabled": accounts.password_login_off()})),
            Err(error) => auth_error_response(error),
        }
    }

    fn handle_admin_post(&self, app: &mut App, path: &str, request: &Request) -> Option<Response> {
        match path {
            "/api/login" => Some(self.handle_password_login(request)),
            "/api/logout" => Some(self.handle_logout(request)),
            "/api/account/password-check" => Some(self.handle_password_check(request)),
            "/api/account/passkeys/begin" => Some(self.handle_passkey_begin(request)),
            "/api/account/passkeys" => Some(self.handle_passkey_register(request)),
            "/api/login/passkey/begin" => Some(self.handle_passkey_login_begin(request)),
            "/api/login/passkey/finish" => Some(self.handle_passkey_login_finish(request)),
            "/api/account/sessions/revoke" => Some(self.handle_sessions_revoke()),
            "/api/account/totp/setup" => Some(self.handle_totp_setup()),
            "/api/account/totp/enable" => Some(self.handle_totp_enable(request)),
            "/api/account/totp/disable" => Some(self.handle_totp_disable(request)),
            "/api/account/users" => Some(self.handle_user_create(request)),
            "/api/import/lucky" => Some(import_api::handle(self, app, request)),
            "/api/system/restore" => Some(self.handle_restore(app, request)),
            "/api/system/access-path/check" => Some(self.handle_access_check(app, request)),
            "/api/system/upgrade" => Some(self.handle_upgrade(app)),
            "/api/system/upgrade/cancel" => Some(self.handle_upgrade_cancel()),
            "/api/system/upgrade/upload" => Some(self.handle_upgrade_upload(app, request)),
            "/api/system/confirm/rollback" => Some(self.handle_confirm_rollback(app)),
            "/api/system/selfcheck" => Some(self.handle_self_check(app)),
            "/api/system/public-ip" => Some(self.handle_public_ip_refresh(app)),
            "/api/system/onboarding/dismiss" => Some(self.handle_onboarding_dismiss(app)),
            "/api/system/onboarding/done" => Some(self.handle_onboarding_done(app, request)),
            "/api/system/onboarding/scenes" => Some(self.handle_onboarding_scenes(app, request)),
            "/api/system/restart" => Some(self.handle_restart(app, request)),
            "/api/system/changeset/begin" => Some(self.handle_changeset_begin(app)),
            "/api/system/changeset/check" => Some(self.handle_changeset_check(app)),
            "/api/system/changeset/apply" => Some(self.handle_changeset_apply(app)),
            "/api/system/changeset/discard" => Some(self.handle_changeset_discard(app)),
            "/api/tokens" => Some(self.handle_token_create(app, request)),
            path if match_path("/api/tokens/{id}/regenerate", path).is_some() => {
                let params = match_path("/api/tokens/{id}/regenerate", path).unwrap();
                Some(self.handle_token_regenerate(app, &params[0].1))
            }
            path if match_path("/api/history/{name}/{id}/restore", path).is_some() => {
                let params = match_path("/api/history/{name}/{id}/restore", path).unwrap();
                Some(self.handle_history_restore(app, &params[0].1, &params[1].1))
            }
            _ => None,
        }
    }

    fn handle_admin_delete(
        &self,
        app: &mut App,
        path: &str,
        request: &Request,
    ) -> Option<Response> {
        if path == "/api/system/nettraffic" {
            return Some(self.handle_nettraffic_clear(app));
        }
        if let Some(params) = match_path("/api/account/passkeys/{id}", path) {
            return Some(self.handle_passkey_delete(request, &params[0].1));
        }
        if let Some(params) = match_path("/api/tokens/{id}", path) {
            return Some(self.handle_token_delete(app, &params[0].1));
        }
        let params = match_path("/api/account/users/{name}", path)?;
        Some(self.handle_user_delete(&params[0].1))
    }

    /// 令牌管理器的访问入口；鉴权与 scope 检查已在 `authenticate` 完成。
    fn token_manager(&self) -> Result<std::sync::MutexGuard<'_, TokenManager>, Response> {
        let auth = self
            .auth
            .as_ref()
            .ok_or_else(|| json_error(401, "未登录或登录已过期"))?;
        Ok(auth
            .tokens
            .lock()
            .unwrap_or_else(|error| error.into_inner()))
    }

    fn token_error_response(error: TokenError) -> Response {
        let status = if matches!(error, TokenError::NotFound) {
            404
        } else {
            400
        };
        json_error(status, &error.to_string())
    }

    fn parse_token_input(request: &Request) -> Result<gately_apitoken::Input, Response> {
        let mut body = parse_json_body(request)?;
        // Go 的 encoding/json 对缺失字段使用零值；serde 需要显式补默认值。
        if let Some(object) = body.as_object_mut() {
            object.entry("expiresAt").or_insert(Value::Null);
            object.entry("disabled").or_insert(Value::Bool(false));
        }
        serde_json::from_value(body).map_err(|error| json_error(400, &error.to_string()))
    }

    fn parse_token_keys(request: &Request) -> Result<TokenKeysRequest, Response> {
        let body = parse_json_body(request)?;
        serde_json::from_value(body).map_err(|error| json_error(400, &error.to_string()))
    }

    fn handle_token_list(&self) -> Response {
        let Ok(tokens) = self.token_manager() else {
            return json_error(401, "未登录或登录已过期");
        };
        json_response(json!(tokens.list()))
    }

    fn handle_token_create(&self, app: &App, request: &Request) -> Response {
        let input = match Self::parse_token_input(request) {
            Ok(input) => input,
            Err(response) => return response,
        };
        let (view, secret) = {
            let Ok(mut tokens) = self.token_manager() else {
                return json_error(401, "未登录或登录已过期");
            };
            match tokens.create(input) {
                Ok(result) => result,
                Err(error) => return Self::token_error_response(error),
            }
        };
        app.logs().push(
            "info",
            "token",
            format!(
                "已创建 API 令牌“{}”，权限: {}",
                view.name,
                view.scopes.join(", ")
            ),
        );
        json_response(json!({"token": view, "secret": secret}))
    }

    fn handle_token_update(&self, app: &App, request: &Request, id: &str) -> Response {
        let input = match Self::parse_token_input(request) {
            Ok(input) => input,
            Err(response) => return response,
        };
        let view = {
            let Ok(mut tokens) = self.token_manager() else {
                return json_error(401, "未登录或登录已过期");
            };
            match tokens.update(id, input) {
                Ok(view) => view,
                Err(error) => return Self::token_error_response(error),
            }
        };
        app.logs().push(
            "info",
            "token",
            format!(
                "已修改 API 令牌“{}”，权限: {}",
                view.name,
                view.scopes.join(", ")
            ),
        );
        json_response(json!(view))
    }

    fn handle_token_order(&self, request: &Request) -> Response {
        let req = match Self::parse_token_keys(request) {
            Ok(req) => req,
            Err(response) => return response,
        };
        let Ok(mut tokens) = self.token_manager() else {
            return json_error(401, "未登录或登录已过期");
        };
        match tokens.order(&req.keys) {
            Ok(()) => json_response(json!({"ok": true})),
            Err(error) => Self::token_error_response(error),
        }
    }

    fn handle_token_group(&self, request: &Request) -> Response {
        let req = match Self::parse_token_keys(request) {
            Ok(req) => req,
            Err(response) => return response,
        };
        let Ok(mut tokens) = self.token_manager() else {
            return json_error(401, "未登录或登录已过期");
        };
        match tokens.set_group(&req.keys, req.group) {
            Ok(()) => json_response(json!({"ok": true})),
            Err(error) => Self::token_error_response(error),
        }
    }

    fn handle_token_regenerate(&self, app: &App, id: &str) -> Response {
        let (view, secret) = {
            let Ok(mut tokens) = self.token_manager() else {
                return json_error(401, "未登录或登录已过期");
            };
            match tokens.regenerate(id) {
                Ok(result) => result,
                Err(error) => return Self::token_error_response(error),
            }
        };
        app.logs().push(
            "warn",
            "token",
            format!("已重新生成 API 令牌“{}”，旧值立即失效", view.name),
        );
        json_response(json!({"token": view, "secret": secret}))
    }

    fn handle_token_delete(&self, app: &App, id: &str) -> Response {
        let name = {
            let Ok(mut tokens) = self.token_manager() else {
                return json_error(401, "未登录或登录已过期");
            };
            match tokens.delete(id) {
                Ok(name) => name,
                Err(error) => return Self::token_error_response(error),
            }
        };
        app.logs()
            .push("warn", "token", format!("已删除 API 令牌“{name}”"));
        json_response(json!({"ok": true}))
    }

    fn handle_security_ack(&self, app: &mut App, request: &Request) -> Response {
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let acknowledged = body
            .get("acknowledged")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let snapshot = self.account_snapshot();
        let exposed =
            listen_exposed(&app.settings().listen) || request_from_public(client_ip(request));
        let status = compute_security(&snapshot, app.settings(), exposed, request_secure(request));
        let ack = if acknowledged {
            if status["level"] != json!("warn") {
                return json_error(400, "只有“建议加固”级别的提醒可以忽略，高风险问题需要处理");
            }
            let mut ids: Vec<String> = status["items"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|item| item["status"] != "ok" && item["points"].as_u64().unwrap_or(0) > 0)
                .filter_map(|item| item["id"].as_str().map(str::to_owned))
                .collect();
            ids.sort();
            ids.join(",")
        } else {
            String::new()
        };
        if let Err(error) = app.set_security_ack(&ack) {
            return json_error(500, &error.0);
        }
        json_response(security_view(app, &snapshot, request))
    }

    fn handle_confirm_rollback(&self, app: &mut App) -> Response {
        match app.rollback_pending() {
            Ok(true) => json_response(json!({"ok": true})),
            Ok(false) => json_error(409, "没有待确认的配置变更"),
            Err(error) => json_error(500, &format!("回滚失败: {}", error.0)),
        }
    }

    /// `POST /api/system/selfcheck`：认证层已按 `!denied` 拒绝 API 令牌与只读账号。
    fn handle_self_check(&self, app: &mut App) -> Response {
        let results = run_self_check(app);
        let results: Vec<Value> = results.iter().map(check_result_json).collect();
        json_response(json!({ "results": results }))
    }

    /// 测试注入点：整组替换自检依赖，测试期间不会访问公网或监听特权端口。
    #[cfg(test)]
    fn set_selfcheck_deps(&self, deps: SelfCheckDeps) {
        self.app
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .selfcheck_deps = deps;
    }

    /// `POST /api/system/probe`：认证层已按 `!denied` 拒绝 API 令牌与只读账号。
    fn handle_probe(&self, request: &Request) -> Response {
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let probe: ProbeRequest = match serde_json::from_value(body) {
            Ok(probe) => probe,
            Err(error) => return json_error(400, &error.to_string()),
        };
        let target = match parse_probe_target(&probe.target) {
            Ok(target) => target,
            Err(error) => return json_error(400, &error),
        };
        {
            let mut inflight = self
                .probe_inflight
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if *inflight >= PROBE_MAX_INFLIGHT {
                return json_error(429, "测试请求过多，请稍后再试");
            }
            *inflight += 1;
        }
        let _slot = ProbeSlot(&self.probe_inflight);
        let deps = self
            .probe_deps
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let result = run_probe(deps, target);
        json_response(serde_json::to_value(result).expect("ProbeResult 序列化不会失败"))
    }

    /// 测试注入点：整组替换 probe 依赖，测试期间不会访问公网。
    #[cfg(test)]
    fn set_probe_deps(&self, deps: ProbeDeps) {
        *self
            .probe_deps
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = deps;
    }

    /// 测试注入点：整组替换更新检查依赖，测试期间不会访问公网。
    #[cfg(test)]
    fn set_update_deps(&self, deps: UpdateDeps) {
        *self
            .update_deps
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = deps;
        *self
            .update_cache
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = None;
    }

    /// 测试注入点：整组替换升级依赖，测试期间不会访问公网或替换当前程序。
    #[cfg(test)]
    fn set_upgrade_deps(&self, deps: UpgradeDeps) {
        *self
            .upgrade_deps
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = deps;
    }

    /// 测试注入点：固定部署方式，避免依赖测试机上的可执行文件与包管理器。
    #[cfg(test)]
    fn set_upgrade_support(&self, support: UpgradeSupport) {
        self.app
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .upgrade_support_override = Some(support);
    }

    /// 测试注入点：允许默认密码会话访问升级接口，单独验证升级自身行为。
    #[cfg(test)]
    fn allow_upgrade_with_default_password(&self, allow: bool) {
        *self
            .upgrade_allow_default_password
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = allow;
    }

    fn handle_restart(&self, app: &mut App, request: &Request) -> Response {
        let confirm_requested = request
            .header("x-gately-confirm")
            .is_some_and(|value| value.trim() == "1");
        let admin = request
            .identity
            .as_ref()
            .map(|identity| identity.role == ROLE_ADMIN)
            .unwrap_or(true);
        app.logs.push("warn", "system", "收到重启请求");
        app.prepare_confirm_restart(confirm_requested, admin);
        let response = json_response(json!({"ok": true}));
        self.schedule_restart();
        response
    }

    fn handle_changeset_begin(&self, app: &mut App) -> Response {
        if !gately_applyhold::active()
            && app
                .pending_confirm
                .as_ref()
                .is_some_and(|item| item.rollback)
        {
            return json_error(409, "配置正在回滚，请稍后再试");
        }
        match app.begin_hold() {
            Ok(view) => json_response(view),
            Err(error) => json_error(500, &error.0),
        }
    }

    fn handle_changeset_check(&self, app: &App) -> Response {
        json_response(app.check_hold())
    }

    fn handle_changeset_apply(&self, app: &mut App) -> Response {
        if !gately_applyhold::active() {
            return json_error(409, "没有进行中的批量修改");
        }
        let (confirm, timeout) = match app.prepare_hold_apply() {
            Ok(result) => result,
            Err(error) => return json_error(500, &error.0),
        };
        let applied = gately_applyhold::pending().len();
        let response = json_response(json!({
            "applied": applied,
            "confirm": confirm,
            "timeout": timeout,
        }));
        let shared = Arc::clone(&self.app);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(300));
            let applied = gately_applyhold::release();
            if let Ok(mut app) = shared.lock() {
                app.finish_hold_apply(applied, confirm, timeout);
            }
        });
        response
    }

    fn handle_changeset_discard(&self, app: &mut App) -> Response {
        if !gately_applyhold::active() {
            return json_error(409, "没有进行中的批量修改");
        }
        match app.discard_hold() {
            Ok(restart) => {
                let response = json_response(json!({"restart": restart}));
                if restart {
                    self.schedule_restart();
                }
                response
            }
            Err(error) => json_error(500, &error.0),
        }
    }

    fn handle_history_list(&self, app: &App) -> Response {
        let titles: HashMap<&str, &str> = app
            .entries
            .iter()
            .map(|entry| (entry.id, entry.title))
            .collect();
        let root = app.config_dir().join("history");
        let mut out = Vec::new();
        if let Ok(read_dir) = fs::read_dir(root) {
            for entry in read_dir.filter_map(Result::ok) {
                let name = entry.file_name().to_string_lossy().into_owned();
                if !gately_config::valid_name(&name) || history_skipped(&name) {
                    continue;
                }
                let versions = history_versions(app.config_dir(), &name);
                if versions.is_empty() {
                    continue;
                }
                let mut item = json!({"name": name, "versions": versions});
                if let Some(title) = titles.get(name.as_str()) {
                    item["title"] = json!(title);
                }
                out.push(item);
            }
        }
        out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        json_response(Value::Array(out))
    }

    fn handle_history_diff(&self, app: &App, name: &str, id: &str) -> Response {
        if !gately_config::valid_name(name) || !valid_version_id(id) {
            return json_error(404, "历史版本不存在");
        }
        let path = app
            .config_dir()
            .join("history")
            .join(name)
            .join(format!("{id}.json"));
        let old = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return json_error(404, "历史版本不存在")
            }
            Err(error) => return json_error(500, &error.to_string()),
        };
        let current = fs::read(app.config_dir().join(format!("{name}.json"))).unwrap_or_default();
        let lines = line_diff(
            &String::from_utf8_lossy(&old),
            &String::from_utf8_lossy(&current),
        );
        json_response(json!({"lines": lines}))
    }

    fn handle_history_restore(&self, app: &mut App, name: &str, id: &str) -> Response {
        if !gately_config::valid_name(name) || !valid_version_id(id) {
            return json_error(404, "历史版本不存在");
        }
        let path = app
            .config_dir()
            .join("history")
            .join(name)
            .join(format!("{id}.json"));
        let old = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return json_error(404, "历史版本不存在")
            }
            Err(error) => return json_error(500, &error.to_string()),
        };
        let store = match Store::open(app.config_dir()) {
            Ok(store) => store.with_history(30),
            Err(error) => return json_error(500, &error.0),
        };
        if let Err(error) = store.save_raw(name, &old) {
            return json_error(500, &error.0);
        }
        if let Err(error) = app.discard_pending_confirm() {
            return json_error(500, &error.0);
        }
        json_response(json!({"ok": true}))
    }

    fn handle_password_check(&self, request: &Request) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let Some(password) = body.get("password").and_then(Value::as_str) else {
            return json_error(400, "password 不能为空");
        };
        let accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let submitted = body
            .get("username")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        let username = if submitted.is_empty() {
            accounts.username().to_owned()
        } else {
            submitted.to_owned()
        };
        match check_password_strength(&username, password) {
            Ok(()) => json_response(json!({"ok": true})),
            Err(AuthError::WeakPassword { code, .. }) => {
                json_response(json!({"ok": false, "code": code}))
            }
            Err(error) => auth_error_response(error),
        }
    }

    fn handle_sessions_revoke(&self) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let mut accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Err(error) = accounts.revoke_all() {
            return json_error(500, &error.to_string());
        }
        let mut response = json_response(json!({"ok": true}));
        response.headers.push((
            "set-cookie".into(),
            format!("{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict"),
        ));
        response
    }

    fn handle_totp_setup(&self) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let username = accounts.username().to_owned();
        let secret = new_totp_secret();
        let url = totp_url(&secret, &username);
        *self
            .pending_totp
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = secret.clone();
        json_response(json!({"secret": secret, "url": url}))
    }

    fn handle_totp_enable(&self, request: &Request) -> Response {
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let (password, code) = match password_code_body(&body) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let secret = self
            .pending_totp
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if secret.is_empty() {
            return json_error(400, "请先生成密钥");
        }
        if !validate_totp(&secret, code, unix_now()) {
            return json_error(400, "验证码错误，请确认验证器时间同步");
        }
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let mut accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Err(error) = accounts.set_totp(password, "", &secret) {
            return auth_error_response(error);
        }
        *self
            .pending_totp
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = String::new();
        json_response(json!({"ok": true}))
    }

    fn handle_totp_disable(&self, request: &Request) -> Response {
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let (password, code) = match password_code_body(&body) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let mut accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match accounts.set_totp(password, code, "") {
            Ok(()) => json_response(json!({"ok": true})),
            Err(error) => auth_error_response(error),
        }
    }

    fn handle_user_create(&self, request: &Request) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let Some(username) = body.get("username").and_then(Value::as_str) else {
            return json_error(400, "username 不能为空");
        };
        let Some(password) = body.get("password").and_then(Value::as_str) else {
            return json_error(400, "password 不能为空");
        };
        let mut accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Err(error) = accounts.add_user(username, password) {
            return auth_error_response(error);
        }
        json_response(serde_json::to_value(accounts.users()).unwrap())
    }

    fn handle_user_password(&self, request: &Request, name: &str) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let Some(password) = body.get("password").and_then(Value::as_str) else {
            return json_error(400, "password 不能为空");
        };
        let mut accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match accounts.set_user_password(name, password) {
            Ok(()) => json_response(json!({"ok": true})),
            Err(error) => user_error_response(error),
        }
    }

    fn handle_user_delete(&self, name: &str) -> Response {
        let Some(auth) = self.auth.as_ref() else {
            return json_error(401, "未登录或登录已过期");
        };
        let mut accounts = auth
            .accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match accounts.delete_user(name) {
            Ok(()) => json_response(serde_json::to_value(accounts.users()).unwrap()),
            Err(error) => user_error_response(error),
        }
    }

    fn account_snapshot(&self) -> Snapshot {
        self.auth
            .as_ref()
            .map(|auth| {
                auth.accounts
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .snapshot()
            })
            .unwrap_or_default()
    }

    fn session_hours(&self) -> i64 {
        self.auth
            .as_ref()
            .map(|auth| {
                auth.accounts
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .account()
                    .token_ttl_hours
            })
            .unwrap_or(72)
    }

    fn session_view(&self, app: &App, request: &Request) -> Response {
        let identity = request.identity.clone().unwrap_or(Identity {
            user: "admin".into(),
            role: ROLE_ADMIN.into(),
            scopes: vec!["*".to_string()],
        });
        let issue = if identity.role == ROLE_ADMIN {
            self.account_snapshot().password_issue
        } else {
            String::new()
        };
        json_response(json!({
            "username": identity.user,
            "role": identity.role,
            "disabledModules": app.disabled_module_ids(),
            "absentModules": app.absent_module_ids(),
            "defaultPassword": issue == "default",
            "passwordIssue": issue,
        }))
    }

    fn settings_view(&self, app: &App) -> Response {
        let mut view = serde_json::to_value(app.settings()).unwrap();
        if let Some(object) = view.as_object_mut() {
            object.insert("apiToken".into(), json!(""));
            object.insert(
                "thirdLogin".into(),
                mask_third_login(&app.settings().third_login),
            );
        }
        view["sessionHours"] = json!(self.session_hours());
        view["restartRequired"] = json!(app.restart_pending);
        view["gatewayAvailable"] = json!(false);
        view["modules"] = json!(app.module_options());
        json_response(view)
    }

    fn new_net_traffic(app: &App) -> NetTrafficRecorder {
        NetTrafficRecorder::open(
            app.config_dir().join("nettraffic.jsonl"),
            app.settings().net_traffic_days,
            Arc::new(SystemNetTrafficSource),
            Arc::new(SystemNetTrafficClock),
        )
    }

    /// 测试注入点：替换计数器来源与时钟，单元测试不读取真实网卡。
    #[cfg(test)]
    fn set_nettraffic_deps(
        &self,
        source: Arc<dyn NetTrafficSource>,
        clock: Arc<dyn NetTrafficClock>,
        days: i32,
    ) {
        let path = self
            .app
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .config_dir()
            .join("nettraffic.jsonl");
        *self
            .net_traffic
            .lock()
            .unwrap_or_else(|error| error.into_inner()) =
            NetTrafficRecorder::open(path, days, source, clock);
    }

    /// `GET /api/system/nettraffic`：鉴权层已按 `status:read` 放行，日期边界按本地时区。
    fn handle_nettraffic(&self, app: &App, request: &Request) -> Response {
        self.nettraffic_response(app, request.query.as_str(), demo_enabled())
    }

    /// 查询实现；`demo` 显式传入以便在不改环境变量的情况下测试演示分支。
    /// 演示模式的响应在鉴权之后由这里合成，对应 Go `demoOverlay` 的 `demoFull` 拦截。
    fn nettraffic_response(&self, app: &App, query: &str, demo: bool) -> Response {
        if demo {
            return json_response(demo_net_traffic_response(query, unix_now()));
        }
        let nic = query_param(query, "nic")
            .unwrap_or_default()
            .trim()
            .to_owned();
        let raw_date = query_param(query, "date").unwrap_or_default();
        let date = if raw_date.trim().is_empty() {
            None
        } else {
            match parse_net_traffic_date(raw_date.trim()) {
                Some(date) => Some(date),
                None => return json_error(400, "日期格式应为 YYYY-MM-DD"),
            }
        };
        // date 优先；带 date 时完全忽略 days。
        let days = if date.is_some() {
            NET_TRAFFIC_QUERY_DEFAULT_DAYS
        } else {
            let raw = query_param(query, "days").unwrap_or_default();
            if raw.trim().is_empty() {
                NET_TRAFFIC_QUERY_DEFAULT_DAYS
            } else {
                match raw.trim().parse::<i32>() {
                    Ok(value) if (1..=NET_TRAFFIC_MAX_DAYS as i32).contains(&value) => {
                        value as usize
                    }
                    _ => return json_error(400, "days 应在 1~365 之间"),
                }
            }
        };
        // GET 只查询，不读取网卡计数；enabled 取自当前设置，仅用于响应字段。
        let enabled = !app.settings().disable_net_traffic;
        let (supported, info, result) = {
            let recorder = self
                .net_traffic
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let result = match date.as_ref() {
                Some(date) => recorder.hourly(date, &nic),
                None => recorder.daily(days, &nic),
            };
            (recorder.supported(), recorder.info(), result)
        };
        let mut body = serde_json::to_value(result).expect("NetTrafficResult 序列化不会失败");
        if let Some(object) = body.as_object_mut() {
            object.insert("enabled".into(), json!(enabled));
            object.insert("supported".into(), json!(supported));
            object.insert("days".into(), json!(info.days));
            object.insert("fileBytes".into(), json!(info.file_bytes));
            if let Some(error) = info.error {
                object.insert("error".into(), json!(error));
            }
        }
        json_response(body)
    }

    /// `DELETE /api/system/nettraffic`：鉴权层已按 `!denied` 限制为管理员会话。
    fn handle_nettraffic_clear(&self, _app: &App) -> Response {
        let cleared = self
            .net_traffic
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
        match cleared {
            Ok(()) => json_response(json!({"ok": true})),
            Err(error) => json_error(500, &format!("清空失败: {error}")),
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

/// 截断未认证请求带来的用户名（Go `clipActor`，上限 64 个 char）。
fn clip_actor(value: &str) -> String {
    if value.chars().count() <= 64 {
        return value.to_owned();
    }
    let mut clipped: String = value.chars().take(64).collect();
    clipped.push('…');
    clipped
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn challenge_source(ip: &str) -> String {
    match ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V6(address)) => {
            let segments = address.segments();
            format!(
                "{:x}:{:x}:{:x}:{:x}::/64",
                segments[0], segments[1], segments[2], segments[3]
            )
        }
        _ => ip.trim().to_owned(),
    }
}

fn passkey_user_handle() -> String {
    let digest = sha256(b"gately-admin");
    base64url_encode(&digest[..16])
}

fn json_error(status: u16, message: &str) -> Response {
    Response::json(status, json!({"error": message}).to_string())
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

static ETAG_SALT_COUNTER: AtomicU64 = AtomicU64::new(1);

/// 进程启动时生成 ETag 盐；无第三方随机源，使用纳秒时间、进程号与递增计数派生。
fn new_etag_salt() -> [u8; 16] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or_default();
    let counter = ETAG_SALT_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let seed = format!("{nanos}:{}:{counter}", std::process::id());
    let digest = sha256(seed.as_bytes());
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&digest[..16]);
    salt
}

/// Go `listETag`：盐、语言、写权限与处理器输出字节共同决定弱 ETag。
fn list_etag(salt: &[u8], lang: &str, write_allowed: bool, body: &[u8]) -> String {
    let mut data = Vec::with_capacity(salt.len() + lang.len() + body.len() + 1);
    data.extend_from_slice(salt);
    data.extend_from_slice(lang.as_bytes());
    data.push(u8::from(write_allowed));
    data.extend_from_slice(body);
    format!("W/\"{}\"", &sha256_hex(&data)[..32])
}

/// Go `etagMatches`：弱比较，支持 `W/` 前缀与 `*`。
fn etag_matches(header: Option<&str>, tag: &str) -> bool {
    let Some(header) = header else {
        return false;
    };
    let want = tag.strip_prefix("W/").unwrap_or(tag);
    header.split(',').any(|value| {
        let value = value.trim();
        value == "*" || value.strip_prefix("W/").unwrap_or(value) == want
    })
}

fn log_lang(request: &Request) -> Lang {
    gately_i18n::request_lang(request.header("accept-language").unwrap_or(""))
}

fn needs_log_redaction(request: &Request, name: &str) -> bool {
    let Some(identity) = request.identity.as_ref() else {
        return false;
    };
    if identity.role == ROLE_ADMIN {
        return false;
    }
    let write = if name == "system" {
        "logs:write".to_string()
    } else {
        format!("{name}:write")
    };
    !matches_scopes(&identity.scopes, &write)
}

fn logs_sources(buffer: &LogBuffer, module_sources: Vec<String>, lang: Lang) -> Response {
    let mut set: HashSet<String> = buffer.sources().into_iter().collect();
    set.extend(
        module_sources
            .into_iter()
            .filter(|source| !source.is_empty()),
    );
    let mut sources = set.into_iter().collect::<Vec<_>>();
    sources.sort();
    let sources = sources
        .iter()
        .map(|source| gately_i18n::tr_log_source(lang, source))
        .collect::<Vec<_>>();
    json_response(json!(sources))
}

fn logs_delete(buffer: &LogBuffer) -> Response {
    buffer.clear();
    json_response(json!({"ok": true}))
}

fn unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

const HISTORY_SKIP: &[&str] = &[
    "account",
    "tokens",
    "migrations",
    "updatecheck",
    "loginips",
    "gatewayorigins",
    "onboarding",
    "uitheme",
];

fn history_skipped(name: &str) -> bool {
    HISTORY_SKIP.contains(&name)
}

fn valid_version_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.iter().all(u8::is_ascii_digit) {
        return !id.is_empty();
    }
    bytes.len() == 26
        && bytes[8] == b'T'
        && bytes[15] == b'.'
        && bytes[25] == b'Z'
        && bytes[..8].iter().all(u8::is_ascii_digit)
        && bytes[9..15].iter().all(u8::is_ascii_digit)
        && bytes[16..25].iter().all(u8::is_ascii_digit)
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (year + i64::from(month <= 2), month, day)
}

fn rfc3339_from_unix(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

fn http_date_from_unix(unix: i64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix.div_euclid(86_400);
    let seconds = unix.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[(days + 4).rem_euclid(7) as usize],
        day,
        MONTHS[(month - 1) as usize],
        year,
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

fn format_version_time(id: &str) -> String {
    let bytes = id.as_bytes();
    if bytes.len() == 26 && bytes[8] == b'T' && bytes[15] == b'.' && bytes[25] == b'Z' {
        return format!(
            "{}-{}-{}T{}:{}:{}.{}Z",
            &id[0..4],
            &id[4..6],
            &id[6..8],
            &id[9..11],
            &id[11..13],
            &id[13..15],
            &id[16..25]
        );
    }
    if let Ok(nanos) = id.parse::<u128>() {
        let seconds = (nanos / 1_000_000_000) as i64;
        let days = seconds.div_euclid(86_400);
        let rest = seconds.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        return format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:09}Z",
            rest / 3600,
            rest % 3600 / 60,
            rest % 60,
            nanos % 1_000_000_000
        );
    }
    id.to_owned()
}

fn history_versions(config_dir: &Path, name: &str) -> Vec<Value> {
    let mut versions = Vec::new();
    let dir = config_dir.join("history").join(name);
    if let Ok(read_dir) = fs::read_dir(dir) {
        for entry in read_dir.filter_map(Result::ok) {
            let file = entry.file_name().to_string_lossy().into_owned();
            let Some(id) = file.strip_suffix(".json") else {
                continue;
            };
            if !valid_version_id(id) {
                continue;
            }
            let size = entry.metadata().map(|meta| meta.len()).unwrap_or(0);
            versions.push(json!({
                "id": id,
                "time": format_version_time(id),
                "size": size,
            }));
        }
    }
    versions.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    versions
}

fn split_diff_lines(text: &str) -> Vec<String> {
    if text.is_empty() {
        Vec::new()
    } else {
        text.trim_end_matches('\n')
            .split('\n')
            .map(str::to_owned)
            .collect()
    }
}

fn line_diff(old: &str, current: &str) -> Vec<Value> {
    let before = split_diff_lines(old);
    let after = split_diff_lines(current);
    let (n, m) = (before.len(), after.len());
    if n.saturating_mul(m) > 4_000_000 {
        let mut lines = Vec::with_capacity(n + m);
        for text in before {
            lines.push(json!({"op": "-", "text": text}));
        }
        for text in after {
            lines.push(json!({"op": "+", "text": text}));
        }
        return lines;
    }
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if before[i] == after[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let mut lines = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if before[i] == after[j] {
            lines.push(json!({"op": " ", "text": before[i]}));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            lines.push(json!({"op": "-", "text": before[i]}));
            i += 1;
        } else {
            lines.push(json!({"op": "+", "text": after[j]}));
            j += 1;
        }
    }
    while i < n {
        lines.push(json!({"op": "-", "text": before[i]}));
        i += 1;
    }
    while j < m {
        lines.push(json!({"op": "+", "text": after[j]}));
        j += 1;
    }
    lines
}

fn auth_error_response(error: AuthError) -> Response {
    json_error(400, &error.to_string())
}

fn user_error_response(error: AuthError) -> Response {
    let missing = matches!(&error, AuthError::InvalidInput(text) if text == "账号不存在");
    json_error(if missing { 404 } else { 400 }, &error.to_string())
}

fn password_code_body(body: &Value) -> Result<(&str, &str), Response> {
    let password = body
        .get("password")
        .and_then(Value::as_str)
        .ok_or_else(|| json_error(400, "password 不能为空"))?;
    let code = body
        .get("code")
        .and_then(Value::as_str)
        .ok_or_else(|| json_error(400, "code 不能为空"))?;
    Ok((password, code))
}

fn parse_json_body(request: &Request) -> Result<Value, Response> {
    if request.body.is_empty() {
        return Err(json_error(400, "请求体不能为空"));
    }
    serde_json::from_slice(&request.body).map_err(|error| json_error(400, &error.to_string()))
}

fn readonly_allowed(request: &Request) -> bool {
    if request.method.eq_ignore_ascii_case("GET") && request.path == "/api/account/ui-theme" {
        return true;
    }
    let need = required_scope(&request.method, &request.path);
    need == ANY || need.ends_with(&format!(":{LEVEL_READ}"))
}

/// Go 版 `uiCSP`：管理界面页面的兜底内容安全策略。
const UI_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https: http:; \
font-src 'self' data:; media-src 'self' data: blob:; connect-src 'self' ws: wss:; worker-src 'self' blob:; frame-src 'self'; \
object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";
const ASSET_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";
const ICON_CACHE_CONTROL: &str = "private, max-age=86400";
const NO_CACHE: &str = "no-cache";
const FRONTEND_MISSING: &str = "前端未构建：请在 web 目录构建后重新编译";
const ROOT_ICONS: &[&str] = &[
    "/favicon.svg",
    "/favicon.ico",
    "/icon-192.png",
    "/icon-512.png",
    "/icon-maskable-512.png",
    "/apple-touch-icon.png",
];
const PWA_FILES: &[&str] = &["/sw.js", "/offline.html", "/offline.js"];
const ASSET_REWRITES: &[(&str, &str)] = &[
    ("./assets/", "/assets/"),
    ("./favicon", "/favicon"),
    ("./manifest", "/manifest"),
    ("./icon-", "/icon-"),
    ("./apple-touch-icon", "/apple-touch-icon"),
];

/// 与 Go 版 `acceptsGzip` 一致：显式 `gzip` 优先于 `*`，`q=0` 视为拒绝。
fn accepts_gzip(header: Option<&str>) -> bool {
    let Some(header) = header else {
        return false;
    };
    let mut star = false;
    for part in header.split(',') {
        let part = part.trim();
        let (encoding, params) = part.split_once(';').unwrap_or((part, ""));
        let encoding = encoding.trim().to_ascii_lowercase();
        if encoding != "gzip" && encoding != "*" {
            continue;
        }
        let quality = params
            .split(';')
            .filter_map(|param| param.trim().strip_prefix("q="))
            .filter_map(|value| value.trim().parse::<f64>().ok())
            .next()
            .unwrap_or(1.0);
        let allowed = quality > 0.0;
        if encoding == "gzip" {
            return allowed;
        }
        star = allowed;
    }
    star
}

/// SPA 回退时把构建产物的相对引用改成根绝对路径，任意深度的路径都能加载资源。
fn absolutize_assets(html: &[u8]) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(html) else {
        return html.to_vec();
    };
    let mut rewritten = text.to_owned();
    for (from, to) in ASSET_REWRITES {
        rewritten = rewritten.replace(from, to);
    }
    rewritten.into_bytes()
}

fn cache_control_for(path: &str) -> Option<&'static str> {
    if path == "/index.html" || PWA_FILES.contains(&path) {
        Some(NO_CACHE)
    } else if path.starts_with("/assets/") {
        Some(ASSET_CACHE_CONTROL)
    } else if ROOT_ICONS.contains(&path) {
        Some(ICON_CACHE_CONTROL)
    } else {
        None
    }
}

fn static_response(
    status: u16,
    body: Vec<u8>,
    content_type: &str,
    cache_control: Option<&'static str>,
) -> Response {
    let mut response = Response::new(status, body);
    response.headers.extend([
        ("content-type".to_owned(), content_type.to_owned()),
        ("x-content-type-options".to_owned(), "nosniff".to_owned()),
        ("content-security-policy".to_owned(), UI_CSP.to_owned()),
    ]);
    if let Some(cache_control) = cache_control {
        response
            .headers
            .push(("cache-control".to_owned(), cache_control.to_owned()));
    }
    response
}

fn serve_static(request: &Request, path: &str) -> Response {
    if !request.method.eq_ignore_ascii_case("GET") {
        return Response::not_found();
    }
    let Some(asset) = WEB_ASSETS.iter().find(|asset| asset.path == path) else {
        // 只有未压缩的 index.html 才能改写相对路径；缺失时明确提示重新构建。
        let Some(index) = WEB_ASSETS
            .iter()
            .find(|asset| asset.path == "/index.html" && !asset.gzip)
        else {
            return static_response(
                404,
                FRONTEND_MISSING.as_bytes().to_vec(),
                "text/plain; charset=utf-8",
                None,
            );
        };
        return static_response(
            200,
            absolutize_assets(index.bytes),
            index.content_type,
            Some(NO_CACHE),
        );
    };

    // 客户端接受 gzip 时直接返回预压缩字节；否则用 gately_http 解压后返回原文，
    // 与 Go 版一致，不再因缺少解压依赖降级为 406。
    let (body, compressed) = if asset.gzip && accepts_gzip(request.header("accept-encoding")) {
        (asset.bytes.to_vec(), true)
    } else if asset.gzip {
        match gately_http::decompress_gzip(asset.bytes) {
            Ok(decompressed) => (decompressed, false),
            // 预压缩资源损坏时回退到原始字节并继续标注 gzip，避免返回空正文。
            Err(_) => (asset.bytes.to_vec(), true),
        }
    } else {
        (asset.bytes.to_vec(), false)
    };
    let mut response = static_response(200, body, asset.content_type, cache_control_for(path));
    if asset.gzip {
        // 无论返回压缩还是解压后的表示，都保留 Vary 与缓存语义。
        response
            .headers
            .push(("vary".to_owned(), "Accept-Encoding".to_owned()));
        if compressed {
            response
                .headers
                .push(("content-encoding".to_owned(), "gzip".to_owned()));
        }
    }
    response
}

impl Handler for AppHandler {
    fn handle(&self, request: &Request) -> Response {
        let authenticated = match self.authenticate(request) {
            Ok(request) => request,
            Err(response) => return self.finish_response(request, response),
        };
        let path = self.auth_path(&authenticated);
        let response = if let Some(response) = self.handle_admin(&authenticated) {
            response
        } else if self.is_static_get(&authenticated) {
            self.handle_static(&authenticated)
        } else {
            self.app
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .handle_request(&authenticated)
        };
        let response = self.finish_response(&authenticated, response);
        self.record_api_audit(&authenticated, &response);
        self.with_listeners_etag(&authenticated, &path, response)
    }

    fn websocket(&self, request: &Request) -> Option<Arc<dyn WebSocketConnection>> {
        let request = self.authenticate(request).ok()?;
        if let Some(response) = self.handle_admin(&request) {
            let confirm = response.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case(WEBSOCKET_HEADER) && value == "confirm"
            });
            if !confirm {
                return None;
            }
            self.record_websocket_audit(&request);
            return Some(one_shot_websocket(response.body));
        }
        let connection = self
            .app
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .websocket(&request)?;
        self.record_websocket_audit(&request);
        Some(connection)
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
    /// 每个模块有独立日志缓冲，和 Go 版 `internal/app` 中的 `e.logs` 对应。
    logs: Arc<LogBuffer>,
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

    pub fn logs(&self) -> &Arc<LogBuffer> {
        &self.logs
    }
}

/// Go `scopeDomain`：可授权的权限域，false 标志按 `omitempty` 省略。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScopeDomain {
    id: String,
    title: String,
    builtin: bool,
    #[serde(skip_serializing_if = "is_false")]
    write_only: bool,
    #[serde(skip_serializing_if = "is_false")]
    read_only: bool,
    #[serde(skip_serializing_if = "is_false")]
    can_exec: bool,
    #[serde(skip_serializing_if = "is_false")]
    can_files: bool,
}

/// Go `execDomains`：写权限可等同于 Gately 进程命令执行权限的模块。
const EXEC_DOMAINS: &[&str] = &[
    "ddns",
    "cron",
    "guard",
    "stun",
    "ssl",
    "webterminal",
    "docker",
    "frp",
    "filebrowser",
    "cloudflared",
    "tailscale",
    "netbird",
    "ntfy",
];

/// Go `fileDomains`：写权限可读取或修改服务器文件的模块。
const FILE_DOMAINS: &[&str] = &["storage", "webservice", "webdav", "ftp", "smb", "backup"];

/// Go `tokenKeysRequest`：排序与批量分组共用请求体。
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenKeysRequest {
    keys: Vec<String>,
    #[serde(default)]
    group: String,
}

/// Go `App.scopeDomains`：所有编译进来的模块（含被禁用的）加五个内置域。
fn scope_domains(app: &App) -> Vec<ScopeDomain> {
    let mut out: Vec<ScopeDomain> = app
        .entries
        .iter()
        .map(|entry| ScopeDomain {
            id: entry.id().to_owned(),
            title: entry.title().to_owned(),
            builtin: false,
            write_only: false,
            read_only: false,
            can_exec: EXEC_DOMAINS.contains(&entry.id()),
            can_files: FILE_DOMAINS.contains(&entry.id()),
        })
        .collect();
    out.extend([
        ScopeDomain {
            id: gately_apitoken::DOMAIN_STATUS.to_owned(),
            title: "系统状态".to_owned(),
            builtin: true,
            write_only: false,
            read_only: true,
            can_exec: false,
            can_files: false,
        },
        ScopeDomain {
            id: gately_apitoken::DOMAIN_LOGS.to_owned(),
            title: "系统日志".to_owned(),
            builtin: true,
            write_only: false,
            read_only: true,
            can_exec: false,
            can_files: false,
        },
        ScopeDomain {
            id: gately_apitoken::DOMAIN_METRICS.to_owned(),
            title: "监控指标（Prometheus）".to_owned(),
            builtin: true,
            write_only: false,
            read_only: true,
            can_exec: false,
            can_files: false,
        },
        ScopeDomain {
            id: gately_apitoken::DOMAIN_IMPORT.to_owned(),
            title: "Lucky 配置导入".to_owned(),
            builtin: true,
            write_only: true,
            read_only: false,
            can_exec: false,
            can_files: false,
        },
        ScopeDomain {
            id: gately_apitoken::DOMAIN_FILE_USERS.to_owned(),
            title: "文件服务共享用户".to_owned(),
            builtin: true,
            write_only: false,
            read_only: false,
            can_exec: false,
            can_files: true,
        },
    ]);
    out
}

/// Go `initTokens` 的权限域集合：可见域加未编译进来的模块 ID。
fn scope_domain_ids(app: &App) -> Vec<String> {
    let mut ids: Vec<String> = scope_domains(app)
        .into_iter()
        .map(|domain| domain.id)
        .collect();
    ids.extend(app.absent.iter().cloned());
    ids
}

const LOG_MB: u64 = 1024 * 1024;
const DEFAULT_ACCESS_LOG_DAYS: u32 = 7;
const DEFAULT_ACCESS_LOG_MB: u64 = 32;
const MIN_ACCESS_LOG_MB: u64 = 4;
const ACCESS_LOG_DISK_SHARE: u64 = 20;

fn log_capacity(settings: &Settings) -> usize {
    usize::try_from(settings.log_lines.max(1)).unwrap_or(2000)
}

fn log_dir_path(settings: &Settings, config_dir: &Path) -> PathBuf {
    if settings.log_dir.trim().is_empty() {
        config_dir.join("logs")
    } else {
        PathBuf::from(settings.log_dir.trim())
    }
}

/// 配置目录所在分区的容量，字段与 Go `sysstat.Disk` 一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DiskUsage {
    pub(crate) total: u64,
    pub(crate) used: u64,
    pub(crate) free: u64,
}

#[cfg(unix)]
fn disk_usage(path: &Path) -> Option<DiskUsage> {
    let raw = std::ffi::CString::new(path.to_string_lossy().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(raw.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let total = u128::from(stat.f_blocks) * u128::from(stat.f_frsize);
    if total == 0 {
        return None;
    }
    // Go disk_unix.go：free 取普通用户可用空间，used 按整卷空闲反推，与 df 口径一致。
    let free = u128::from(stat.f_bavail) * u128::from(stat.f_frsize);
    let used = u128::from(stat.f_bfree) * u128::from(stat.f_frsize);
    Some(DiskUsage {
        total: u64::try_from(total).ok()?,
        used: total.saturating_sub(used).try_into().unwrap_or(u64::MAX),
        free: u64::try_from(free).unwrap_or(u64::MAX),
    })
}

#[cfg(not(unix))]
fn disk_usage(_path: &Path) -> Option<DiskUsage> {
    None
}

fn disk_total_bytes(path: &Path) -> Option<u64> {
    disk_usage(path).map(|disk| disk.total)
}

fn access_log_keep_bytes(settings: &Settings, dir: &Path) -> u64 {
    if settings.access_log_mb > 0 {
        return u64::try_from(settings.access_log_mb).unwrap_or(DEFAULT_ACCESS_LOG_MB) * LOG_MB;
    }
    let mut limit = DEFAULT_ACCESS_LOG_MB * LOG_MB;
    if let Some(total) = disk_total_bytes(dir) {
        limit = limit.min(total / ACCESS_LOG_DISK_SHARE);
    }
    limit.max(MIN_ACCESS_LOG_MB * LOG_MB)
}

fn log_persist_path(settings: &Settings, config_dir: &Path, name: &str) -> PathBuf {
    log_dir_path(settings, config_dir).join(format!("{name}.log"))
}

fn log_persist_options(
    settings: &Settings,
    dir: &Path,
    access: bool,
) -> gately_logbuf::PersistOptions {
    if access {
        let days = if settings.access_log_days > 0 {
            u32::try_from(settings.access_log_days).unwrap_or(DEFAULT_ACCESS_LOG_DAYS)
        } else {
            DEFAULT_ACCESS_LOG_DAYS
        };
        gately_logbuf::PersistOptions::archived(days, access_log_keep_bytes(settings, dir))
    } else {
        let bytes = u64::try_from(settings.log_file_mb.max(0)).unwrap_or(0) * LOG_MB;
        gately_logbuf::PersistOptions::plain(bytes)
    }
}

fn apply_log_persist(
    buffer: &LogBuffer,
    settings: &Settings,
    config_dir: &Path,
    name: &str,
    access: bool,
) {
    buffer.set_capacity(log_capacity(settings));
    if settings.disable_log_persist {
        buffer.close_persist();
        return;
    }
    let path = log_persist_path(settings, config_dir, name);
    let options = log_persist_options(settings, &log_dir_path(settings, config_dir), access);
    if let Err(error) = buffer.configure_persist(&path, options) {
        buffer.push(
            "warn",
            "app",
            format!("日志落盘不可用 {}: {error}", path.display()),
        );
    }
}

fn open_log_buffer(
    settings: &Settings,
    config_dir: &Path,
    name: &str,
    access: bool,
) -> Arc<LogBuffer> {
    let capacity = log_capacity(settings);
    if settings.disable_log_persist {
        return Arc::new(LogBuffer::new(capacity));
    }
    let path = log_persist_path(settings, config_dir, name);
    let options = log_persist_options(settings, &log_dir_path(settings, config_dir), access);
    match LogBuffer::open(capacity, &path, options) {
        Ok(buffer) => Arc::new(buffer),
        Err(error) => {
            let buffer = Arc::new(LogBuffer::new(capacity));
            buffer.push(
                "warn",
                "app",
                format!("日志落盘不可用 {}: {error}", path.display()),
            );
            buffer
        }
    }
}

fn load_file_settings(config_dir: &Path) -> Result<Settings, AppError> {
    let bytes = match fs::read(config_dir.join("gately.json")) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Settings::default())
        }
        Err(error) => return Err(AppError(error.to_string())),
    };
    let mut settings: Settings =
        serde_json::from_slice(&bytes).map_err(|error| AppError(error.to_string()))?;
    settings.normalize();
    settings.validate().map_err(|error| AppError(error.0))?;
    Ok(settings)
}

const CONFIRM_DEFAULT_TIMEOUT: i32 = 90;
const CONFIRM_BOOT_GRACE: i64 = 45;
const CONFIRM_MAX_BOOTS: i32 = 3;

fn load_pending_confirm(config_dir: &Path) -> Option<PendingConfirm> {
    let bytes = fs::read(config_dir.join("pending-confirm.state")).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_pending_confirm(config_dir: &Path, pending: &PendingConfirm) -> Result<(), AppError> {
    let bytes = serde_json::to_vec_pretty(pending).map_err(|error| AppError(error.to_string()))?;
    let path = config_dir.join("pending-confirm.state");
    let tmp = config_dir.join("pending-confirm.state.tmp");
    fs::write(&tmp, bytes).map_err(|error| AppError(error.to_string()))?;
    fs::rename(&tmp, path).map_err(|error| AppError(error.to_string()))
}

fn clear_pending_state(config_dir: &Path) -> Result<(), AppError> {
    match fs::remove_file(config_dir.join("pending-confirm.state")) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(AppError(error.to_string())),
    }
}

fn random_confirm_id() -> String {
    let mut bytes = [0u8; 8];
    getrandom::getrandom(&mut bytes).unwrap_or_default();
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingConfirm {
    id: String,
    configs: Vec<String>,
    created: i64,
    deadline: i64,
    timeout: i32,
    files: HashMap<String, Option<String>>,
    #[serde(default)]
    applied: i64,
    #[serde(default)]
    wait_restart: bool,
    #[serde(default)]
    rollback: bool,
    #[serde(default)]
    hold: bool,
    #[serde(default)]
    errors: Vec<String>,
    #[serde(default)]
    boots: i32,
}

impl PendingConfirm {
    fn new(now: i64, timeout: i32, files: HashMap<String, Option<String>>) -> Self {
        let mut configs: Vec<String> = files.keys().cloned().collect();
        configs.sort();
        Self {
            id: random_confirm_id(),
            configs,
            created: now,
            deadline: now + timeout as i64,
            timeout,
            files,
            applied: now,
            wait_restart: false,
            rollback: false,
            hold: false,
            errors: Vec::new(),
            boots: 0,
        }
    }
}

#[derive(Debug, Clone)]
struct ConfirmRecovery {
    configs: Vec<String>,
    reason: String,
    errors: Vec<String>,
}

fn recover_pending_confirm(
    config_dir: &Path,
    now: i64,
) -> (Option<PendingConfirm>, Option<ConfirmRecovery>) {
    let Some(mut pending) = load_pending_confirm(config_dir) else {
        return (None, None);
    };
    if pending.timeout <= 0 {
        pending.timeout = CONFIRM_DEFAULT_TIMEOUT;
    }
    let reason = if pending.rollback && now < pending.deadline {
        Some("manual")
    } else if pending.rollback
        || (!pending.wait_restart && !pending.hold && now >= pending.deadline)
    {
        Some("timeout")
    } else if pending.boots >= CONFIRM_MAX_BOOTS {
        Some("boots")
    } else {
        None
    };
    if let Some(reason) = reason {
        let Ok(store) = Store::open(config_dir.to_path_buf()) else {
            return (None, None);
        };
        let mut errors = Vec::new();
        for (name, content) in &pending.files {
            let result = match content {
                Some(text) => store.save_raw(name, text.as_bytes()),
                None => store.remove(name),
            };
            if let Err(error) = result {
                errors.push(format!("恢复配置 {name} 失败: {}", error.0));
            }
        }
        if let Err(error) = clear_pending_state(config_dir) {
            errors.push(format!("删除待确认状态失败: {error}"));
        }
        let mut configs = pending.files.keys().cloned().collect::<Vec<_>>();
        configs.sort();
        return (
            None,
            Some(ConfirmRecovery {
                configs,
                reason: reason.to_owned(),
                errors,
            }),
        );
    }
    pending.boots += 1;
    if pending.wait_restart || pending.hold {
        pending.wait_restart = false;
        pending.hold = false;
        pending.deadline = now + pending.timeout as i64;
        pending.applied = now;
    } else if pending.deadline < now + CONFIRM_BOOT_GRACE {
        pending.deadline = now + CONFIRM_BOOT_GRACE;
    }
    if write_pending_confirm(config_dir, &pending).is_err() {
        return (None, None);
    }
    (Some(pending), None)
}

pub struct App {
    settings: Settings,
    boot_settings: Settings,
    file_settings: Settings,
    listen_override: bool,
    safe_path_override: bool,
    restart_pending: bool,
    pending_confirm: Option<PendingConfirm>,
    confirm_recovery: Option<ConfirmRecovery>,
    confirm_effective_at: i64,
    config_dir: PathBuf,
    entries: Vec<ModuleEntry>,
    requires: HashMap<String, Vec<String>>,
    absent: HashSet<String>,
    token_provider: GitHubTokenProvider,
    logs: Arc<LogBuffer>,
    started_at: i64,
    /// 自检依赖；生产为真实网络/本机探测，测试可整体替换，避免触碰公网。
    selfcheck_deps: SelfCheckDeps,
    /// 测试注入的部署方式；生产始终为 None，按实际环境探测。
    upgrade_support_override: Option<UpgradeSupport>,
}

impl App {
    pub fn new(mut opts: Options) -> Result<Self, AppError> {
        let config_dir = absolute_path(&opts.config_dir);
        let early_logs = Arc::new(LogBuffer::new(2000));
        let logs = Arc::clone(&early_logs);
        let boot_now = unix_now();
        let (pending_confirm, confirm_recovery) = recover_pending_confirm(&config_dir, boot_now);
        let file_settings = load_file_settings(&config_dir)?;
        let mut settings = opts
            .settings
            .take()
            .unwrap_or_else(|| file_settings.clone());
        let listen_override = opts
            .listen
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty());
        let safe_path_override = opts.safe_path.is_some();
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
        let logs = open_log_buffer(&settings, &config_dir, "gately", false);
        for entry in early_logs.lines(usize::MAX) {
            logs.push_fields(
                &entry.level,
                &entry.source,
                entry.message.clone(),
                entry.fields.clone(),
            );
        }
        let boot_settings = settings.clone();
        let token_provider = GitHubTokenProvider::new(settings.github_token.clone());

        let mut seen = HashSet::new();
        let mut entries = Vec::new();
        for module in opts.modules {
            let id = module.id();
            let access = module.is_access_logger();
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
                logs: open_log_buffer(&settings, &config_dir, id, access),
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

        server_name::set(&settings.server_name);
        gately_i18n::set_server_lang(&settings.language);
        gately_i18n::set_ui_lang(&settings.ui_language);
        Ok(Self {
            settings,
            boot_settings,
            file_settings,
            listen_override,
            safe_path_override,
            restart_pending: false,
            pending_confirm,
            confirm_recovery,
            confirm_effective_at: 0,
            config_dir,
            entries,
            requires: opts.requires,
            absent: opts.absent,
            token_provider,
            logs,
            started_at: unix_now(),
            selfcheck_deps: SelfCheckDeps::default(),
            upgrade_support_override: None,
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

    /// 进程启动的 Unix 秒；供 `GET /api/metrics` 的 uptime 指标使用。
    pub(crate) fn started_at(&self) -> i64 {
        self.started_at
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

    pub fn module_logs(&self, id: &str) -> Option<&Arc<LogBuffer>> {
        self.entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| &entry.logs)
    }

    pub fn init_all(&mut self) {
        for entry in &mut self.entries {
            let env = Env::new(self.config_dir.clone(), Arc::clone(&entry.logs));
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
        let support = self.upgrade_support();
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
            "inDocker": support.reason == "docker",
            "selfUpgrade": support.to_json(),
            "build": self.build_profile(),
        })
    }

    /// 当前部署方式的在线升级支持情况；测试可通过覆盖固定结果。
    fn upgrade_support(&self) -> UpgradeSupport {
        self.upgrade_support_override
            .clone()
            .unwrap_or_else(|| detect_upgrade_support(self))
    }

    /// 在模块动态分发之前处理通用日志路由，避免把这些路径写进各模块 `routes()`。
    fn handle_logs_route(&self, request: &Request, path: &str) -> Option<Response> {
        let system_tail = path.strip_prefix("/api/logs");
        let (buffer, tail, name) = if let Some(tail) = system_tail {
            if !tail.is_empty() && !tail.starts_with('/') {
                return None;
            }
            (&self.logs, tail, "system")
        } else {
            let rest = path.strip_prefix("/api/")?;
            let (id, remaining) = rest.split_once('/')?;
            let tail = remaining.strip_prefix("logs")?;
            if !tail.is_empty() && !tail.starts_with('/') {
                return None;
            }
            match self.route_status(id) {
                RouteStatus::Ok => {}
                RouteStatus::Disabled => return Some(Response::forbidden()),
                RouteStatus::Absent => return Some(Response::not_found()),
            }
            let entry = self.entries.iter().find(|entry| entry.id == id)?;
            (&entry.logs, tail, id)
        };

        let method = request.method.as_str();
        match tail {
            "" if method.eq_ignore_ascii_case("GET") => Some(self.logs_get(buffer, name, request)),
            // Go 与契约只给系统日志提供读取接口；清空仅限模块日志。
            "" if method.eq_ignore_ascii_case("DELETE") && name != "system" => {
                Some(logs_delete(buffer))
            }
            "/sources" if method.eq_ignore_ascii_case("GET") => {
                let module_sources = if name == "system" {
                    Vec::new()
                } else {
                    self.entries
                        .iter()
                        .find(|entry| entry.id == name)
                        .and_then(|entry| entry.module.as_log_sourcer())
                        .map(|sourcer| sourcer.log_sources())
                        .unwrap_or_default()
                };
                Some(logs_sources(buffer, module_sources, log_lang(request)))
            }
            "/export" if method.eq_ignore_ascii_case("GET") => {
                Some(self.logs_export(buffer, name, request))
            }
            _ => None,
        }
    }

    fn logs_get(&self, buffer: &LogBuffer, name: &str, request: &Request) -> Response {
        let lang = log_lang(request);
        let query = match log_api::LogQuery::parse_with_lang(&request.query, lang) {
            Ok(query) => query,
            Err(message) => return json_error(400, &message),
        };
        let store = gately_banlist::default_store();
        let mut entries =
            buffer.query_with_history(query.since, query.before, query.limit, |entry| {
                query.filter.matches_with(entry, &|ip| store.banned(ip))
            });
        let redact = needs_log_redaction(request, name);
        for entry in &mut entries {
            if redact {
                *entry = log_api::redact_log_entry(entry);
            }
            *entry = log_api::translate_log_entry(lang, entry);
        }
        let values: Vec<Value> = entries.iter().map(log_api::log_to_json).collect();
        json_response(json!(values))
    }

    fn logs_export(&self, buffer: &LogBuffer, name: &str, request: &Request) -> Response {
        let raw_query = &request.query;
        let raw_format = log_api::query_value(raw_query, "format");
        let format = if raw_format.is_empty() {
            "jsonl".to_owned()
        } else {
            raw_format.trim().to_lowercase()
        };
        if format != "jsonl" && format != "csv" {
            return json_error(400, "format 参数无效，可选 jsonl 或 csv");
        }
        let lang = Lang::parse(&log_api::query_value(raw_query, "lang"))
            .unwrap_or_else(|| log_lang(request));
        let filter = match log_api::parse_filter_with_lang(raw_query, lang) {
            Ok(filter) => filter,
            Err(message) => return json_error(400, &message),
        };
        let store = gately_banlist::default_store();
        let mut entries = buffer.query_with_history(0, 0, 0, |entry| {
            filter.matches_with(entry, &|ip| store.banned(ip))
        });
        let redact = needs_log_redaction(request, name);
        for entry in &mut entries {
            if redact {
                *entry = log_api::redact_log_entry(entry);
            }
            *entry = log_api::translate_log_entry(lang, entry);
        }
        let (body, content_type, extension) = if format == "csv" {
            (
                log_api::encode_csv(&entries),
                "text/csv; charset=utf-8",
                "csv",
            )
        } else {
            (
                log_api::encode_jsonl(&entries),
                "application/x-ndjson; charset=utf-8",
                "jsonl",
            )
        };
        let filename = log_api::export_filename(name, extension, unix_millis());
        let mut response = Response::new(200, body);
        response.headers.extend([
            ("content-type".to_owned(), content_type.to_owned()),
            (
                "content-disposition".to_owned(),
                format!("attachment; filename=\"{filename}\""),
            ),
            ("cache-control".to_owned(), "no-store".to_owned()),
            ("x-content-type-options".to_owned(), "nosniff".to_owned()),
        ]);
        response
    }

    fn resolve_route<'a>(&'a self, request: &Request) -> Option<ResolvedRoute<'a>> {
        let path = self.strip_safe_path(&request.path)?;
        let rest = path.strip_prefix("/api/")?;
        let id = rest.split('/').next().unwrap_or("");
        if id.is_empty() {
            return None;
        }
        match self.route_status(id) {
            RouteStatus::Ok => {}
            _ => return None,
        }
        let entry = self.entries.iter().find(|entry| entry.id == id)?;
        let mut matched = None;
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
                matched = Some(found);
                break;
            }
        }
        // 模块的免登录路由（Go 的 `PublicRouter`）挂在 /api/<id>/public/ 前缀下。
        // 认证层已按含 public 段放行，这里负责把它们映射到模块 handle。
        if matched.is_none() {
            if let Some(public) = entry.module.as_public_router() {
                for route in public.public_routes() {
                    if !route.method.eq_ignore_ascii_case(&request.method) {
                        continue;
                    }
                    let tail = route.path.trim_start_matches('/');
                    let pattern = format!("/api/{id}/public/{tail}");
                    if let Some(found) = match_path(&pattern, path) {
                        matched = Some(found);
                        break;
                    }
                }
            }
        }
        matched.map(|params| (entry, path.to_owned(), params))
    }

    /// 按模块前缀分发请求：未编译模块 404，已禁用模块 403，已路由但未实现 501。
    pub fn handle_request(&self, request: &Request) -> Response {
        let Some(path) = self.strip_safe_path(&request.path) else {
            return Response::not_found();
        };
        if !path.starts_with("/api/") {
            return if request.method.eq_ignore_ascii_case("GET") {
                serve_static(request, path)
            } else {
                Response::not_found()
            };
        }
        if let Some(response) = self.handle_logs_route(request, path) {
            return response;
        }
        let id = path
            .trim_start_matches("/api/")
            .split('/')
            .next()
            .unwrap_or("");
        match self.route_status(id) {
            RouteStatus::Absent => return Response::not_found(),
            RouteStatus::Disabled => return Response::forbidden(),
            RouteStatus::Ok => {}
        }
        let Some((entry, path, params)) = self.resolve_route(request) else {
            return Response::not_found();
        };
        let mut routed = request.clone();
        routed.path = path;
        routed.params = params;
        entry
            .module
            .handle(&routed)
            .unwrap_or_else(|| Response::text(501, "501 Not Implemented"))
    }

    /// 把 WebSocket 升级请求交给声明了长连接处理的模块。
    pub fn websocket(&self, request: &Request) -> Option<Arc<dyn WebSocketConnection>> {
        let (entry, path, params) = self.resolve_route(request)?;
        let mut routed = request.clone();
        routed.path = path;
        routed.params = params;
        entry.module.websocket(&routed)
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
    fn module_options(&self) -> Vec<Value> {
        self.entries
            .iter()
            .map(|entry| {
                let requires: Vec<String> =
                    self.requires.get(entry.id).cloned().unwrap_or_default();
                if requires.is_empty() {
                    json!({"id": entry.id, "title": entry.title})
                } else {
                    json!({"id": entry.id, "title": entry.title, "requires": requires})
                }
            })
            .collect()
    }

    fn persist_settings(&self, settings: &Settings) -> Result<(), AppError> {
        let bytes =
            serde_json::to_vec_pretty(settings).map_err(|error| AppError(error.to_string()))?;
        let store = Store::open(&self.config_dir).map_err(|error| AppError(error.0))?;
        store
            .save_raw("gately", &bytes)
            .map_err(|error| AppError(error.0))
    }

    fn settings_for_file(
        &self,
        mut next: Settings,
        old: &Settings,
        safe_changed: bool,
    ) -> Settings {
        if self.listen_override && next.listen == old.listen {
            next.listen = self.file_settings.listen.clone();
        }
        if self.safe_path_override && !safe_changed && next.safe_path == old.safe_path {
            next.safe_path = self.file_settings.safe_path.clone();
        }
        next
    }

    fn apply_runtime(&mut self, settings: &Settings) {
        server_name::set(&settings.server_name);
        gately_i18n::set_server_lang(&settings.language);
        gately_i18n::set_ui_lang(&settings.ui_language);
        self.token_provider.set(settings.github_token.clone());
        apply_log_persist(&self.logs, settings, &self.config_dir, "gately", false);
        let targets: Vec<(Arc<LogBuffer>, String, bool)> = self
            .entries
            .iter()
            .map(|entry| {
                (
                    Arc::clone(&entry.logs),
                    entry.id.to_owned(),
                    entry.module.is_access_logger(),
                )
            })
            .collect();
        for (buffer, name, access) in targets {
            apply_log_persist(&buffer, settings, &self.config_dir, &name, access);
        }
    }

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
        let old = self.settings.clone();
        for id in &old.disabled_modules {
            if self.absent.contains(id) && !next.disabled_modules.contains(id) {
                next.disabled_modules.push(id.clone());
            }
        }
        next.disabled_modules.sort();
        next.legacy_api_token = old.legacy_api_token.clone();
        next.ui_language = old.ui_language.clone();
        next.server_name = old.server_name.clone();
        next.security_ack = old.security_ack.clone();

        let safe_changed = old.safe_path != next.safe_path;
        let for_file = self.settings_for_file(next.clone(), &old, safe_changed);
        let restart = old.restart_required(&next);
        self.persist_settings(&for_file)?;
        if safe_changed {
            if let Err(error) = sync_uci_safe_path(&next.safe_path) {
                self.logs.push("warn", "app", error.0);
            }
        }
        if self.listen_override {
            self.file_settings.listen = for_file.listen.clone();
        }
        if self.safe_path_override {
            self.file_settings.safe_path = for_file.safe_path.clone();
        }

        if self.listen_override {
            next.listen = old.listen.clone();
        }
        if self.safe_path_override && !safe_changed {
            next.safe_path = old.safe_path.clone();
        }
        if restart {
            self.restart_pending = true;
        }
        self.apply_runtime(&next);
        self.settings = next;
        Ok(restart)
    }

    pub fn set_server_name(&mut self, name: &str) -> Result<(), AppError> {
        let old = self.settings.clone();
        if old.server_name == name {
            server_name::set(name);
            return Ok(());
        }
        let mut next = old.clone();
        next.server_name = name.to_owned();
        let for_file = self.settings_for_file(next, &old, false);
        self.persist_settings(&for_file)?;
        self.file_settings.server_name = for_file.server_name;
        self.settings.server_name = name.to_owned();
        server_name::set(name);
        Ok(())
    }

    pub fn set_ui_language(&mut self, language: &str) -> Result<(), AppError> {
        let old = self.settings.clone();
        if old.ui_language == language {
            return Ok(());
        }
        let mut next = old.clone();
        next.ui_language = language.to_owned();
        let for_file = self.settings_for_file(next, &old, false);
        self.persist_settings(&for_file)?;
        self.file_settings.ui_language = for_file.ui_language.clone();
        self.settings.ui_language = language.to_owned();
        gately_i18n::set_ui_lang(language);
        Ok(())
    }

    pub fn set_security_ack(&mut self, ack: &str) -> Result<(), AppError> {
        let old = self.settings.clone();
        if old.security_ack == ack {
            return Ok(());
        }
        let mut next = old.clone();
        next.security_ack = ack.to_owned();
        let for_file = self.settings_for_file(next, &old, false);
        self.persist_settings(&for_file)?;
        self.file_settings.security_ack = for_file.security_ack.clone();
        self.settings.security_ack = ack.to_owned();
        Ok(())
    }

    pub fn confirm_view(&self) -> Value {
        let timeout = effective_confirm_timeout(&self.settings);
        let now = unix_now();
        let pending = self.pending_confirm.as_ref().map(|item| {
            json!({
                "id": item.id,
                "configs": item.configs,
                "remaining": if item.wait_restart {
                    item.timeout.max(0) as i64
                } else {
                    (item.deadline - now).max(0)
                },
                "waitRestart": item.wait_restart,
                "rollback": item.rollback || (!item.wait_restart && !item.hold && now >= item.deadline),
                "hold": item.hold,
                "errors": item.errors,
            })
        });
        let rolled_back = self.confirm_recovery.as_ref().map(|item| {
            json!({
                "configs": item.configs,
                "reason": item.reason,
                "errors": item.errors,
            })
        });
        json!({
            "enabled": timeout >= 0,
            "timeout": timeout,
            "pending": pending,
            "rolledBack": rolled_back,
            "hold": if gately_applyhold::active() { self.hold_view() } else { Value::Null },
        })
    }

    fn hold_view(&self) -> Value {
        let mut items = Vec::new();
        for (module, key) in gately_applyhold::pending() {
            let key = key.split('#').next().unwrap_or(&key).to_owned();
            if items
                .iter()
                .any(|item: &Value| item["module"] == module && item["key"] == key)
            {
                continue;
            }
            let mut item = json!({"module": module, "key": key});
            if let Some(raw) = self.load_hold_item(&module, item["key"].as_str().unwrap_or("")) {
                if let Some(name) = raw.get("name").and_then(Value::as_str) {
                    if !name.is_empty() {
                        item["name"] = json!(name);
                    }
                }
            }
            items.push(item);
        }
        json!({
            "items": items,
            "configs": self.pending_confirm.as_ref().map(|item| item.configs.clone()).unwrap_or_default(),
        })
    }

    fn load_hold_item(&self, module: &str, key: &str) -> Option<Value> {
        if !gately_config::valid_name(module) {
            return None;
        }
        let bytes = fs::read(self.config_dir.join(format!("{module}.json"))).ok()?;
        let all: Value = serde_json::from_slice(&bytes).ok()?;
        all.get(key).cloned()
    }

    pub fn begin_hold(&mut self) -> Result<Value, AppError> {
        if gately_applyhold::active() {
            return Ok(self.hold_view());
        }
        let now = unix_now();
        let mut pending = self
            .pending_confirm
            .clone()
            .unwrap_or_else(|| PendingConfirm::new(now, CONFIRM_DEFAULT_TIMEOUT, HashMap::new()));
        if pending.rollback {
            return Err(AppError("配置正在回滚，请稍后再试".into()));
        }
        pending.hold = true;
        pending.configs = pending.files.keys().cloned().collect();
        pending.configs.sort();
        write_pending_confirm(&self.config_dir, &pending)?;
        self.pending_confirm = Some(pending);
        gately_applyhold::begin();
        self.logs.push(
            "info",
            "system",
            "已开始批量修改：端口转发、协议分流与 Web 服务的修改暂缓生效，全部改好后一起生效",
        );
        Ok(self.hold_view())
    }

    pub fn check_hold(&self) -> Value {
        let mut problems = Vec::new();
        let mut seen = HashSet::new();
        for (module, key) in gately_applyhold::pending() {
            let key = key.split('#').next().unwrap_or(&key).to_owned();
            if !seen.insert(format!("{module}/{key}")) {
                continue;
            }
            let Some(item) = self.load_hold_item(&module, &key) else {
                continue;
            };
            if item.get("enable").and_then(Value::as_bool) != Some(true) {
                continue;
            }
            for field in ["listenAddress", "listenIp"] {
                let Some(ip) = item.get(field).and_then(Value::as_str) else {
                    continue;
                };
                if ip.is_empty() {
                    continue;
                }
                if let Some(error) = Self::listen_problem(ip) {
                    let mut problem = json!({
                        "module": module,
                        "key": key,
                        "addr": ip,
                        "error": error,
                    });
                    if let Some(name) = item.get("name").and_then(Value::as_str) {
                        if !name.is_empty() {
                            problem["name"] = json!(name);
                        }
                    }
                    problems.push(problem);
                }
            }
        }
        json!({"problems": problems})
    }

    fn listen_problem(ip: &str) -> Option<String> {
        let address = ip.trim().trim_matches(|c| c == '[' || c == ']');
        if address.is_empty() {
            return None;
        }
        let Ok(parsed) = address.parse::<IpAddr>() else {
            return None;
        };
        if parsed.is_unspecified() {
            return None;
        }
        TcpListener::bind((parsed, 0))
            .map_err(|error| error.to_string())
            .err()
    }

    pub fn prepare_hold_apply(&mut self) -> Result<(bool, i32), AppError> {
        let Some(mut pending) = self.pending_confirm.clone() else {
            return Ok((false, 0));
        };
        if !pending.hold {
            return Ok((false, 0));
        }
        pending.hold = false;
        let timeout = effective_confirm_timeout(&self.settings);
        if pending.files.is_empty() || timeout <= 0 {
            self.clear_pending_confirm()?;
            return Ok((false, 0));
        }
        let now = unix_now();
        pending.timeout = timeout;
        pending.deadline = now + timeout as i64;
        pending.applied = now;
        write_pending_confirm(&self.config_dir, &pending)?;
        self.pending_confirm = Some(pending);
        // 生效动作在响应之后执行；此前到达的确认请求不能当作已生效后的访问。
        self.confirm_effective_at = now + 1;
        Ok((true, timeout))
    }

    pub fn finish_hold_apply(&mut self, applied: usize, confirm: bool, timeout: i32) {
        self.confirm_effective_at = unix_now();
        if confirm {
            self.logs.push(
                "info",
                "system",
                format!(
                    "批量修改已全部生效（{applied} 项），{timeout} 秒内未在管理界面确认访问正常将整批回滚"
                ),
            );
        } else {
            self.logs.push(
                "info",
                "system",
                format!("批量修改已全部生效（{applied} 项）"),
            );
        }
    }

    pub fn discard_hold(&mut self) -> Result<bool, AppError> {
        let Some(pending) = self.pending_confirm.clone() else {
            gately_applyhold::drop();
            return Ok(false);
        };
        if pending.files.is_empty() {
            self.clear_pending_confirm()?;
            gately_applyhold::drop();
            self.logs
                .push("info", "system", "已结束批量修改，没有需要恢复的修改");
            return Ok(false);
        }
        let mut pending = pending;
        let now = unix_now();
        pending.rollback = true;
        if pending.timeout <= 0 {
            pending.timeout = CONFIRM_DEFAULT_TIMEOUT;
        }
        pending.deadline = now + pending.timeout as i64;
        write_pending_confirm(&self.config_dir, &pending)?;
        self.pending_confirm = Some(pending.clone());
        gately_applyhold::drop();
        self.logs.push(
            "warn",
            "system",
            format!(
                "已放弃批量修改（{}），正在重启并恢复修改前的配置",
                pending.configs.join(", ")
            ),
        );
        Ok(true)
    }

    pub fn begin_confirm(
        &mut self,
        files: HashMap<String, Option<String>>,
    ) -> Result<(), AppError> {
        let hold = gately_applyhold::active();
        let mut timeout = effective_confirm_timeout(&self.settings);
        if timeout < 0 && !hold {
            return Ok(());
        }
        if timeout < 0 {
            timeout = CONFIRM_DEFAULT_TIMEOUT;
        }
        if files.is_empty() {
            return Ok(());
        }
        let now = unix_now();
        let mut pending = self
            .pending_confirm
            .clone()
            .unwrap_or_else(|| PendingConfirm::new(now, timeout, HashMap::new()));
        for (name, content) in files {
            pending.files.entry(name).or_insert(content);
        }
        pending.configs = pending.files.keys().cloned().collect();
        pending.configs.sort();
        if hold {
            pending.hold = true;
        }
        if !pending.rollback && !pending.wait_restart && !pending.hold {
            pending.timeout = timeout;
            pending.deadline = now + timeout as i64;
            if pending.applied == 0 {
                pending.applied = now;
            }
        }
        write_pending_confirm(&self.config_dir, &pending)?;
        self.pending_confirm = Some(pending);
        if !hold {
            self.confirm_effective_at = now;
        }
        Ok(())
    }

    /// 经 WebSocket 到达的确认请求：返回 Go 的单消息状态。
    pub fn confirm_pending(&mut self, arrived: i64) -> Result<String, AppError> {
        let Some(pending) = self.pending_confirm.clone() else {
            return Ok("none".into());
        };
        if pending.rollback {
            return Ok("rollingBack".into());
        }
        if pending.wait_restart {
            return Ok("waitRestart".into());
        }
        if pending.hold {
            return Ok("hold".into());
        }
        if arrived < self.confirm_effective_at {
            return Ok("applying".into());
        }
        if unix_now() >= pending.deadline {
            self.mark_confirm_rollback()?;
            return Ok("rollingBack".into());
        }
        clear_pending_state(&self.config_dir)?;
        self.pending_confirm = None;
        self.confirm_effective_at = arrived;
        Ok("confirmed".into())
    }

    fn restart_rollback_files(&self) -> HashMap<String, Option<String>> {
        let mut current = self.file_settings.clone();
        current.normalize();
        if !self.boot_settings.restart_required(&current) {
            return HashMap::new();
        }
        current.listen = self.boot_settings.listen.clone();
        current.https_listen = self.boot_settings.https_listen.clone();
        current.disabled_modules = self.boot_settings.disabled_modules.clone();
        let Ok(bytes) = serde_json::to_vec_pretty(&current) else {
            return HashMap::new();
        };
        let mut text = String::from_utf8(bytes).unwrap_or_default();
        text.push('\n');
        HashMap::from([("gately".to_owned(), Some(text))])
    }

    /// 管理界面主动重启前登记待确认状态：有变更时改为下次启动后开始计时。
    pub fn prepare_confirm_restart(&mut self, confirm_requested: bool, admin: bool) {
        if !confirm_requested || !admin || effective_confirm_timeout(&self.settings) < 0 {
            return;
        }
        let extra = self.restart_rollback_files();
        if self.pending_confirm.is_none() && extra.is_empty() {
            return;
        }
        let now = unix_now();
        let mut pending = self
            .pending_confirm
            .clone()
            .unwrap_or_else(|| PendingConfirm::new(now, CONFIRM_DEFAULT_TIMEOUT, HashMap::new()));
        if pending.rollback {
            return;
        }
        for (name, content) in extra {
            pending.files.entry(name).or_insert(content);
        }
        pending.configs = pending.files.keys().cloned().collect();
        pending.configs.sort();
        pending.timeout = effective_confirm_timeout(&self.settings);
        pending.wait_restart = true;
        pending.boots = 0;
        if write_pending_confirm(&self.config_dir, &pending).is_ok() {
            self.pending_confirm = Some(pending);
        }
    }

    /// 标记回滚，交给下次启动恢复原配置。
    pub fn mark_confirm_rollback(&mut self) -> Result<bool, AppError> {
        let Some(mut pending) = self.pending_confirm.clone() else {
            return Ok(false);
        };
        let now = unix_now();
        pending.rollback = true;
        if pending.hold {
            if pending.timeout <= 0 {
                pending.timeout = CONFIRM_DEFAULT_TIMEOUT;
            }
            pending.deadline = now + pending.timeout as i64;
        }
        write_pending_confirm(&self.config_dir, &pending)?;
        self.pending_confirm = Some(pending.clone());
        if pending.hold {
            gately_applyhold::drop();
        }
        Ok(true)
    }

    pub fn rollback_pending(&mut self) -> Result<bool, AppError> {
        let Some(pending) = self.pending_confirm.clone() else {
            return Ok(false);
        };
        let store = Store::open(&self.config_dir).map_err(|error| AppError(error.0))?;
        for (name, content) in &pending.files {
            match content {
                Some(text) => store
                    .save_raw(name, text.as_bytes())
                    .map_err(|error| AppError(error.0))?,
                None => store.remove(name).map_err(|error| AppError(error.0))?,
            }
        }
        self.clear_pending_confirm()?;
        Ok(true)
    }

    pub fn discard_pending_confirm(&mut self) -> Result<(), AppError> {
        gately_applyhold::drop();
        self.confirm_effective_at = unix_now();
        self.clear_pending_confirm()
    }

    fn clear_pending_confirm(&mut self) -> Result<(), AppError> {
        self.pending_confirm = None;
        clear_pending_state(&self.config_dir)
    }
}

fn effective_confirm_timeout(settings: &Settings) -> i32 {
    if settings.confirm_timeout == 0 {
        90
    } else {
        settings.confirm_timeout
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
    if settings.login_global_limit < 0 {
        add("globalLimit", 5, 5, "warn");
    } else {
        add("globalLimit", 5, 0, "ok");
    }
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
    let ack_items: Vec<String> = settings
        .security_ack
        .split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .collect();
    let acknowledged = level == "warn"
        && !ack_items.is_empty()
        && items
            .iter()
            .filter(|item| item["status"] != "ok" && item["points"].as_u64().unwrap_or(0) > 0)
            .all(|item| {
                ack_items
                    .iter()
                    .any(|id| id == item["id"].as_str().unwrap_or(""))
            });
    json!({
        "score": score,
        "level": level,
        "exposed": exposed,
        "passwordIssue": snapshot.password_issue,
        "items": items,
        "acknowledged": acknowledged,
        "ackItems": ack_items,
    })
}

fn security_view(app: &App, snapshot: &Snapshot, request: &Request) -> Value {
    let exposed = listen_exposed(&app.settings().listen) || request_from_public(client_ip(request));
    compute_security(snapshot, app.settings(), exposed, request_secure(request))
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct UiTheme {
    family: String,
    mode: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    accent: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    radius: String,
}

fn valid_ui_theme(theme: &UiTheme) -> bool {
    let family = theme.family.as_bytes();
    let family_ok = (1..=32).contains(&family.len())
        && family[0].is_ascii_alphanumeric()
        && family[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-');
    let accent_ok = theme.accent.is_empty()
        || (theme.accent.len() == 7
            && theme.accent.starts_with('#')
            && theme.accent[1..]
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit()));
    family_ok
        && matches!(theme.mode.as_str(), "light" | "dark" | "auto")
        && accent_ok
        && matches!(theme.radius.as_str(), "" | "sharp" | "round")
}

fn load_ui_theme(config_dir: &Path) -> Result<UiTheme, AppError> {
    let bytes = match fs::read(config_dir.join("uitheme.json")) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(UiTheme::default()),
        Err(error) => return Err(AppError(error.to_string())),
    };
    serde_json::from_slice(&bytes).map_err(|error| AppError(error.to_string()))
}

fn save_ui_theme(config_dir: &Path, theme: &UiTheme) -> Result<(), AppError> {
    let bytes = serde_json::to_vec_pretty(theme).map_err(|error| AppError(error.to_string()))?;
    let store = Store::open(config_dir).map_err(|error| AppError(error.0))?;
    store
        .save_raw("uitheme", &bytes)
        .map_err(|error| AppError(error.0))
}

const THIRD_LOGIN_SECRET_MASK: &str = "********";

fn third_login_key(provider: &Value) -> Option<String> {
    let key = provider.get("key")?.as_str()?.trim().to_ascii_lowercase();
    (!key.is_empty()).then_some(key)
}

/// 与 Go `thirdauth.LoginConfig.Normalize` 对齐的 JSON 清理。
fn normalize_third_login(value: &mut Value) {
    let Some(object) = value.as_object_mut() else {
        return;
    };
    let callback = object
        .get("callbackBase")
        .and_then(Value::as_str)
        .map(|text| text.trim().trim_end_matches('/').to_owned());
    if let Some(callback) = callback {
        object.insert("callbackBase".into(), json!(callback));
    }
    if let Some(allowed) = object.get_mut("allowed").and_then(Value::as_array_mut) {
        let mut cleaned = Vec::new();
        for entry in allowed.iter() {
            match entry.as_str() {
                Some(text) if !text.trim().is_empty() => cleaned.push(json!(text.trim())),
                Some(_) => {}
                None => cleaned.push(entry.clone()),
            }
        }
        *allowed = cleaned;
    }
    if let Some(providers) = object.get_mut("providers").and_then(Value::as_array_mut) {
        for provider in providers.iter_mut() {
            let Some(provider) = provider.as_object_mut() else {
                continue;
            };
            if let Some(key) = provider.get("key").and_then(Value::as_str) {
                let key = key.trim().to_ascii_lowercase();
                provider.insert("key".into(), json!(key));
            }
            if let Some(claim) = provider.get("identityClaim").and_then(Value::as_str) {
                let claim = claim.trim().to_ascii_lowercase();
                provider.insert("identityClaim".into(), json!(claim));
            }
            if let Some(proxy) = provider.get("proxy").and_then(Value::as_str) {
                let proxy = proxy.trim().to_owned();
                provider.insert("proxy".into(), json!(proxy));
            }
        }
    }
}

/// 设置页回传的掩码不能覆盖已保存的 Client Secret。
fn restore_third_login_secrets(value: &mut Value, old: &Value) {
    let Some(third_login) = value.get_mut("thirdLogin") else {
        return;
    };
    let mut old = old.clone();
    normalize_third_login(&mut old);
    normalize_third_login(third_login);
    let Some(providers) = third_login
        .get_mut("providers")
        .and_then(Value::as_array_mut)
    else {
        return;
    };
    let old_providers = old.get("providers").and_then(Value::as_array);
    for provider in providers.iter_mut() {
        if provider.get("clientSecret").and_then(Value::as_str) != Some(THIRD_LOGIN_SECRET_MASK) {
            continue;
        }
        let key = provider
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let secret = old_providers
            .and_then(|list| {
                list.iter()
                    .find(|item| third_login_key(item).as_deref() == Some(key.as_str()))
            })
            .and_then(|item| item.get("clientSecret").and_then(Value::as_str))
            .unwrap_or_default()
            .to_owned();
        if let Some(object) = provider.as_object_mut() {
            object.insert("clientSecret".into(), json!(secret));
        }
    }
}

fn valid_third_login_endpoint(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    matches!(scheme, "http" | "https" | "socks5" | "socks5h") && !rest.is_empty()
}

fn valid_third_login_entry(entry: &str) -> bool {
    let head = entry.split_once(" #").map_or(entry, |(head, _)| head);
    let Some((provider, identity)) = head.trim().split_once(':') else {
        return false;
    };
    !provider.trim().is_empty() && !identity.trim().is_empty()
}

/// Go `thirdauth.LoginConfig.Validate` 在设置保存时的 JSON 对应实现。
fn validate_third_login(value: &Value) -> Result<(), AppError> {
    let empty = serde_json::Map::new();
    let config = value.as_object().unwrap_or(&empty);
    let enabled = config
        .get("enable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let callback = config
        .get("callbackBase")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !callback.is_empty() {
        let Some((scheme, rest)) = callback.split_once("://") else {
            return Err(AppError("回调基础地址需为不带路径的 http(s) 地址".into()));
        };
        if !matches!(scheme, "http" | "https") || rest.is_empty() || rest.contains('/') {
            return Err(AppError("回调基础地址需为不带路径的 http(s) 地址".into()));
        }
    }
    let providers = config.get("providers").and_then(Value::as_array);
    let mut keys = HashSet::new();
    for provider in providers.into_iter().flatten() {
        let key = provider
            .get("key")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if key.is_empty() || key.chars().any(|c| matches!(c, ':' | ' ' | '/' | '#')) {
            return Err(AppError(
                "第三方登录的标识不能为空，且不能包含冒号、空格、斜杠或 #".into(),
            ));
        }
        let client_id = provider
            .get("clientId")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let secret = provider
            .get("clientSecret")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if client_id.is_empty() || secret.is_empty() {
            return Err(AppError(format!(
                "第三方登录 {key} 缺少 Client ID 或 Secret"
            )));
        }
        let proxy = provider
            .get("proxy")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !proxy.is_empty() && !valid_third_login_endpoint(proxy) {
            return Err(AppError(format!("第三方登录 {key} 的代理地址无效")));
        }
        let claim = provider
            .get("identityClaim")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !matches!(claim, "" | "auto" | "email" | "preferred_username" | "sub") {
            return Err(AppError(format!(
                "第三方登录 {key} 的身份标识字段 {claim} 无效"
            )));
        }
        if !keys.insert(key) {
            return Err(AppError(format!("第三方登录标识 {key} 重复")));
        }
    }
    if let Some(allowed) = config.get("allowed").and_then(Value::as_array) {
        for entry in allowed.iter().filter_map(Value::as_str) {
            if !valid_third_login_entry(entry) {
                return Err(AppError(format!(
                    "第三方身份格式应为 提供方:标识，实际 {entry}"
                )));
            }
        }
    }
    if enabled
        && (callback.is_empty()
            || providers.is_none_or(|list| list.is_empty())
            || config
                .get("allowed")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty))
    {
        return Err(AppError(
            "启用第三方登录需要填写回调基础地址、至少一个登录方式和允许登录的身份".into(),
        ));
    }
    Ok(())
}

fn mask_third_login(value: &Value) -> Value {
    let mut masked = value.clone();
    if let Some(providers) = masked.get_mut("providers").and_then(Value::as_array_mut) {
        for provider in providers {
            if let Some(secret) = provider.get_mut("clientSecret") {
                if secret.as_str().is_some_and(|text| !text.is_empty()) {
                    *secret = json!(THIRD_LOGIN_SECRET_MASK);
                }
            }
        }
    }
    masked
}

fn third_login_secrets(value: &Value) -> Value {
    let mut out = serde_json::Map::new();
    if let Some(providers) = value.get("providers").and_then(Value::as_array) {
        for provider in providers {
            if let Some(key) = third_login_key(provider) {
                let secret = provider
                    .get("clientSecret")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                out.insert(key, json!(secret));
            }
        }
    }
    Value::Object(out)
}

// ---------- 系统自检（Go internal/app/selfcheck.go） ----------
//
// 与 Go 版相同的四个框架检查（公网地址、NAT、时钟、80/443 端口）和模块专项检查。
// 所有会访问公网/网卡/端口的操作都收拢在 `SelfCheckDeps` 里，生产用真实实现，
// 测试注入假的闭包，因此单元测试不会发真实请求，也不会绑定特权端口。

/// 公网 IP 查询地址，与 Go 的 `ipsource.DefaultIPv4URLs` / `DefaultIPv6URLs` 一致。
const DEFAULT_IPV4_URLS: &[&str] = &[
    "https://ipv4.ddnspod.com",
    "https://api.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://myip.ipip.net",
];
const DEFAULT_IPV6_URLS: &[&str] = &[
    "https://ipv6.ddnspod.com",
    "https://api6.ipify.org",
    "https://ipv6.icanhazip.com",
    "https://v6.ident.me",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpFamily {
    V4,
    V6,
}

/// 一张网卡的名称与地址，对应 Go 的 `ifaceAddr`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceAddr {
    pub name: String,
    pub addrs: Vec<IpAddr>,
}

/// 端口监听尝试的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortBindState {
    Ok,
    InUse,
    Denied,
    Error(String),
}

pub type PublicIpLookup = dyn Fn(IpFamily) -> Result<IpAddr, String> + Send + Sync;
pub type ClockProbe = dyn Fn() -> Option<i64> + Send + Sync;
pub type PortProbe = dyn Fn(u16) -> PortBindState + Send + Sync;
pub type InterfaceProbe = dyn Fn() -> Vec<IfaceAddr> + Send + Sync;

/// 自检的外部依赖集合。生产使用 [`SelfCheckDeps::default`]，测试用结构体字面量替换。
#[derive(Clone)]
pub struct SelfCheckDeps {
    pub lookup_ip: Arc<PublicIpLookup>,
    pub clock_skew: Arc<ClockProbe>,
    pub port_bind: Arc<PortProbe>,
    pub interfaces: Arc<InterfaceProbe>,
}

impl Default for SelfCheckDeps {
    fn default() -> Self {
        Self {
            lookup_ip: Arc::new(real_lookup_ip),
            clock_skew: Arc::new(real_clock_skew),
            port_bind: Arc::new(real_port_bind),
            interfaces: Arc::new(real_interfaces),
        }
    }
}

/// 判断地址是否可用于公网解析（排除回环、链路本地、私有、ULA、CGNAT 等）。
/// 该工具链的 `IpAddr::is_global()` 还在 unstable，故手工实现，语义对齐 Go 的 `ipsource.IsPublic`。
fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 0 || o[0] == 10 || o[0] == 127 || o[0] >= 224 {
                return false;
            }
            if o[0] == 169 && o[1] == 254 {
                return false;
            }
            if o[0] == 172 && (16..=31).contains(&o[1]) {
                return false;
            }
            if o[0] == 192 && o[1] == 168 {
                return false;
            }
            if o[0] == 100 && (o[1] & 0xc0) == 64 {
                return false;
            }
            if o[0] == 192 && o[1] == 0 && o[2] == 2 {
                return false;
            }
            if o[0] == 192 && o[1] == 88 && o[2] == 99 {
                return false;
            }
            if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let s = v6.segments();
            if s[0] & 0xfe00 == 0xfc00 || s[0] & 0xffc0 == 0xfe80 {
                return false;
            }
            if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
                return false;
            }
            if s[0] == 0x2001 && s[1] == 0x0db8 {
                return false;
            }
            true
        }
    }
}

/// 从响应文本中抽取第一个“公网”地址，行为对齐 Go 的 `ipsource.Extract` + `pick`。
fn extract_public_ip(text: &str, family: IpFamily) -> Option<IpAddr> {
    let pattern = match family {
        IpFamily::V4 => r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        IpFamily::V6 => r"[0-9a-fA-F:]*:[0-9a-fA-F:.]+",
    };
    let re = regex::Regex::new(pattern).ok()?;
    for found in re.find_iter(text) {
        let raw = found.as_str();
        let parsed = raw
            .trim_matches(':')
            .parse::<IpAddr>()
            .or_else(|_| raw.parse::<IpAddr>());
        if let Ok(ip) = parsed {
            let family_ok = matches!(
                (family, ip),
                (IpFamily::V4, IpAddr::V4(_)) | (IpFamily::V6, IpAddr::V6(_))
            );
            if family_ok && is_public_ip(ip) {
                return Some(ip);
            }
        }
    }
    None
}

fn split_http_response(raw: &str) -> (Option<String>, String) {
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or(("", raw));
    let date = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("date") {
            Some(value.trim().to_owned())
        } else {
            None
        }
    });
    (date, body.to_owned())
}

/// 纯 std 的 HTTP GET（仅 http://）；https:// 借助系统 curl（Windows 10+ 自带）。
/// 未使用 ureq：默认 TLS 依赖 ring 需要 C 编译器，native-tls 在 GNU 目标需要 dlltool，
/// 当前工具链两者都不可用。单元测试通过 `SelfCheckDeps` 注入，不调用这里。
fn http_get(
    url: &str,
    timeout_secs: u64,
    depth: usize,
) -> Result<(String, Option<String>), String> {
    if depth > 3 {
        return Err("重定向次数过多".to_owned());
    }
    if let Some(rest) = url.strip_prefix("http://") {
        let (authority, tail) = rest.split_once('/').unwrap_or((rest, ""));
        let path = format!("/{tail}");
        let timeout = Duration::from_secs(timeout_secs);
        let addresses = authority
            .to_socket_addrs()
            .map_err(|error| error.to_string())?;
        let mut last_error = "无法解析域名".to_owned();
        for address in addresses {
            let mut stream = match std::net::TcpStream::connect_timeout(&address, timeout) {
                Ok(stream) => stream,
                Err(error) => {
                    last_error = error.to_string();
                    continue;
                }
            };
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: curl/8.0 (Gately)\r\nAccept: */*\r\nConnection: close\r\n\r\n"
            );
            if let Err(error) = stream.write_all(request.as_bytes()) {
                last_error = error.to_string();
                continue;
            }
            let mut raw = String::new();
            if let Err(error) = stream.read_to_string(&mut raw) {
                last_error = error.to_string();
                continue;
            }
            let (date, body) = split_http_response(&raw);
            let status = raw
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("");
            if status.starts_with('3') {
                if let Some(location) = raw.lines().find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.trim().eq_ignore_ascii_case("location") {
                        Some(value.trim().to_owned())
                    } else {
                        None
                    }
                }) {
                    return http_get(&location, timeout_secs, depth + 1);
                }
            }
            return Ok((body, date));
        }
        Err(last_error)
    } else if url.starts_with("https://") {
        let program = if cfg!(windows) { "curl.exe" } else { "curl" };
        let output = Command::new(program)
            .args([
                "-sS",
                "-L",
                "--max-time",
                &timeout_secs.to_string(),
                "-A",
                "curl/8.0 (Gately)",
                "-D",
                "-",
                url,
            ])
            .output()
            .map_err(|error| format!("调用 curl 失败: {error}"))?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_owned());
        }
        let raw = String::from_utf8_lossy(&output.stdout).into_owned();
        let body = if let Some(index) = raw.rfind("\r\nHTTP/") {
            let tail = &raw[index + 2..];
            tail.split_once("\r\n\r\n")
                .map(|(_, body)| body.to_owned())
                .unwrap_or_else(|| tail.to_owned())
        } else {
            split_http_response(&raw).1
        };
        let date = raw.lines().rev().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("date") {
                Some(value.trim().to_owned())
            } else {
                None
            }
        });
        Ok((body, date))
    } else {
        Err("不支持的 URL 协议".to_owned())
    }
}

fn real_lookup_ip(family: IpFamily) -> Result<IpAddr, String> {
    let urls: &[&str] = match family {
        IpFamily::V4 => DEFAULT_IPV4_URLS,
        IpFamily::V6 => DEFAULT_IPV6_URLS,
    };
    let mut errors = Vec::new();
    for url in urls {
        match http_get(url, 10, 0) {
            Ok((body, _)) => {
                if let Some(ip) = extract_public_ip(&body, family) {
                    return Ok(ip);
                }
                errors.push(format!("{url}: 未找到公网地址"));
            }
            Err(error) => errors.push(format!("{url}: {error}")),
        }
    }
    Err(format!("所有查询地址均失败: {}", errors.join("; ")))
}

fn month_number(name: &str) -> Option<i64> {
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    months
        .iter()
        .position(|month| month.eq_ignore_ascii_case(name))
        .map(|index| index as i64 + 1)
}

/// 公历日期转天数（Howard Hinnant 的算法），供 HTTP Date 解析使用。
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// 解析 HTTP Date 头（IMF-fixdate，如 `Sun, 06 Nov 1994 08:49:37 GMT`）为 Unix 秒。
fn parse_http_date(value: &str) -> Option<i64> {
    let (_, rest) = value.split_once(',')?;
    let mut fields = rest.split_whitespace();
    let day: i64 = fields.next()?.parse().ok()?;
    let month = month_number(fields.next()?)?;
    let year: i64 = fields.next()?.parse().ok()?;
    let clock = fields.next()?;
    if !fields
        .next()
        .is_some_and(|zone| zone.eq_ignore_ascii_case("GMT"))
    {
        return None;
    }
    let mut parts = clock.split(':');
    let hour: i64 = parts.next()?.parse().ok()?;
    let minute: i64 = parts.next()?.parse().ok()?;
    let second: i64 = parts.next()?.parse().ok()?;
    Some(days_from_civil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second)
}

fn as_millis(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

/// 用 IP 查询服务响应的 Date 头估算时钟偏差，取请求往返的中点作为本机时间。
fn real_clock_skew() -> Option<i64> {
    let urls = DEFAULT_IPV4_URLS.iter().chain(DEFAULT_IPV6_URLS.iter());
    for url in urls {
        let start = SystemTime::now();
        let call = http_get(url, 8, 0);
        let end = SystemTime::now();
        let Ok((_, date)) = call else {
            continue;
        };
        let Some(date) = date else {
            continue;
        };
        let Some(remote) = parse_http_date(&date) else {
            continue;
        };
        let local_millis = (as_millis(start) + as_millis(end)) / 2;
        return Some(((local_millis / 1000) as i64 - remote).abs());
    }
    None
}

fn real_port_bind(port: u16) -> PortBindState {
    match std::net::TcpListener::bind(("0.0.0.0", port)) {
        Ok(listener) => {
            drop(listener);
            PortBindState::Ok
        }
        Err(error) => match error.kind() {
            std::io::ErrorKind::AddrInUse => PortBindState::InUse,
            std::io::ErrorKind::PermissionDenied => PortBindState::Denied,
            _ => PortBindState::Error(error.to_string()),
        },
    }
}

/// 稳定的 `std` 只提供 UDP connect 获取主出口地址（不发包）；
/// 这是 Go `net.Interfaces()` 全量枚举的简化，完整枚举可通过注入的 `interfaces` 依赖获得。
fn real_interfaces() -> Vec<IfaceAddr> {
    fn primary(family: IpFamily, target: &str) -> Option<IpAddr> {
        let bind = match family {
            IpFamily::V4 => "0.0.0.0:0",
            IpFamily::V6 => "[::]:0",
        };
        let socket = std::net::UdpSocket::bind(bind).ok()?;
        socket.connect(target).ok()?;
        socket.local_addr().ok().map(|address| address.ip())
    }
    let mut addrs = Vec::new();
    if let Some(ip) = primary(IpFamily::V4, "8.8.8.8:80") {
        addrs.push(ip);
    }
    if let Some(ip) = primary(IpFamily::V6, "[2001:4860:4860::8888]:80") {
        addrs.push(ip);
    }
    if addrs.is_empty() {
        Vec::new()
    } else {
        vec![IfaceAddr {
            name: "primary".to_owned(),
            addrs,
        }]
    }
}

/// Tailscale 分配的 IPv6 ULA 段 `fd7a:115c:a1e0::/48`。
fn is_tailscale_ula(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
        }
        _ => false,
    }
}

fn is_overlay_iface(iface: &IfaceAddr) -> bool {
    let prefixes = ["tailscale", "ts", "utun", "zt", "wt", "CloudflareWARP"];
    if prefixes.iter().any(|prefix| iface.name.starts_with(prefix)) {
        return true;
    }
    iface.addrs.iter().any(is_tailscale_ula)
}

fn nat_checks(ifaces: &[IfaceAddr], public_v4: &str, public_v6: &str) -> Vec<CheckResult> {
    let mut direct4 = false;
    let mut direct6 = false;
    let mut cgnat = String::new();
    for iface in ifaces {
        let overlay = is_overlay_iface(iface);
        for ip in &iface.addrs {
            let text = ip.to_string();
            if !public_v4.is_empty() && text == public_v4 {
                direct4 = true;
            }
            if !public_v6.is_empty() && text == public_v6 {
                direct6 = true;
            }
            if let IpAddr::V4(v4) = ip {
                let octets = v4.octets();
                if octets[0] == 100 && (octets[1] & 0xc0) == 64 && !overlay {
                    cgnat = text;
                }
            }
        }
    }
    let mut out = Vec::new();
    if direct6 {
        out.push(CheckResult::with_param(
            "net.direct6",
            CHECK_OK,
            "ip",
            public_v6,
        ));
    }
    if public_v4.is_empty() {
        return out;
    }
    if direct4 {
        out.push(CheckResult::with_param(
            "net.direct",
            CHECK_OK,
            "ip",
            public_v4,
        ));
    } else if !cgnat.is_empty() {
        out.push(CheckResult::info("net.behindNat"));
        out.push(CheckResult::with_param(
            "net.cgnat",
            CHECK_WARN,
            "ip",
            &cgnat,
        ));
    } else {
        out.push(CheckResult::with_param(
            "net.behindNat",
            CHECK_INFO,
            "ip",
            public_v4,
        ));
    }
    out
}

fn clock_result(skew: Option<i64>) -> CheckResult {
    match skew {
        Some(seconds) => {
            let status = if seconds > 60 { CHECK_WARN } else { CHECK_OK };
            CheckResult::with_param("time.clock", status, "seconds", seconds.to_string())
        }
        None => CheckResult::info("time.clock"),
    }
}

fn port_result(port: u16, state: PortBindState) -> CheckResult {
    let id = format!("port.{port}");
    match state {
        PortBindState::Ok => CheckResult::ok(id),
        PortBindState::InUse => CheckResult::with_param(id, CHECK_INFO, "state", "inuse"),
        PortBindState::Denied => CheckResult::with_param(id, CHECK_WARN, "state", "denied"),
        PortBindState::Error(message) => {
            let mut params = HashMap::new();
            params.insert("state".to_owned(), "error".to_owned());
            params.insert("error".to_owned(), message);
            CheckResult::with_params(id, CHECK_WARN, params)
        }
    }
}

/// Rust 的 `Summarizer::summary()` 只返回一段字符串，没有 Go 的 `[]SummaryItem` 等级信息。
/// 这里做一个简化：出现“失败/异常/错误/未生效/不可用/warn/error”等字样时提示一条 warn。
fn summary_has_issue(summary: &str) -> bool {
    let lower = summary.to_ascii_lowercase();
    ["失败", "异常", "错误", "未生效", "不可用", "warn", "error"]
        .iter()
        .any(|keyword| summary.contains(keyword) || lower.contains(keyword))
}

/// `CheckResult` 的字段与前端 JSON 键同名，按 camelCase 显式序列化（`params` 省略空值）。
fn check_result_json(result: &CheckResult) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("id".to_owned(), json!(result.id()));
    object.insert("status".to_owned(), json!(result.status()));
    if let Some(params) = result.params() {
        object.insert("params".to_owned(), json!(params));
    }
    Value::Object(object)
}

// ---------- 后端连通性测试（Go internal/app/probe.go） ----------
//
// 只向目标根路径发一次不跟随跳转的 HEAD（或仅建 TCP 连接），不返回响应头/响应体。
// HTTPS 证书校验失败后再用 insecure 模式重试一次；所有外部操作都可注入，测试不联网。

const PROBE_DIAL_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_TOTAL_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_MAX_INFLIGHT: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeReason {
    Dns,
    Refused,
    Unreachable,
    Tls,
    Protocol,
    Timeout,
    Error,
}

impl ProbeReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Refused => "refused",
            Self::Unreachable => "unreachable",
            Self::Tls => "tls",
            Self::Protocol => "protocol",
            Self::Timeout => "timeout",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProbeFailure {
    reason: ProbeReason,
    /// 证书校验失败：Go 的 `isCertError`，可以再用 insecure 重试。
    cert_error: bool,
}

impl ProbeFailure {
    fn new(reason: ProbeReason) -> Self {
        Self {
            reason,
            cert_error: false,
        }
    }

    fn cert(reason: ProbeReason) -> Self {
        Self {
            reason,
            cert_error: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeScheme {
    Tcp,
    Http,
    Https,
}

impl ProbeScheme {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeTarget {
    scheme: ProbeScheme,
    hostport: String,
}

#[derive(Debug, Deserialize)]
struct ProbeRequest {
    target: String,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct ProbeResult {
    reachable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    insecure: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    elapsed_ms: u64,
}

impl ProbeResult {
    fn failed(reason: ProbeReason) -> Self {
        Self {
            reachable: false,
            status: None,
            insecure: None,
            reason: Some(reason.as_str()),
            elapsed_ms: 0,
        }
    }
}

type TcpProbe = dyn Fn(&str, Duration) -> Result<(), ProbeFailure> + Send + Sync;
type HttpHeadProbe = dyn Fn(&str, &str, bool, Duration) -> Result<u16, ProbeFailure> + Send + Sync;

#[derive(Clone)]
struct ProbeDeps {
    tcp_connect: Arc<TcpProbe>,
    http_head: Arc<HttpHeadProbe>,
}

impl Default for ProbeDeps {
    fn default() -> Self {
        Self {
            tcp_connect: Arc::new(real_tcp_probe),
            http_head: Arc::new(real_http_head_probe),
        }
    }
}

fn probe_split_authority(authority: &str) -> Result<(String, Option<String>), String> {
    let format_error = || "地址格式应为 http(s)://主机:端口 或 主机:端口".to_owned();
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest.find(']').ok_or_else(format_error)?;
        let host = &rest[..end];
        let tail = &rest[end + 1..];
        if host.is_empty() {
            return Err(format_error());
        }
        let port = tail.strip_prefix(':').ok_or_else(format_error)?;
        return Ok((host.to_owned(), Some(port.to_owned())));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            if host.is_empty() {
                return Err(format_error());
            }
            Ok((host.to_owned(), Some(port.to_owned())))
        }
        Some(_) => Err(format_error()),
        None if authority.is_empty() => Err(format_error()),
        None => Ok((authority.to_owned(), None)),
    }
}

fn probe_join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn probe_checked_port(port: Option<String>, default_port: u16) -> Result<u16, String> {
    let raw = port.unwrap_or_else(|| default_port.to_string());
    match raw.parse::<u16>() {
        Ok(port @ 1..=65535) => Ok(port),
        _ => Err("端口应为 1-65535".to_owned()),
    }
}

/// 对应 Go `parseProbeTarget`：路径、查询串与 userinfo 一律忽略或拒绝，HEAD 只发根路径。
fn parse_probe_target(input: &str) -> Result<ProbeTarget, String> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err("请填写后端地址".to_owned());
    }
    if !raw.contains("://") {
        let (host, port) = probe_split_authority(raw)?;
        let port = probe_checked_port(port, 0)?;
        return Ok(ProbeTarget {
            scheme: ProbeScheme::Tcp,
            hostport: probe_join_host_port(&host, port),
        });
    }
    let (scheme, rest) = raw.split_once("://").unwrap();
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err("只支持 http 与 https 地址".to_owned());
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("地址格式应为 http(s)://主机:端口 或 主机:端口".to_owned());
    }
    if authority.contains('@') {
        return Err("地址中不能包含用户名或密码".to_owned());
    }
    let (host, port) = probe_split_authority(authority)?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    Ok(ProbeTarget {
        scheme: if scheme == "https" {
            ProbeScheme::Https
        } else {
            ProbeScheme::Http
        },
        hostport: probe_join_host_port(&host, probe_checked_port(port, default_port)?),
    })
}

fn probe_failure_from_io(error: std::io::Error) -> ProbeFailure {
    use std::io::ErrorKind;
    match error.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => {
            return ProbeFailure::new(ProbeReason::Timeout)
        }
        ErrorKind::ConnectionRefused => return ProbeFailure::new(ProbeReason::Refused),
        _ => {}
    }
    let text = error.to_string().to_ascii_lowercase();
    if text.contains("unreachable") || text.contains("no route to host") {
        ProbeFailure::new(ProbeReason::Unreachable)
    } else if text.contains("timed out") || text.contains("timeout") {
        ProbeFailure::new(ProbeReason::Timeout)
    } else if text.contains("refused") {
        ProbeFailure::new(ProbeReason::Refused)
    } else {
        ProbeFailure::new(ProbeReason::Error)
    }
}

fn real_tcp_probe(hostport: &str, timeout: Duration) -> Result<(), ProbeFailure> {
    let addresses = hostport
        .to_socket_addrs()
        .map_err(|_| ProbeFailure::new(ProbeReason::Dns))?;
    let mut last_error = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(_) => return Ok(()),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error
        .map(probe_failure_from_io)
        .unwrap_or_else(|| ProbeFailure::new(ProbeReason::Error)))
}

fn real_http_head_plain(hostport: &str, timeout: Duration) -> Result<u16, ProbeFailure> {
    let addresses = hostport
        .to_socket_addrs()
        .map_err(|_| ProbeFailure::new(ProbeReason::Dns))?;
    let request = format!(
        "HEAD / HTTP/1.1\r\nHost: {hostport}\r\nUser-Agent: Gately-Probe\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    let mut last_error = None;
    for address in addresses {
        let mut stream = match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => stream,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        if let Err(error) = stream.write_all(request.as_bytes()) {
            last_error = Some(error);
            continue;
        }
        let mut status_line = String::new();
        if let Err(error) = BufReader::new(&stream).read_line(&mut status_line) {
            last_error = Some(error);
            continue;
        }
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse::<u16>().ok())
            .filter(|code| *code > 0);
        return status.ok_or_else(|| ProbeFailure::new(ProbeReason::Protocol));
    }
    Err(last_error
        .map(probe_failure_from_io)
        .unwrap_or_else(|| ProbeFailure::new(ProbeReason::Error)))
}

fn probe_failure_from_curl(stderr: &[u8], code: Option<i32>) -> ProbeFailure {
    let text = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if matches!(code, Some(6)) || text.contains("could not resolve host") {
        return ProbeFailure::new(ProbeReason::Dns);
    }
    if matches!(code, Some(7)) || text.contains("connection refused") {
        return ProbeFailure::new(ProbeReason::Refused);
    }
    if matches!(code, Some(28)) || text.contains("timed out") || text.contains("timeout") {
        return ProbeFailure::new(ProbeReason::Timeout);
    }
    if matches!(code, Some(51) | Some(60))
        || text.contains("ssl certificate problem")
        || text.contains("certificate verify failed")
        || (text.contains("certificate") && text.contains("verif"))
    {
        return ProbeFailure::cert(ProbeReason::Tls);
    }
    if matches!(code, Some(35))
        || text.contains("empty reply")
        || text.contains("malformed http")
        || text.contains("http/0.9")
        || text.contains("record header")
    {
        return ProbeFailure::new(ProbeReason::Protocol);
    }
    if text.contains("unreachable") || text.contains("no route to host") {
        return ProbeFailure::new(ProbeReason::Unreachable);
    }
    ProbeFailure::new(ProbeReason::Error)
}

/// HTTPS 借助系统 curl：当前工具链没有可用的 TLS crate；注入依赖保证测试不依赖它。
fn real_http_head_https(
    hostport: &str,
    insecure: bool,
    timeout: Duration,
) -> Result<u16, ProbeFailure> {
    let seconds = timeout.as_secs_f64().ceil().to_string();
    let null_device = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut command = Command::new("curl");
    command
        .arg("--head")
        .arg("--silent")
        .arg("--show-error")
        .arg("--noproxy")
        .arg("*")
        .arg("--connect-timeout")
        .arg(&seconds)
        .arg("--max-time")
        .arg(&seconds)
        .arg("--output")
        .arg(null_device)
        .arg("--write-out")
        .arg("%{http_code}");
    if insecure {
        command.arg("--insecure");
    }
    command.arg(format!("https://{hostport}/"));
    let output = command
        .output()
        .map_err(|_| ProbeFailure::new(ProbeReason::Error))?;
    if !output.status.success() {
        return Err(probe_failure_from_curl(
            &output.stderr,
            output.status.code(),
        ));
    }
    let code = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u16>();
    match code {
        Ok(status @ 1..=65535) => Ok(status),
        _ => Err(ProbeFailure::new(ProbeReason::Protocol)),
    }
}

fn real_http_head_probe(
    scheme: &str,
    hostport: &str,
    insecure: bool,
    timeout: Duration,
) -> Result<u16, ProbeFailure> {
    match scheme {
        "http" => real_http_head_plain(hostport, timeout),
        "https" => real_http_head_https(hostport, insecure, timeout),
        _ => Err(ProbeFailure::new(ProbeReason::Error)),
    }
}

fn run_probe_once(deps: &ProbeDeps, target: ProbeTarget) -> ProbeResult {
    if target.scheme == ProbeScheme::Tcp {
        return match (deps.tcp_connect)(&target.hostport, PROBE_DIAL_TIMEOUT) {
            Ok(()) => ProbeResult {
                reachable: true,
                status: None,
                insecure: None,
                reason: None,
                elapsed_ms: 0,
            },
            Err(failure) => ProbeResult::failed(failure.reason),
        };
    }
    let scheme = target.scheme.as_str();
    let first = (deps.http_head)(scheme, &target.hostport, false, PROBE_DIAL_TIMEOUT);
    let (status, insecure) = match first {
        Ok(status) => (status, false),
        Err(failure) if target.scheme == ProbeScheme::Https && failure.cert_error => {
            match (deps.http_head)(scheme, &target.hostport, true, PROBE_DIAL_TIMEOUT) {
                Ok(status) => (status, true),
                Err(failure) => return ProbeResult::failed(failure.reason),
            }
        }
        Err(failure) => return ProbeResult::failed(failure.reason),
    };
    ProbeResult {
        reachable: true,
        status: Some(status),
        insecure: Some(insecure).filter(|value| *value),
        reason: None,
        elapsed_ms: 0,
    }
}

fn run_probe(deps: ProbeDeps, target: ProbeTarget) -> ProbeResult {
    let started = Instant::now();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let result = run_probe_once(&deps, target);
        let _ = sender.send(result);
    });
    let mut result = match receiver.recv_timeout(PROBE_TOTAL_TIMEOUT) {
        Ok(result) => result,
        Err(_) => ProbeResult::failed(ProbeReason::Timeout),
    };
    result.elapsed_ms = started.elapsed().as_millis() as u64;
    result
}

/// 并发槽位的 RAII 归还，异常路径也不会泄漏名额。
struct ProbeSlot<'a>(&'a Mutex<usize>);

impl Drop for ProbeSlot<'_> {
    fn drop(&mut self) {
        let mut inflight = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if *inflight > 0 {
            *inflight -= 1;
        }
    }
}

/// 执行完整自检；框架检查先行，随后是启用模块的专项检查与摘要提示。
fn run_self_check(app: &App) -> Vec<CheckResult> {
    let deps = &app.selfcheck_deps;
    let mut out = Vec::new();

    let ipv4 = match (deps.lookup_ip)(IpFamily::V4) {
        Ok(ip) => {
            let text = ip.to_string();
            out.push(CheckResult::with_param(
                "net.publicIPv4",
                CHECK_OK,
                "ip",
                &text,
            ));
            text
        }
        Err(error) => {
            out.push(CheckResult::with_param(
                "net.publicIPv4",
                CHECK_FAIL,
                "error",
                error,
            ));
            String::new()
        }
    };
    let ipv6 = match (deps.lookup_ip)(IpFamily::V6) {
        Ok(ip) => {
            let text = ip.to_string();
            out.push(CheckResult::with_param(
                "net.publicIPv6",
                CHECK_OK,
                "ip",
                &text,
            ));
            text
        }
        Err(_) => {
            out.push(CheckResult::info("net.publicIPv6"));
            String::new()
        }
    };

    let env = CheckEnv::new(ipv4.clone(), ipv6.clone());
    out.extend(nat_checks(&(deps.interfaces)(), &ipv4, &ipv6));
    out.push(clock_result((deps.clock_skew)()));
    out.push(port_result(80, (deps.port_bind)(80)));
    out.push(port_result(443, (deps.port_bind)(443)));

    for entry in &app.entries {
        if entry.enabled {
            if let Some(checker) = entry.module.as_self_checker() {
                out.extend(checker.self_check(&env));
            }
        }
    }
    for entry in &app.entries {
        if !entry.enabled {
            continue;
        }
        if let Some(summarizer) = entry.module.as_summarizer() {
            let text = summarizer.summary();
            if summary_has_issue(&text) {
                let mut params = HashMap::new();
                params.insert("module".to_owned(), entry.title.to_owned());
                params.insert("summary".to_owned(), text);
                out.push(CheckResult::with_params(
                    "module.summary",
                    CHECK_WARN,
                    params,
                ));
            }
        }
    }
    out
}

// ---------- 公网 IP 与首次启动引导（Go internal/app/publicip.go / onboarding.go） ----------
//
// 公网 IP 查询只在管理员主动刷新（POST）时访问外部服务，结果保存在进程内存中；
// GET 仅读缓存，从未查询过时返回空对象。引导进度存 onboarding.json，序列化形态与 Go 一致。

/// 与 Go `publicIPMinInterval` 一致：短时间内重复刷新直接复用上次结果。
const PUBLIC_IP_MIN_INTERVAL: Duration = Duration::from_secs(10);
/// 与 Go `handlePublicIPRefresh` 的 `context.WithTimeout(..., 30*time.Second)` 一致。
const PUBLIC_IP_LOOKUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Go `publicIPResult`：omitempty + camelCase；`checkedAt` 为零值时不出现。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublicIPResult {
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ipv6: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    errors: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checked_at: Option<String>,
}

/// 汇总一次查询结果；失败的地址族按 `ipv4` / `ipv6` 记录原因（Go `newPublicIPResult`）。
fn public_ip_result(v4: Result<String, String>, v6: Result<String, String>) -> PublicIPResult {
    let mut result = PublicIPResult {
        ipv4: v4.as_ref().ok().filter(|ip| !ip.is_empty()).cloned(),
        ipv6: v6.as_ref().ok().filter(|ip| !ip.is_empty()).cloned(),
        errors: None,
        checked_at: Some(now_rfc3339_millis()),
    };
    let mut errors = HashMap::new();
    if let Err(error) = v4 {
        errors.insert("ipv4".to_owned(), error);
    }
    if let Err(error) = v6 {
        errors.insert("ipv6".to_owned(), error);
    }
    if !errors.is_empty() {
        result.errors = Some(errors);
    }
    result
}

/// 毫秒精度的 UTC RFC3339，形态对齐 Go `time.Time` 的 JSON 编码（尾随零省略）。
fn now_rfc3339_millis() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = now.as_secs() as i64;
    let millis = now.subsec_millis();
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let stamp = format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        second_of_day / 3600,
        second_of_day / 60 % 60,
        second_of_day % 60
    );
    if millis == 0 {
        format!("{stamp}Z")
    } else {
        let fraction = format!("{millis:03}").trim_end_matches('0').to_owned();
        format!("{stamp}.{fraction}Z")
    }
}

/// 并发查询两个地址族并共用 30 秒截止时间；与 Go 的两条 goroutine 语义一致。
/// 请求取消不会中断查询：闭包运行在独立线程上，结果仍会写入缓存。
fn lookup_public_ips(
    lookup: &Arc<PublicIpLookup>,
) -> (Result<String, String>, Result<String, String>) {
    let (sender, receiver) = std::sync::mpsc::channel();
    for family in [IpFamily::V4, IpFamily::V6] {
        let sender = sender.clone();
        let lookup = Arc::clone(lookup);
        thread::spawn(move || {
            let result = lookup(family).map(|ip| ip.to_string());
            let _ = sender.send((family, result));
        });
    }
    drop(sender);

    let deadline = Instant::now() + PUBLIC_IP_LOOKUP_TIMEOUT;
    let mut v4 = None;
    let mut v6 = None;
    for _ in 0..2 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match receiver.recv_timeout(remaining) {
            Ok((IpFamily::V4, result)) => v4 = Some(result),
            Ok((IpFamily::V6, result)) => v6 = Some(result),
            Err(_) => break,
        }
    }
    let timeout = || Err("公网 IP 查询超时".to_owned());
    (v4.unwrap_or_else(timeout), v6.unwrap_or_else(timeout))
}

const ONBOARDING_NAME: &str = "onboarding";
/// Go `onboardingScenes` 白名单。
const ONBOARDING_SCENES: &[&str] = &["web", "forward", "ddns", "mesh", "files", "vps", "all"];
/// Go `maxOnboardingDone`。
const MAX_ONBOARDING_DONE: usize = 32;

fn is_false(value: &bool) -> bool {
    !*value
}

/// Go `onboardingState`：omitempty；视图侧另行保证 `[]` 而不是 `null`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
struct OnboardingState {
    #[serde(skip_serializing_if = "is_false")]
    scene_pending: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scenes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    done: Vec<String>,
}

/// Go `onboardingView`：所有字段都出现，空切片归一为 `[]`。
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct OnboardingView {
    pending: bool,
    scene_pending: bool,
    scenes: Vec<String>,
    done: Vec<String>,
}

impl AppHandler {
    /// `GET /api/system/public-ip`：认证层允许 `status:read` 令牌；只读内存缓存。
    fn handle_public_ip(&self) -> Response {
        let cache = self
            .public_ip_cache
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let result = cache
            .as_ref()
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        json_response(serde_json::to_value(result).expect("PublicIPResult 序列化不会失败"))
    }

    /// `POST /api/system/public-ip`：认证层已按仅会话（`!denied`）限制。
    fn handle_public_ip_refresh(&self, app: &App) -> Response {
        {
            let cache = self
                .public_ip_cache
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            if let Some((checked_at, result)) = cache.as_ref() {
                if checked_at.elapsed() < PUBLIC_IP_MIN_INTERVAL {
                    return json_response(
                        serde_json::to_value(result.clone())
                            .expect("PublicIPResult 序列化不会失败"),
                    );
                }
            }
        }

        let (v4, v6) = lookup_public_ips(&app.selfcheck_deps.lookup_ip);
        let result = public_ip_result(v4, v6);
        *self
            .public_ip_cache
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some((Instant::now(), result.clone()));
        json_response(serde_json::to_value(result).expect("PublicIPResult 序列化不会失败"))
    }

    fn onboarding_pending(&self) -> bool {
        self.auth
            .as_ref()
            .map(|auth| {
                auth.accounts
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .onboarding_pending()
            })
            .unwrap_or(false)
    }

    fn dismiss_onboarding(&self) -> Result<(), AppError> {
        match self.auth.as_ref() {
            Some(auth) => auth
                .accounts
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .dismiss_onboarding()
                .map_err(|error| AppError(error.to_string())),
            None => Ok(()),
        }
    }

    fn load_onboarding(app: &App) -> Result<OnboardingState, AppError> {
        let store = Store::open(app.config_dir()).map_err(|error| AppError(error.0))?;
        let raw = store
            .load_raw(ONBOARDING_NAME)
            .map_err(|error| AppError(error.0))?;
        match raw {
            Some(bytes) => {
                serde_json::from_slice(&bytes).map_err(|error| AppError(error.to_string()))
            }
            None => Ok(OnboardingState::default()),
        }
    }

    fn save_onboarding(app: &App, state: &OnboardingState) -> Result<(), AppError> {
        let store = Store::open(app.config_dir()).map_err(|error| AppError(error.0))?;
        let bytes =
            serde_json::to_vec_pretty(state).map_err(|error| AppError(error.to_string()))?;
        store
            .save_raw(ONBOARDING_NAME, &bytes)
            .map_err(|error| AppError(error.0))
    }

    /// Go `onboardingSnapshot`：`ScenePending` 还要求账号上的首次引导标记仍在。
    fn onboarding_snapshot(&self, app: &App) -> Result<OnboardingView, AppError> {
        let state = Self::load_onboarding(app)?;
        let pending = self.onboarding_pending();
        Ok(OnboardingView {
            pending,
            scene_pending: pending && state.scene_pending,
            scenes: state.scenes,
            done: state.done,
        })
    }

    fn onboarding_response(&self, app: &App) -> Response {
        match self.onboarding_snapshot(app) {
            Ok(view) => {
                json_response(serde_json::to_value(view).expect("OnboardingView 序列化不会失败"))
            }
            Err(error) => json_error(500, &error.0),
        }
    }

    /// `GET /api/system/onboarding`：认证层已按 `!denied` 拒绝令牌与只读账号。
    fn handle_onboarding(&self, app: &App) -> Response {
        self.onboarding_response(app)
    }

    /// `POST /api/system/onboarding/dismiss`：只返回 `{"pending": false}`（Go 的行为）。
    fn handle_onboarding_dismiss(&self, app: &App) -> Response {
        let mut state = match Self::load_onboarding(app) {
            Ok(state) => state,
            Err(error) => return json_error(500, &error.0),
        };
        if state.scene_pending {
            state.scene_pending = false;
            if let Err(error) = Self::save_onboarding(app, &state) {
                return json_error(500, &error.0);
            }
        }
        if let Err(error) = self.dismiss_onboarding() {
            return json_error(500, &error.0);
        }
        json_response(json!({"pending": false}))
    }

    /// `POST /api/system/onboarding/scenes`：白名单校验、去重，写场景并结束场景选择。
    fn handle_onboarding_scenes(&self, app: &App, request: &Request) -> Response {
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let mut scenes = Vec::new();
        if let Some(items) = body.get("scenes").filter(|value| !value.is_null()) {
            let Some(items) = items.as_array() else {
                return json_error(400, "scenes 无效");
            };
            for item in items {
                let Some(scene) = item.as_str() else {
                    return json_error(400, "scenes 无效");
                };
                if !ONBOARDING_SCENES.contains(&scene) {
                    return json_error(400, &format!("未知的使用场景: {scene}"));
                }
                if !scenes.iter().any(|value| value == scene) {
                    scenes.push(scene.to_owned());
                }
            }
        }

        let mut state = match Self::load_onboarding(app) {
            Ok(state) => state,
            Err(error) => return json_error(500, &error.0),
        };
        state.scene_pending = false;
        state.scenes = scenes;
        if let Err(error) = Self::save_onboarding(app, &state) {
            return json_error(500, &error.0);
        }
        self.onboarding_response(app)
    }

    /// `POST /api/system/onboarding/done`：正则校验、去重、最多 32 项。
    fn handle_onboarding_done(&self, app: &App, request: &Request) -> Response {
        let body = match parse_json_body(request) {
            Ok(body) => body,
            Err(response) => return response,
        };
        let Some(item) = body.get("item").and_then(Value::as_str) else {
            return json_error(400, "清单项编号无效");
        };
        static ITEM_RE: OnceLock<regex::Regex> = OnceLock::new();
        let item_re = ITEM_RE.get_or_init(|| {
            regex::Regex::new(r"^[a-z][a-z0-9-]{0,31}$").expect("内置正则不会失败")
        });
        if !item_re.is_match(item) {
            return json_error(400, "清单项编号无效");
        }

        let mut state = match Self::load_onboarding(app) {
            Ok(state) => state,
            Err(error) => return json_error(500, &error.0),
        };
        if !state.done.iter().any(|value| value == item) {
            if state.done.len() >= MAX_ONBOARDING_DONE {
                return json_error(400, "清单项过多");
            }
            state.done.push(item.to_owned());
            if let Err(error) = Self::save_onboarding(app, &state) {
                return json_error(500, &error.0);
            }
        }
        self.onboarding_response(app)
    }
}

// ---- 检查新版本与安全公告 ----
//
// 对应 Go `internal/app/updatecheck.go`。缓存只保存 GitHub 上的原始信息，
// 是否有更新、是否受安全问题影响在读取时按当前版本计算，升级后无需重新检查。

const UPDATE_CHECK_NAME: &str = "update-check";
const RELEASES_API: &str = "https://api.github.com/repos/wangwanjie/gately/releases?per_page=100";
const ADVISORIES_API: &str =
    "https://api.github.com/repos/wangwanjie/gately/security-advisories?state=published&per_page=100";
const MAX_RELEASES_BODY: usize = 8 << 20;
const MAX_ADVISORIES_BODY: usize = 4 << 20;
const MAX_NOTES_BYTES: usize = 64 << 10;
const MAX_ADVISORY_SUMMARY: usize = 300;
const SELF_PACKAGE: &str = "github.com/wangwanjie/gately";
const REPO_URL: &str = "https://github.com/wangwanjie/gately";
const GO_ZERO_TIME: &str = "0001-01-01T00:00:00Z";
const MANUAL_CHECK_MIN_GAP: Duration = Duration::from_secs(30);
const UPDATE_CHECK_TIMEOUT_SECS: u64 = 60;

/// 一个发布版本的摘要；时间以 RFC3339 字符串保存，空串表示 Go 的零值时间。
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ReleaseBrief {
    version: String,
    url: String,
    #[serde(
        serialize_with = "serialize_go_time",
        deserialize_with = "deserialize_update_time"
    )]
    published_at: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct AdvisoryRange {
    vulnerable: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    patched: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct SecurityAdvisory {
    id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    cve: String,
    summary: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    severity: String,
    url: String,
    #[serde(
        serialize_with = "serialize_go_time",
        deserialize_with = "deserialize_update_time"
    )]
    published_at: String,
    ranges: Vec<AdvisoryRange>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct UpdateNotified {
    #[serde(skip_serializing_if = "String::is_empty")]
    version: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    security: Vec<String>,
    #[serde(skip_serializing_if = "HashMap::is_empty")]
    programs: HashMap<String, String>,
}

/// 对应 Go `updateCache`，保存在配置目录的 `update-check.json`。
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct UpdateCache {
    #[serde(
        skip_serializing_if = "String::is_empty",
        deserialize_with = "deserialize_update_time"
    )]
    checked_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
    #[serde(
        skip_serializing_if = "String::is_empty",
        deserialize_with = "deserialize_update_time"
    )]
    failed_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    latest: Option<ReleaseBrief>,
    #[serde(skip_serializing_if = "String::is_empty")]
    notes: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    security_releases: Vec<ReleaseBrief>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    advisories: Vec<SecurityAdvisory>,
    notified: UpdateNotified,
}

type UpdateFetch = dyn Fn(&str, &str) -> Result<(u16, Vec<u8>), String> + Send + Sync;
type UpdateClock = dyn Fn() -> SystemTime + Send + Sync;

/// 更新检查依赖：HTTP fetch 与时钟都可注入，测试不访问公网。
#[derive(Clone)]
struct UpdateDeps {
    fetch: Arc<UpdateFetch>,
    now: Arc<UpdateClock>,
}

impl Default for UpdateDeps {
    fn default() -> Self {
        Self {
            fetch: Arc::new(real_update_fetch),
            now: Arc::new(SystemTime::now),
        }
    }
}

/// 生产 fetch：系统 curl 匿名 GET，只设置 Accept，不附加 Authorization/Cookie。
/// `-q` 忽略用户 .curlrc，避免其中配置的请求头泄漏到 GitHub。
fn real_update_fetch(url: &str, proxy: &str) -> Result<(u16, Vec<u8>), String> {
    let program = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut command = Command::new(program);
    command.arg("-q").args([
        "-sS",
        "-L",
        "--max-time",
        &UPDATE_CHECK_TIMEOUT_SECS.to_string(),
        "-H",
        "Accept: application/vnd.github+json",
        "-w",
        "\n%{http_code}",
    ]);
    let proxy = proxy.trim();
    if !proxy.is_empty() {
        command.arg("--proxy").arg(proxy);
    }
    let output = command
        .arg(url)
        .output()
        .map_err(|error| format!("无法访问 GitHub: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(format!(
            "无法访问 GitHub: {}",
            if stderr.is_empty() {
                "curl 执行失败"
            } else {
                &stderr
            }
        ));
    }
    let mut bytes = output.stdout;
    let split = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .ok_or_else(|| "无法访问 GitHub: 响应缺少状态码".to_owned())?;
    let code = String::from_utf8_lossy(&bytes[split + 1..])
        .trim()
        .to_owned();
    bytes.truncate(split);
    let status: u16 = code
        .parse()
        .map_err(|_| "无法访问 GitHub: 无效状态码".to_owned())?;
    Ok((status, bytes))
}

fn get_github_json<T: serde::de::DeserializeOwned>(
    deps: &UpdateDeps,
    url: &str,
    limit: usize,
    proxy: &str,
) -> Result<T, String> {
    let (status, data) = (deps.fetch)(url, proxy)?;
    if status != 200 {
        return Err(format!("GitHub 返回 {status}"));
    }
    if data.len() > limit {
        return Err("GitHub 返回的数据过大，已忽略".to_owned());
    }
    serde_json::from_slice(&data).map_err(|error| format!("解析版本信息失败: {error}"))
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct GhRelease {
    tag_name: String,
    html_url: String,
    body: String,
    draft: bool,
    prerelease: bool,
    published_at: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct GhAdvisory {
    ghsa_id: String,
    cve_id: Option<String>,
    summary: String,
    severity: String,
    state: String,
    published_at: String,
    withdrawn_at: Option<String>,
    vulnerabilities: Vec<GhVuln>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct GhVuln {
    package: GhPackage,
    vulnerable_version_range: String,
    patched_versions: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct GhPackage {
    name: String,
}

fn update_split_time(time: SystemTime) -> (i64, u32) {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => (duration.as_secs() as i64, duration.subsec_nanos()),
        Err(error) => {
            let duration = error.duration();
            let secs = duration.as_secs() as i64;
            let nanos = duration.subsec_nanos();
            if nanos == 0 {
                (-secs, 0)
            } else {
                (-(secs + 1), 1_000_000_000 - nanos)
            }
        }
    }
}

fn update_time_from_parts(secs: i64, nanos: u32) -> SystemTime {
    if secs >= 0 {
        UNIX_EPOCH + Duration::new(secs as u64, nanos)
    } else {
        UNIX_EPOCH - Duration::from_secs(secs.unsigned_abs()) + Duration::from_nanos(nanos as u64)
    }
}

fn update_civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    (
        year + if month <= 2 { 1 } else { 0 },
        month as u32,
        day as u32,
    )
}

fn update_days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = i64::from(month) + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn update_format_rfc3339(time: SystemTime) -> String {
    let (secs, nanos) = update_split_time(time);
    let days = secs.div_euclid(86_400);
    let seconds_of_day = secs.rem_euclid(86_400);
    let (year, month, day) = update_civil_from_days(days);
    if !(1..=9999).contains(&year) {
        return String::new();
    }
    let hour = seconds_of_day / 3600;
    let minute = seconds_of_day % 3600 / 60;
    let second = seconds_of_day % 60;
    let mut out = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}");
    if nanos != 0 {
        let fraction = format!("{nanos:09}");
        out.push('.');
        out.push_str(fraction.trim_end_matches('0'));
    }
    out.push('Z');
    out
}

fn update_parse_rfc3339(value: &str) -> Option<SystemTime> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let digits = |range: std::ops::Range<usize>| -> Option<u32> {
        value
            .get(range)
            .filter(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|part| part.parse().ok())
    };
    let year = i64::from(digits(0..4)?);
    let month = digits(5..7)?;
    let day = digits(8..10)?;
    let hour = digits(11..13)?;
    let minute = digits(14..16)?;
    let second = digits(17..19)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    // Go 的零值时间不参与比较。
    if year == 1 && month == 1 && day == 1 && hour == 0 && minute == 0 && second == 0 {
        return None;
    }
    let mut index = 19;
    let mut nanos = 0u32;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while bytes.get(index).is_some_and(|byte| byte.is_ascii_digit()) {
            index += 1;
        }
        if index == start {
            return None;
        }
        let fraction = &value[start..index];
        let taken = fraction.len().min(9);
        nanos = fraction[..taken].parse::<u32>().ok()?;
        for _ in taken..9 {
            nanos *= 10;
        }
    }
    let offset = match bytes.get(index) {
        Some(b'Z') => {
            index += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            if index + 6 > bytes.len() || bytes[index + 3] != b':' {
                return None;
            }
            let hours = i64::from(digits(index + 1..index + 3)?);
            let minutes = i64::from(digits(index + 4..index + 6)?);
            index += 6;
            let offset = hours * 3600 + minutes * 60;
            if *sign == b'-' {
                -offset
            } else {
                offset
            }
        }
        _ => return None,
    };
    if index != bytes.len() {
        return None;
    }
    let local = update_days_from_civil(year, month, day) * 86_400
        + i64::from(hour) * 3600
        + i64::from(minute) * 60
        + i64::from(second);
    Some(update_time_from_parts(local - offset, nanos))
}

fn normalize_update_time(value: &str) -> String {
    update_parse_rfc3339(value)
        .map(update_format_rfc3339)
        .unwrap_or_default()
}

fn serialize_go_time<S: serde::Serializer>(value: &str, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(if value.is_empty() {
        GO_ZERO_TIME
    } else {
        value
    })
}

fn deserialize_update_time<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    let value = String::deserialize(deserializer)?;
    Ok(normalize_update_time(&value))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedVersion {
    nums: [u32; 4],
    pre: String,
}

/// 版本号解析：去空格、去前导 v、截 `+` 元数据、拆 `-` 预发布，1~4 段补零。
fn parse_version(input: &str) -> Option<ParsedVersion> {
    let trimmed = input.trim();
    let stripped = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let without_meta = stripped.split_once('+').map_or(stripped, |(core, _)| core);
    let (core, pre) = match without_meta.split_once('-') {
        Some((core, pre)) => (core, pre),
        None => (without_meta, ""),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut nums = [0u32; 4];
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        nums[index] = part.parse().ok()?;
    }
    Some(ParsedVersion {
        nums,
        pre: pre.to_owned(),
    })
}

fn compare_versions(a: &ParsedVersion, b: &ParsedVersion) -> std::cmp::Ordering {
    for index in 0..4 {
        match a.nums[index].cmp(&b.nums[index]) {
            std::cmp::Ordering::Equal => {}
            other => return other,
        }
    }
    match (a.pre.is_empty(), b.pre.is_empty()) {
        (true, true) => std::cmp::Ordering::Equal,
        (true, false) => std::cmp::Ordering::Greater,
        (false, true) => std::cmp::Ordering::Less,
        (false, false) => a.pre.cmp(&b.pre),
    }
}

/// 与 Go `parseLooseVersion` 一致：一到两段数字补齐为三段后再按普通版本解析。
fn parse_loose_version(value: &str) -> Option<ParsedVersion> {
    if let Some(parsed) = parse_version(value) {
        return Some(parsed);
    }
    let trimmed = value.trim();
    let stripped = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let split = stripped.find(['-', '+']).unwrap_or(stripped.len());
    let (core, suffix) = stripped.split_at(split);
    match core.bytes().filter(|byte| *byte == b'.').count() {
        0 => parse_version(&format!("v{core}.0.0{suffix}")),
        1 => parse_version(&format!("v{core}.0{suffix}")),
        _ => None,
    }
}

fn version_parsed_in_range(version: &ParsedVersion, range: &str) -> Option<bool> {
    let range = range.trim();
    if range.is_empty() {
        return None;
    }
    for condition in range.split(',') {
        let condition = condition.trim();
        let mut op = "=";
        let mut rest = condition;
        for candidate in [">=", "<=", "==", ">", "<", "="] {
            if let Some(tail) = rest.strip_prefix(candidate) {
                op = candidate;
                rest = tail.trim();
                break;
            }
        }
        let bound = parse_loose_version(rest)?;
        let ordering = compare_versions(version, &bound);
        use std::cmp::Ordering;
        let hit = match op {
            ">=" => ordering != Ordering::Less,
            ">" => ordering == Ordering::Greater,
            "<=" => ordering != Ordering::Greater,
            "<" => ordering == Ordering::Less,
            _ => ordering == Ordering::Equal,
        };
        if !hit {
            return Some(false);
        }
    }
    Some(true)
}

fn advisory_affects(advisory: &SecurityAdvisory, parsed: &ParsedVersion) -> bool {
    for range in &advisory.ranges {
        match version_parsed_in_range(parsed, &range.vulnerable) {
            Some(true) => return true,
            Some(false) => continue,
            None => {
                let patched = range.patched.split(',').next().unwrap_or("").trim();
                if let Some(fixed) = parse_loose_version(patched) {
                    if compare_versions(parsed, &fixed) == std::cmp::Ordering::Less {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn version_newer(a: &str, b: &str) -> bool {
    let (Some(va), Some(vb)) = (parse_version(a), parse_version(b)) else {
        return false;
    };
    compare_versions(&va, &vb) == std::cmp::Ordering::Greater
}

fn version_comparable(a: &str, b: &str) -> bool {
    parse_version(a).is_some() && parse_version(b).is_some()
}

/// git describe 生成的版本号按标签本身比较，否则会被当成标签的预发布版。
fn release_base(current: &str) -> String {
    static DESCRIBE_RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = DESCRIBE_RE.get_or_init(|| {
        regex::Regex::new(r"^(v?\d+(?:\.\d+){2,3})(?:-\d+-g[0-9a-f]{4,40})?(?:-dirty)?$")
            .expect("内置正则不会失败")
    });
    let trimmed = current.trim();
    re.captures(trimmed)
        .and_then(|captures| captures.get(1))
        .map(|matched| matched.as_str().to_owned())
        .unwrap_or_else(|| current.to_owned())
}

fn truncate_utf8(value: &str, limit: usize) -> String {
    if value.len() <= limit {
        return value.to_owned();
    }
    let mut end = limit;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

fn truncate_chars(value: &str, limit: usize) -> String {
    if value.chars().count() <= limit {
        return value.to_owned();
    }
    let mut out: String = value.chars().take(limit).collect();
    out.push('…');
    out
}

fn release_url(tag: &str, raw: &str) -> String {
    if raw.starts_with(&format!("{REPO_URL}/releases/"))
        && !raw
            .chars()
            .any(|ch| matches!(ch, ' ' | '"' | '\'' | '<' | '>'))
    {
        return raw.to_owned();
    }
    format!("{REPO_URL}/releases/tag/{tag}")
}

/// 1~4 级标题中的安全章节；跳过代码块，兼容 CRLF。
fn has_security_section(body: &str) -> bool {
    static HEADING_RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = HEADING_RE.get_or_init(|| {
        regex::Regex::new(
            r"(?i)^#{1,4}[ \t]+(?:security(?:[ \t]+(?:fix|update|harden|advisor|patch|issue|vulnerab)|[ \t]*(?:$|[/:|（：-]))|安全修复|安全加固|安全更新|安全问题)",
        )
        .expect("内置正则不会失败")
    });
    let mut fence: Option<String> = None;
    for line in body.split('\n') {
        let line = line.trim_end_matches('\r');
        let trimmed = line.trim();
        if let Some(active) = &fence {
            if trimmed.starts_with(active.as_str()) {
                fence = None;
            }
            continue;
        }
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            fence = Some(trimmed[..3].to_owned());
            continue;
        }
        if re.is_match(line) {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct FetchedUpdate {
    latest: ReleaseBrief,
    notes: String,
    security_releases: Vec<ReleaseBrief>,
    advisories: Vec<SecurityAdvisory>,
    advisories_error: Option<String>,
}

fn parse_releases(list: Vec<GhRelease>) -> (Option<ReleaseBrief>, String, Vec<ReleaseBrief>) {
    let mut latest: Option<ReleaseBrief> = None;
    let mut notes = String::new();
    let mut security = Vec::new();
    for release in list {
        if release.draft || release.prerelease || parse_version(&release.tag_name).is_none() {
            continue;
        }
        let brief = ReleaseBrief {
            version: release.tag_name.clone(),
            url: release_url(&release.tag_name, &release.html_url),
            published_at: normalize_update_time(&release.published_at),
        };
        if latest
            .as_ref()
            .is_none_or(|current| version_newer(&release.tag_name, &current.version))
        {
            latest = Some(brief.clone());
            notes = truncate_utf8(&release.body, MAX_NOTES_BYTES);
        }
        if has_security_section(&release.body) {
            security.push(brief);
        }
    }
    (latest, notes, security)
}

fn parse_advisories(list: Vec<GhAdvisory>) -> Vec<SecurityAdvisory> {
    static GHSA_RE: OnceLock<regex::Regex> = OnceLock::new();
    static CVE_RE: OnceLock<regex::Regex> = OnceLock::new();
    let ghsa_re = GHSA_RE.get_or_init(|| {
        regex::Regex::new(r"^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$").expect("内置正则不会失败")
    });
    let cve_re =
        CVE_RE.get_or_init(|| regex::Regex::new(r"^CVE-\d{4}-\d{4,}$").expect("内置正则不会失败"));
    let mut out = Vec::new();
    for advisory in list {
        if advisory.withdrawn_at.is_some()
            || (!advisory.state.is_empty() && advisory.state != "published")
            || !ghsa_re.is_match(&advisory.ghsa_id)
        {
            continue;
        }
        let mut item = SecurityAdvisory {
            id: advisory.ghsa_id.clone(),
            summary: truncate_chars(advisory.summary.trim(), MAX_ADVISORY_SUMMARY),
            url: format!("{REPO_URL}/security/advisories/{}", advisory.ghsa_id),
            published_at: normalize_update_time(&advisory.published_at),
            ..SecurityAdvisory::default()
        };
        if let Some(cve) = advisory.cve_id.as_deref() {
            if cve.len() <= 32 && cve_re.is_match(cve) {
                item.cve = cve.to_owned();
            }
        }
        match advisory.severity.to_ascii_lowercase().as_str() {
            "low" | "medium" | "high" | "critical" => {
                item.severity = advisory.severity.to_ascii_lowercase()
            }
            _ => {}
        }
        for vuln in advisory.vulnerabilities {
            let name = vuln.package.name.trim();
            if !name.is_empty() && !name.eq_ignore_ascii_case(SELF_PACKAGE) {
                continue;
            }
            item.ranges.push(AdvisoryRange {
                vulnerable: vuln.vulnerable_version_range.trim().to_owned(),
                patched: vuln.patched_versions.trim().to_owned(),
            });
        }
        if !item.ranges.is_empty() {
            out.push(item);
        }
        if out.len() >= 100 {
            break;
        }
    }
    out
}

fn fetch_update_info(deps: &UpdateDeps, proxy: &str) -> Result<FetchedUpdate, String> {
    let releases: Vec<GhRelease> = get_github_json(deps, RELEASES_API, MAX_RELEASES_BODY, proxy)?;
    let (latest, notes, security_releases) = parse_releases(releases);
    let latest = latest.ok_or_else(|| "GitHub 上没有找到正式版本".to_owned())?;
    let advisories: Result<Vec<GhAdvisory>, String> =
        get_github_json(deps, ADVISORIES_API, MAX_ADVISORIES_BODY, proxy);
    // 公告失败只忽略公告、保留旧公告，不使整个检查失败。
    let (advisories, advisories_error) = match advisories {
        Ok(list) => (parse_advisories(list), None),
        Err(error) => (Vec::new(), Some(error)),
    };
    Ok(FetchedUpdate {
        latest,
        notes,
        security_releases,
        advisories,
        advisories_error,
    })
}

fn load_update_cache(app: &App) -> UpdateCache {
    let Ok(store) = Store::open(app.config_dir()) else {
        return UpdateCache::default();
    };
    let Ok(Some(bytes)) = store.load_raw(UPDATE_CHECK_NAME) else {
        return UpdateCache::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

/// 按当前版本计算结果；字段与 Go `updateView` 一致，未检查过的版本字段为空。
fn update_view(
    cache: &UpdateCache,
    current: &str,
    auto_check: bool,
    support: &UpgradeSupport,
) -> Value {
    let base = release_base(current);
    let current_parsed = parse_version(&base);
    let mut view = json!({
        "autoCheck": auto_check,
        "current": current,
        "latest": "",
        "url": "",
        "notes": "",
        "hasUpdate": false,
        "comparable": false,
        "security": false,
        "advisories": [],
        "securityReleases": [],
        "selfUpgrade": support.to_json(),
    });
    if !cache.checked_at.is_empty() {
        view["checkedAt"] = json!(cache.checked_at);
    }
    if !cache.error.is_empty() {
        view["error"] = json!(cache.error);
    }
    if !cache.failed_at.is_empty() {
        view["failedAt"] = json!(cache.failed_at);
    }
    let Some(latest) = cache.latest.as_ref() else {
        return view;
    };
    view["latest"] = json!(latest.version);
    view["url"] = json!(latest.url);
    view["notes"] = json!(cache.notes);
    if !latest.published_at.is_empty() {
        view["publishedAt"] = json!(latest.published_at);
    }
    view["comparable"] = json!(version_comparable(&latest.version, &base));
    view["hasUpdate"] = json!(version_newer(&latest.version, &base));
    let Some(parsed) = current_parsed else {
        return view;
    };
    let advisories: Vec<&SecurityAdvisory> = cache
        .advisories
        .iter()
        .filter(|advisory| advisory_affects(advisory, &parsed))
        .collect();
    let releases: Vec<&ReleaseBrief> = cache
        .security_releases
        .iter()
        .filter(|release| version_newer(&release.version, &base))
        .collect();
    view["security"] = json!(!advisories.is_empty() || !releases.is_empty());
    view["advisories"] = json!(advisories);
    view["securityReleases"] = json!(releases);
    view
}

/// 距上次成功或失败不足 gap 时返回 `Some(上次错误)`；时间回拨视为已过期。
/// 外层 `None` 表示未命中（应重新检查），内层 `None` 表示命中但上次成功。
fn recent_update_result(
    cache: &UpdateCache,
    gap: Duration,
    now: SystemTime,
) -> Option<Option<String>> {
    let checked = update_parse_rfc3339(&cache.checked_at);
    let failed = update_parse_rfc3339(&cache.failed_at);
    let last = match (checked, failed) {
        (Some(checked), Some(failed)) => checked.max(failed),
        (Some(checked), None) => checked,
        (None, Some(failed)) => failed,
        (None, None) => return None,
    };
    let since = now.duration_since(last).ok()?;
    if since >= gap {
        return None;
    }
    if !cache.error.is_empty()
        && failed.is_some_and(|failed| checked.is_none_or(|checked| failed > checked))
    {
        return Some(Some(cache.error.clone()));
    }
    Some(None)
}

fn has_status_write(request: &Request) -> bool {
    match request.identity.as_ref() {
        // 未启用认证时与 Go 的无身份上下文一致，按管理员处理。
        None => true,
        Some(identity) if identity.role == ROLE_READONLY => false,
        Some(identity) => matches_scopes(&identity.scopes, "status:write"),
    }
}

impl AppHandler {
    fn update_snapshot(&self, app: &App) -> UpdateCache {
        let mut cached = self
            .update_cache
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        cached.get_or_insert_with(|| load_update_cache(app)).clone()
    }

    fn save_update_cache(&self, app: &App, cache: UpdateCache) {
        {
            let mut cached = self
                .update_cache
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            *cached = Some(cache.clone());
        }
        let Ok(bytes) = serde_json::to_vec(&cache) else {
            return;
        };
        if let Ok(store) = Store::open(app.config_dir()) {
            let _ = store.save_raw(UPDATE_CHECK_NAME, &bytes);
        }
    }

    /// `GET /api/system/update/state`：不访问网络，返回上次检查结果。
    fn handle_update_state(&self, app: &App) -> Response {
        let cache = self.update_snapshot(app);
        json_response(update_view(
            &cache,
            env!("CARGO_PKG_VERSION"),
            !app.settings().disable_update_check,
            &app.upgrade_support(),
        ))
    }

    /// `GET /api/system/update`：只读身份直接返回 state，不访问网络。
    fn handle_check_update(&self, app: &App, request: &Request) -> Response {
        if !has_status_write(request) {
            return self.handle_update_state(app);
        }
        let (cache, error) = self.check_self(app, MANUAL_CHECK_MIN_GAP);
        match error {
            Some(error) => json_error(502, &error),
            None => json_response(update_view(
                &cache,
                env!("CARGO_PKG_VERSION"),
                !app.settings().disable_update_check,
                &app.upgrade_support(),
            )),
        }
    }

    /// 对应 Go `checkSelf`：互斥检查，30 秒内重复请求直接返回缓存。
    fn check_self(&self, app: &App, min_gap: Duration) -> (UpdateCache, Option<String>) {
        let _guard = self
            .update_check_lock
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let previous = self.update_snapshot(app);
        let deps = self
            .update_deps
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let now = (deps.now)();
        if let Some(error) = recent_update_result(&previous, min_gap, now) {
            return (previous, error);
        }
        let (next, error) = match fetch_update_info(&deps, &app.settings().update_proxy) {
            Ok(fetched) => {
                let mut next = previous.clone();
                next.checked_at = update_format_rfc3339(now);
                next.error.clear();
                next.failed_at.clear();
                next.latest = Some(fetched.latest);
                next.notes = fetched.notes;
                next.security_releases = fetched.security_releases;
                if fetched.advisories_error.is_none() {
                    next.advisories = fetched.advisories;
                }
                (next, None)
            }
            Err(error) => {
                let mut next = previous;
                next.error = error.clone();
                next.failed_at = update_format_rfc3339(now);
                (next, Some(error))
            }
        };
        self.save_update_cache(app, next.clone());
        (next, error)
    }
}

// ---------- 访问路径与保存前风险提示（批 G） ----------

const ACCESS_MAX_HOPS: usize = 8;

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct AccessPathHop {
    kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    rule: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    route: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    site: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    site_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    listen: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    addr: String,
    #[serde(skip_serializing_if = "upgrade_is_false")]
    https: bool,
    #[serde(skip_serializing_if = "upgrade_is_false")]
    missing: bool,
}

#[derive(Clone, Default, Serialize)]
struct AccessPath {
    hops: Vec<AccessPathHop>,
}

impl AccessPath {
    fn via_module(&self, module: &str) -> Vec<usize> {
        self.hops
            .iter()
            .enumerate()
            .filter(|(_, hop)| hop.kind == module)
            .map(|(index, _)| index)
            .collect()
    }
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct AccessRisk {
    kind: String,
    hop: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    module: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fields: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    addr: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AccessCheckRequest {
    method: String,
    path: String,
    #[serde(default)]
    body: Value,
}

fn access_read_config(app: &App, name: &str) -> Option<Value> {
    let store = Store::open(app.config_dir()).ok()?;
    let bytes = store.load_raw(name).ok().flatten()?;
    serde_json::from_slice(&bytes).ok()
}

fn access_items(config: &Value) -> HashMap<String, Value> {
    let mut items = HashMap::new();
    for key in ["rules", "listeners"] {
        let Some(entries) = config.get(key).and_then(Value::as_array) else {
            continue;
        };
        for entry in entries {
            if let Some(key) = entry
                .get("key")
                .and_then(Value::as_str)
                .filter(|key| !key.is_empty())
            {
                items.insert(key.to_owned(), entry.clone());
            }
        }
    }
    items
}

fn access_json_string(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or_default()
        .to_owned()
}

fn access_fill_names(app: &App, path: &mut AccessPath) {
    let mut cache: HashMap<String, HashMap<String, Value>> = HashMap::new();
    for hop in &mut path.hops {
        if !matches!(
            hop.kind.as_str(),
            "portforward" | "protoroute" | "webservice"
        ) {
            continue;
        }
        let items = cache.entry(hop.kind.clone()).or_insert_with(|| {
            access_read_config(app, &hop.kind)
                .as_ref()
                .map(access_items)
                .unwrap_or_default()
        });
        let Some(item) = items.get(&hop.rule) else {
            hop.missing = true;
            continue;
        };
        hop.name = access_json_string(item.get("name"));
        if hop.kind != "webservice" {
            continue;
        }
        let mut site = item.get("default").cloned().unwrap_or(Value::Null);
        if let Some(sites) = item.get("sites").and_then(Value::as_array) {
            if let Some(found) = sites.iter().find(|entry| {
                access_json_string(entry.get("key")) == hop.site && !hop.site.is_empty()
            }) {
                site = found.clone();
            }
        }
        hop.site_name = access_json_string(site.get("name"));
        if hop.site_name.is_empty() {
            hop.site_name = site
                .get("domains")
                .and_then(Value::as_array)
                .and_then(|domains| domains.first())
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
        }
    }
}

fn access_local_peer(peer: &str) -> bool {
    let Ok(address) = hops::normalize(peer).parse::<std::net::SocketAddr>() else {
        return false;
    };
    address.ip().is_loopback()
        || matches!(address.ip(), std::net::IpAddr::V4(ip) if ip.is_private())
}

fn access_remote_addr(request: &Request) -> String {
    request
        .header(REMOTE_ADDR_HEADER)
        .filter(|value| !value.trim().is_empty())
        .map(hops::normalize)
        .unwrap_or_else(|| client_ip(request).to_owned())
}

fn access_request_ip(request: &Request) -> Option<IpAddr> {
    let raw = client_ip(request);
    raw.parse::<IpAddr>().ok().or_else(|| {
        raw.parse::<std::net::SocketAddr>()
            .ok()
            .map(|address| address.ip())
    })
}

fn trace_access_path(app: &App, request: &Request) -> AccessPath {
    let settings = app.settings();
    let https = settings.force_https
        || request
            .header("x-forwarded-proto")
            .is_some_and(|value| value.eq_ignore_ascii_case("https"));
    let listen = request
        .header(LOCAL_ADDR_HEADER)
        .filter(|value| !value.trim().is_empty())
        .map(hops::normalize)
        .unwrap_or_else(|| settings.listen.clone());
    let mut inner = vec![AccessPathHop {
        kind: "admin".to_owned(),
        listen,
        https,
        ..AccessPathHop::default()
    }];
    let mut peer = access_remote_addr(request);
    let mut client = String::new();
    if let Some(raw) = request.header(hops::HEADER) {
        if let Some(header) = hops::decode(raw) {
            if header.module == "webservice" {
                let chain = header.chain();
                for hop in &chain {
                    inner.push(AccessPathHop {
                        kind: "webservice".to_owned(),
                        rule: hop.rule.clone(),
                        site: hop.site.clone(),
                        listen: hop.listen.clone(),
                        ..AccessPathHop::default()
                    });
                }
                if let Some(outer) = chain.last() {
                    peer = outer.peer.clone();
                    if !outer.client.is_empty()
                        && hops::normalize(&outer.client) != hops::normalize(&peer)
                        && !access_local_peer(&outer.client)
                    {
                        client = outer.client.clone();
                    }
                }
            }
        }
    }
    for _ in 0..ACCESS_MAX_HOPS {
        if peer.is_empty() {
            break;
        }
        let Some(hop) = hops::lookup(&peer) else {
            break;
        };
        inner.push(AccessPathHop {
            kind: hop.module,
            rule: hop.rule,
            route: hop.route,
            site: hop.site,
            listen: hop.listen,
            ..AccessPathHop::default()
        });
        peer = hop.peer;
    }
    if access_local_peer(&peer) {
        inner.push(AccessPathHop {
            kind: "local".to_owned(),
            addr: peer.clone(),
            ..AccessPathHop::default()
        });
        if !client.is_empty() && client != peer {
            inner.push(AccessPathHop {
                kind: "client".to_owned(),
                addr: client,
                ..AccessPathHop::default()
            });
        }
    } else if !peer.is_empty() {
        inner.push(AccessPathHop {
            kind: "client".to_owned(),
            addr: peer,
            ..AccessPathHop::default()
        });
    } else if !client.is_empty() {
        inner.push(AccessPathHop {
            kind: "client".to_owned(),
            addr: client,
            ..AccessPathHop::default()
        });
    }
    inner.reverse();
    let mut path = AccessPath { hops: inner };
    access_fill_names(app, &mut path);
    path
}

fn access_cosmetic(field: &str) -> bool {
    matches!(field, "name" | "group" | "remark" | "note" | "description")
}

fn access_empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(values) => values.is_empty(),
        Value::Object(values) => values.is_empty(),
        Value::String(value) => value.is_empty(),
        _ => false,
    }
}

fn access_loose_equal(next: &Value, current: &Value) -> bool {
    if access_empty(next) && access_empty(current) {
        return true;
    }
    if next.as_str() == Some(THIRD_LOGIN_SECRET_MASK) {
        return true;
    }
    if let (Value::Number(next_number), Value::Number(current_number)) = (next, current) {
        return match (next_number.as_f64(), current_number.as_f64()) {
            (Some(next_value), Some(current_value)) => next_value == current_value,
            _ => next == current,
        };
    }
    match (next, current) {
        (Value::Array(next), Value::Array(current)) => {
            next.len() == current.len()
                && next
                    .iter()
                    .zip(current.iter())
                    .all(|(left, right)| access_loose_equal(left, right))
        }
        (Value::Object(next), Value::Object(current)) => {
            access_changed_fields(next, current, &[], "").is_empty()
                && access_changed_fields(current, next, &[], "").is_empty()
        }
        _ => next == current,
    }
}

fn access_changed_fields(
    next: &serde_json::Map<String, Value>,
    current: &serde_json::Map<String, Value>,
    skip: &[&str],
    prefix: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    for (key, value) in next {
        if skip.contains(&key.as_str()) || access_cosmetic(key) {
            continue;
        }
        let Some(old) = current.get(key) else {
            continue;
        };
        if !access_loose_equal(value, old) {
            out.push(format!("{prefix}{key}"));
        }
    }
    out.sort();
    out
}

fn access_find_site(listener: &Value, key: &str) -> Option<Value> {
    if let Some(sites) = listener.get("sites").and_then(Value::as_array) {
        if let Some(found) = sites
            .iter()
            .find(|site| !key.is_empty() && access_json_string(site.get("key")) == key)
        {
            return Some(found.clone());
        }
    }
    let default = listener.get("default")?;
    let default_key = access_json_string(default.get("key"));
    (key.is_empty() || default_key == key).then(|| default.clone())
}

fn access_listen_problem(value: &str) -> Option<String> {
    let ip = value.trim().trim_matches(['[', ']']);
    if ip.is_empty() {
        return None;
    }
    let address: std::net::IpAddr = ip.parse().ok()?;
    if address.is_unspecified() {
        return None;
    }
    TcpListener::bind((address, 0))
        .err()
        .map(|error| error.to_string())
}

fn access_enable_false(body: &Value) -> bool {
    body.get("enable").and_then(Value::as_bool) == Some(false)
}

fn access_item_risks(
    app: &App,
    module: &str,
    hop: &AccessPathHop,
    index: usize,
    body: &Value,
) -> Vec<AccessRisk> {
    let Some(config) = access_read_config(app, module) else {
        return Vec::new();
    };
    let Some(stored) = access_items(&config).get(&hop.rule).cloned() else {
        return Vec::new();
    };
    let Some(next) = body.as_object() else {
        return Vec::new();
    };
    let Some(current) = stored.as_object() else {
        return Vec::new();
    };
    if access_enable_false(body) && current.get("enable").and_then(Value::as_bool) == Some(true) {
        return vec![AccessRisk {
            kind: "disable".to_owned(),
            hop: index as i32,
            ..AccessRisk::default()
        }];
    }
    let skip: &[&str] = if module == "webservice" {
        &["enable", "sites", "default"]
    } else {
        &["enable"]
    };
    let mut fields = access_changed_fields(next, current, skip, "");
    if module == "webservice" {
        let next_site = access_find_site(body, &hop.site);
        let current_site = access_find_site(&stored, &hop.site);
        match (current_site, next_site) {
            (Some(_), None) => {
                return vec![AccessRisk {
                    kind: "delete".to_owned(),
                    hop: index as i32,
                    ..AccessRisk::default()
                }];
            }
            (Some(current), Some(next)) => {
                let Some(next_object) = next.as_object() else {
                    return Vec::new();
                };
                let Some(current_object) = current.as_object() else {
                    return Vec::new();
                };
                if access_enable_false(&next)
                    && current.get("enable").and_then(Value::as_bool) == Some(true)
                {
                    return vec![AccessRisk {
                        kind: "disable".to_owned(),
                        hop: index as i32,
                        ..AccessRisk::default()
                    }];
                }
                fields.extend(access_changed_fields(
                    next_object,
                    current_object,
                    &["enable"],
                    "site.",
                ));
            }
            _ => {}
        }
    }
    if fields.is_empty() {
        return Vec::new();
    }
    let mut risks = vec![AccessRisk {
        kind: "edit".to_owned(),
        hop: index as i32,
        fields: fields.clone(),
        ..AccessRisk::default()
    }];
    for field in ["listenAddress", "listenIp"] {
        if !fields.iter().any(|item| item == field) {
            continue;
        }
        if let Some(address) = next.get(field).and_then(Value::as_str) {
            if let Some(error) = access_listen_problem(address) {
                risks.push(AccessRisk {
                    kind: "listenUnavailable".to_owned(),
                    hop: index as i32,
                    addr: address.to_owned(),
                    error,
                    ..AccessRisk::default()
                });
            }
        }
    }
    risks
}

fn access_module_settings(app: &App, module: &str) -> Option<Value> {
    access_read_config(app, module)?.get("settings").cloned()
}

fn access_site_batch_risks(path: &AccessPath, indexes: &[usize], body: &Value) -> Vec<AccessRisk> {
    let Some(sites) = body.get("sites").and_then(Value::as_array) else {
        return Vec::new();
    };
    let kind = match body.get("action").and_then(Value::as_str) {
        Some("disable") => "disable",
        Some("delete") => "delete",
        Some("move") => "siteMove",
        Some("removeDomains" | "replaceDomain") => "edit",
        _ => return Vec::new(),
    };
    let mut risks = Vec::new();
    for site in sites {
        let listener = access_json_string(site.get("listener"));
        let key = access_json_string(site.get("site"));
        for &index in indexes {
            let hop = &path.hops[index];
            if hop.rule == listener && hop.site == key {
                risks.push(AccessRisk {
                    kind: kind.to_owned(),
                    hop: index as i32,
                    fields: if kind == "edit" {
                        vec!["site.domains".to_owned()]
                    } else {
                        Vec::new()
                    },
                    ..AccessRisk::default()
                });
            }
        }
    }
    risks
}

fn access_settings_risks(
    app: &App,
    request: &Request,
    path: &AccessPath,
    body: &Value,
) -> Vec<AccessRisk> {
    let Ok(mut next) = serde_json::from_value::<Settings>(body.clone()) else {
        return Vec::new();
    };
    next.normalize();
    let current = app.settings();
    let listen_changed = !app.listen_override && next.listen != current.listen;
    let mut risks = Vec::new();
    for module in &next.disabled_modules {
        if current.disabled_modules.contains(module) {
            continue;
        }
        if let Some(&index) = path.via_module(module).first() {
            risks.push(AccessRisk {
                kind: "moduleOff".to_owned(),
                hop: index as i32,
                module: module.clone(),
                ..AccessRisk::default()
            });
        }
    }
    if let Some(admin) = path
        .hops
        .last()
        .filter(|hop| hop.kind == "admin" && !hop.listen.is_empty())
    {
        let changed = if admin.https {
            next.https_listen != current.https_listen
        } else {
            listen_changed
        };
        if changed {
            risks.push(AccessRisk {
                kind: "adminListen".to_owned(),
                hop: (path.hops.len() - 1) as i32,
                ..AccessRisk::default()
            });
        }
    }
    let ip = access_request_ip(request);
    let internal = ip
        .is_some_and(|ip| ip.is_loopback() || matches!(ip, IpAddr::V4(addr) if addr.is_private()));
    let external = !internal;
    if next.lan_only && !current.lan_only && external {
        risks.push(AccessRisk {
            kind: "lanOnly".to_owned(),
            hop: -1,
            ..AccessRisk::default()
        });
    }
    let https = path
        .hops
        .last()
        .is_some_and(|hop| hop.kind == "admin" && hop.https);
    if next.force_https && !current.force_https && !https && !next.https_listen.is_empty() {
        risks.push(AccessRisk {
            kind: "forceHTTPS".to_owned(),
            hop: -1,
            ..AccessRisk::default()
        });
    }
    risks
}

fn access_risks(
    app: &App,
    request: &Request,
    path_view: &AccessPath,
    method: &str,
    path: &str,
    body: &Value,
) -> Vec<AccessRisk> {
    if path == "/api/system/settings" && method == "PUT" {
        return access_settings_risks(app, request, path_view, body);
    }
    let Some(rest) = path.strip_prefix("/api/") else {
        return Vec::new();
    };
    let (module, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let indexes = path_view.via_module(module);
    if indexes.is_empty() {
        return Vec::new();
    }
    let hop_of = |key: &str| -> Option<usize> {
        indexes
            .iter()
            .copied()
            .find(|&index| path_view.hops[index].rule == key)
    };
    let parts: Vec<&str> = tail.split('/').collect();
    let mut risks = Vec::new();
    if tail == "settings" && method == "PUT" {
        let off = access_enable_false(body);
        let currently_on = access_module_settings(app, module)
            .and_then(|settings| settings.get("enable").cloned())
            .map(|value| value != json!(false))
            .unwrap_or(true);
        if off && currently_on {
            risks.push(AccessRisk {
                kind: "moduleOff".to_owned(),
                hop: indexes[0] as i32,
                module: module.to_owned(),
                ..AccessRisk::default()
            });
        }
    } else if module == "webservice" && tail == "sites/batch" && method == "POST" {
        risks.extend(access_site_batch_risks(path_view, &indexes, body));
    } else if parts.len() == 2 && matches!(parts[0], "rules" | "listeners") {
        if let Some(index) = hop_of(parts[1]) {
            match method {
                "DELETE" => risks.push(AccessRisk {
                    kind: "delete".to_owned(),
                    hop: index as i32,
                    ..AccessRisk::default()
                }),
                "PUT" => risks.extend(access_item_risks(
                    app,
                    module,
                    &path_view.hops[index],
                    index,
                    body,
                )),
                _ => {}
            }
        }
    } else if parts.len() == 3 && parts[2] == "enable" && method == "PUT" {
        if let Some(index) = hop_of(parts[1]).filter(|_| access_enable_false(body)) {
            risks.push(AccessRisk {
                kind: "disable".to_owned(),
                hop: index as i32,
                ..AccessRisk::default()
            });
        }
    } else if parts.len() == 1
        && matches!(parts[0], "rules-enable" | "listeners-enable")
        && method == "PUT"
        && access_enable_false(body)
    {
        if let Some(keys) = body.get("keys").and_then(Value::as_array) {
            for key in keys.iter().filter_map(Value::as_str) {
                if let Some(index) = hop_of(key) {
                    risks.push(AccessRisk {
                        kind: "disable".to_owned(),
                        hop: index as i32,
                        ..AccessRisk::default()
                    });
                }
            }
        }
    } else if parts.len() == 1
        && matches!(parts[0], "rules-delete" | "listeners-delete")
        && method == "POST"
    {
        if let Some(keys) = body.get("keys").and_then(Value::as_array) {
            for key in keys.iter().filter_map(Value::as_str) {
                if let Some(index) = hop_of(key) {
                    risks.push(AccessRisk {
                        kind: "delete".to_owned(),
                        hop: index as i32,
                        ..AccessRisk::default()
                    });
                }
            }
        }
    }
    risks
}

impl AppHandler {
    /// `GET /api/system/access-path`：返回当前管理请求经过的转发跳。
    fn handle_access_path(&self, app: &App, request: &Request) -> Response {
        let path = trace_access_path(app, request);
        json_response(serde_json::to_value(path).expect("AccessPath 序列化不会失败"))
    }

    /// `POST /api/system/access-path/check`：纯本地风险判断，不修改配置、不访问网络。
    fn handle_access_check(&self, app: &App, request: &Request) -> Response {
        if let Some(response) = self.upgrade_write_guard() {
            return response;
        }
        let value = match parse_json_body(request) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let check: AccessCheckRequest = match serde_json::from_value(value) {
            Ok(check) => check,
            Err(error) => return json_error(400, &error.to_string()),
        };
        let path = trace_access_path(app, request);
        let target = check.path.split('?').next().unwrap_or("");
        let risks = access_risks(
            app,
            request,
            &path,
            &check.method.to_ascii_uppercase(),
            target,
            &check.body,
        );
        json_response(json!({
            "path": path,
            "risks": risks,
        }))
    }
}

// ---------- 在线升级与上传升级（批 F） ----------

const UPGRADE_RELEASE_API: &str = "https://api.github.com/repos/wangwanjie/gately/releases/latest";
const UPGRADE_SIGNATURE_FILE: &str = "checksums.txt.minisig";
const UPGRADE_PUBLIC_KEY: &str = "RWTwgXUDtIIgUVNxL3scLhMObpyS0vKQbkCepGauqNA0/u0nQA86M50/";
const FIRST_SIGNED_RELEASE: &str = "v0.6.8";
const UPGRADE_ARCHIVE_LIMIT: usize = 128 * 1024 * 1024;
const UPGRADE_BINARY_LIMIT: usize = 256 * 1024 * 1024;
const UPGRADE_BODY_LIMIT: usize = UPGRADE_ARCHIVE_LIMIT + (1 << 20);
const UPGRADE_TIMEOUT_SECS: u64 = 600;

type UpgradeFetch = dyn Fn(&str, &str) -> Result<(u16, Vec<u8>), String> + Send + Sync;
type UpgradeProbe = dyn Fn(&Path) -> Result<String, String> + Send + Sync;
type UpgradeVerify = dyn Fn(&[u8], &[u8]) -> Result<String, String> + Send + Sync;
type UpgradePackageInstall = dyn Fn(&str, &[u8]) -> Result<(), String> + Send + Sync;
type UpgradeClock = dyn Fn() -> SystemTime + Send + Sync;

/// 升级流程的外部依赖：测试全部替换，避免真实下载、执行与替换可执行文件。
#[derive(Clone)]
struct UpgradeDeps {
    fetch: Arc<UpgradeFetch>,
    probe: Arc<UpgradeProbe>,
    verify: Arc<UpgradeVerify>,
    install_package: Arc<UpgradePackageInstall>,
    now: Arc<UpgradeClock>,
}

impl Default for UpgradeDeps {
    fn default() -> Self {
        Self {
            fetch: Arc::new(real_upgrade_fetch),
            probe: Arc::new(real_upgrade_probe),
            verify: Arc::new(real_upgrade_verify),
            install_package: Arc::new(real_upgrade_package_install),
            now: Arc::new(SystemTime::now),
        }
    }
}

fn upgrade_is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct UpgradeStatus {
    state: String,
    from: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    to: String,
    downloaded: u64,
    total: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
    started_at: String,
    #[serde(skip_serializing_if = "upgrade_is_false")]
    unsigned: bool,
}

#[derive(Clone, Default, Serialize)]
struct UpgradeSupport {
    supported: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    executable: String,
    #[serde(skip_serializing_if = "upgrade_is_false")]
    custom: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    package: String,
}

impl UpgradeSupport {
    fn to_json(&self) -> Value {
        serde_json::to_value(self).expect("UpgradeSupport 序列化不会失败")
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct UpgradeReleaseAsset {
    name: String,
    browser_download_url: String,
    size: i64,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct UpgradeRelease {
    tag_name: String,
    assets: Vec<UpgradeReleaseAsset>,
}

struct UpgradeRuntime {
    state: Arc<Mutex<UpgradeStatus>>,
    cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    upgrading: Arc<AtomicBool>,
    deps: UpgradeDeps,
    proxy: String,
    logs: Arc<LogBuffer>,
    restart: Option<RestartHook>,
    support: UpgradeSupport,
    current: String,
}

fn current_upgrade_version() -> String {
    let version = env!("CARGO_PKG_VERSION");
    if version.starts_with('v') {
        version.to_owned()
    } else {
        format!("v{version}")
    }
}

fn upgrade_reason_text(reason: &str) -> &'static str {
    match reason {
        "os" => "在线升级只支持 Linux，请下载新版本后手动替换程序",
        "docker" => "运行在容器中，请拉取新镜像后重建容器",
        "fnos" => "飞牛 fnOS 安装包请在应用中心手动安装新版 .fpk",
        "opkg" => "通过 OpenWrt 安装包安装，但系统中找不到 opkg 命令，请下载新版 .ipk 后手动安装升级",
        "apk" => "通过 OpenWrt 安装包安装，但系统中找不到 apk 命令，请下载新版 .apk 后手动安装升级",
        "dpkg" => "通过 deb 安装包安装，但系统中找不到 dpkg 命令，请用 apt 升级",
        "package" => "通过安装包（OpenWrt ipk / apk 或 deb）安装，不支持上传升级包替换程序，请在线升级或使用包管理器升级（apt upgrade、opkg install、apk add --allow-untrusted）",
        "readonly" => "程序所在目录不可写，无法在线升级",
        "custom" => "这是定制构建，在线升级会装回完整版本；请到 https://build.gately.cn 用相同选项生成新版本后上传升级包",
        "homebrew" => "通过 Homebrew 安装，请运行 brew upgrade gately 升级，再用 brew services restart gately 重启",
        _ => "当前部署方式不支持在线升级",
    }
}

fn upgrade_goos() -> String {
    std::env::var("GATELY_UPGRADE_GOOS")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| match std::env::consts::OS {
            "macos" => "darwin".to_owned(),
            value => value.to_owned(),
        })
}

fn upgrade_goarch() -> String {
    std::env::var("GATELY_UPGRADE_GOARCH")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| match std::env::consts::ARCH {
            "x86_64" => "amd64".to_owned(),
            "aarch64" => "arm64".to_owned(),
            "x86" => "386".to_owned(),
            value => value.to_owned(),
        })
}

fn upgrade_file_exists(path: &str) -> bool {
    Path::new(path).exists()
}

fn upgrade_command_exists(name: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&paths) {
        if dir.join(name).is_file() {
            return true;
        }
        if cfg!(windows) && dir.join(format!("{name}.exe")).is_file() {
            return true;
        }
    }
    false
}

fn apk_package_installed(name: &str) -> bool {
    let Ok(file) = fs::File::open("/lib/apk/db/installed") else {
        return false;
    };
    BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .any(|line| line == format!("P:{name}"))
}

fn upgrade_package_manager(exe: &Path) -> &'static str {
    if exe.to_string_lossy() != "/usr/bin/gately" {
        return "";
    }
    if upgrade_file_exists("/usr/lib/opkg/info/gately.control") {
        return "opkg";
    }
    if apk_package_installed("gately") {
        return "apk";
    }
    if upgrade_file_exists("/var/lib/dpkg/info/gately.list") {
        return "dpkg";
    }
    ""
}

fn upgrade_dir_writable(dir: &Path) -> bool {
    let name = format!(
        ".gately-wtest-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    );
    let path = dir.join(name);
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
    {
        Ok(_) => {
            let _ = fs::remove_file(&path);
            true
        }
        Err(_) => false,
    }
}

fn detect_upgrade_support(app: &App) -> UpgradeSupport {
    let custom = app
        .build_profile()
        .get("custom")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let resolved = std::env::current_exe()
        .ok()
        .and_then(|path| fs::canonicalize(path).ok());
    if let Some(exe) = resolved.as_ref() {
        let path = exe.to_string_lossy().replace('\\', "/");
        if path.contains("/Cellar/gately/") {
            return UpgradeSupport {
                reason: "homebrew".to_owned(),
                executable: path,
                custom,
                ..UpgradeSupport::default()
            };
        }
    }
    if upgrade_goos() != "linux" {
        return UpgradeSupport {
            reason: "os".to_owned(),
            custom,
            ..UpgradeSupport::default()
        };
    }
    if upgrade_file_exists("/.dockerenv") || upgrade_file_exists("/run/.containerenv") {
        return UpgradeSupport {
            reason: "docker".to_owned(),
            custom,
            ..UpgradeSupport::default()
        };
    }
    let Some(exe) = resolved else {
        return UpgradeSupport {
            reason: "readonly".to_owned(),
            custom,
            ..UpgradeSupport::default()
        };
    };
    let path = exe.to_string_lossy().replace('\\', "/");
    let fnos = std::env::var("TRIM_APPDEST").is_ok_and(|value| !value.trim().is_empty())
        || path.starts_with("/var/apps/");
    if fnos {
        return UpgradeSupport {
            reason: "fnos".to_owned(),
            executable: path,
            custom,
            ..UpgradeSupport::default()
        };
    }
    let manager = upgrade_package_manager(&exe);
    if !manager.is_empty() {
        return UpgradeSupport {
            supported: upgrade_command_exists(manager),
            reason: if upgrade_command_exists(manager) {
                String::new()
            } else {
                manager.to_owned()
            },
            executable: path,
            custom,
            package: if upgrade_command_exists(manager) {
                manager.to_owned()
            } else {
                String::new()
            },
        };
    }
    let writable = exe.parent().is_some_and(upgrade_dir_writable);
    UpgradeSupport {
        supported: writable,
        reason: if writable {
            String::new()
        } else {
            "readonly".to_owned()
        },
        executable: path,
        custom,
        ..UpgradeSupport::default()
    }
}

fn parse_strict_version(input: &str) -> Option<ParsedVersion> {
    let stripped = input.trim().strip_prefix('v').unwrap_or(input.trim());
    let without_meta = stripped.split_once('+').map_or(stripped, |(core, _)| core);
    let core = without_meta
        .split_once('-')
        .map_or(without_meta, |(core, _)| core);
    let parts: Vec<&str> = core.split('.').collect();
    if !(3..=4).contains(&parts.len()) {
        return None;
    }
    parse_version(input)
}

fn upgrade_version_newer(a: &str, b: &str) -> bool {
    let (Some(va), Some(vb)) = (parse_strict_version(a), parse_strict_version(b)) else {
        return false;
    };
    compare_versions(&va, &vb) == std::cmp::Ordering::Greater
}

fn release_requires_signature(tag: &str) -> bool {
    let Some(version) = parse_loose_version(tag) else {
        return true;
    };
    let Some(first) = parse_loose_version(FIRST_SIGNED_RELEASE) else {
        return true;
    };
    compare_versions(&version, &first) != std::cmp::Ordering::Less
}

fn checksum_for(sums: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(sums);
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() == 2 && fields[1].trim_start_matches('*') == name {
            return Some(fields[0].to_ascii_lowercase());
        }
    }
    None
}

fn upgrade_url_base(url: &str) -> &str {
    url.rsplit('/')
        .next()
        .unwrap_or(url)
        .split('?')
        .next()
        .unwrap_or(url)
}

fn real_upgrade_fetch(url: &str, proxy: &str) -> Result<(u16, Vec<u8>), String> {
    let program = if cfg!(windows) { "curl.exe" } else { "curl" };
    let mut command = Command::new(program);
    command.arg("-q").args([
        "-sS",
        "-L",
        "--max-time",
        &UPGRADE_TIMEOUT_SECS.to_string(),
        "-H",
        "Accept: application/vnd.github+json",
        "-w",
        "\n%{http_code}",
    ]);
    if !proxy.trim().is_empty() {
        command.arg("--proxy").arg(proxy.trim());
    }
    let output = command
        .arg(url)
        .output()
        .map_err(|error| format!("无法访问 GitHub: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(format!(
            "无法访问 GitHub: {}",
            if stderr.is_empty() {
                "curl 执行失败"
            } else {
                &stderr
            }
        ));
    }
    let mut bytes = output.stdout;
    let split = bytes
        .iter()
        .rposition(|byte| *byte == b'\n')
        .ok_or_else(|| "无法访问 GitHub: 响应缺少状态码".to_owned())?;
    let code = String::from_utf8_lossy(&bytes[split + 1..])
        .trim()
        .to_owned();
    bytes.truncate(split);
    let status: u16 = code
        .parse()
        .map_err(|_| "无法访问 GitHub: 无效状态码".to_owned())?;
    Ok((status, bytes))
}

fn fetch_upgrade_release(deps: &UpgradeDeps, proxy: &str) -> Result<UpgradeRelease, String> {
    let (status, data) = (deps.fetch)(UPGRADE_RELEASE_API, proxy)?;
    if status != 200 {
        return Err(format!("GitHub 返回 {status}"));
    }
    if data.len() > 4 * 1024 * 1024 {
        return Err("GitHub 返回的数据过大，已忽略".to_owned());
    }
    serde_json::from_slice(&data).map_err(|error| format!("解析版本信息失败: {error}"))
}

fn download_upgrade_asset(
    deps: &UpgradeDeps,
    proxy: &str,
    url: &str,
    limit: usize,
) -> Result<Vec<u8>, String> {
    let (status, data) = (deps.fetch)(url, proxy)?;
    if status != 200 {
        return Err(format!(
            "下载 {} 失败: HTTP {status}",
            upgrade_url_base(url)
        ));
    }
    if data.len() > limit {
        return Err(format!(
            "{} 超过 {} MB，已中止",
            upgrade_url_base(url),
            limit >> 20
        ));
    }
    Ok(data)
}

fn upgrade_asset_name(tag: &str, support: &UpgradeSupport) -> String {
    let goos = upgrade_goos();
    let arch = upgrade_goarch();
    match support.package.as_str() {
        "" => format!("gately_{tag}_{goos}_{arch}.tar.gz"),
        "dpkg" => format!("gately_{tag}_{goos}_{arch}.deb"),
        "apk" => format!("gately_{tag}_openwrt_{arch}.apk"),
        _ => format!("gately_{tag}_openwrt_{arch}.ipk"),
    }
}

fn upgrade_asset<'a>(release: &'a UpgradeRelease, name: &str) -> Option<&'a UpgradeReleaseAsset> {
    release.assets.iter().find(|asset| asset.name == name)
}

fn parse_tar_octal(field: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(field);
    let text = text.trim_matches(|ch| ch == '\0' || ch == ' ');
    if text.is_empty() || !text.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
        return None;
    }
    usize::from_str_radix(text, 8).ok()
}

fn extract_upgrade_binary(data: &[u8]) -> Result<Vec<u8>, String> {
    if !data.starts_with(&[0x1f, 0x8b]) {
        return Ok(data.to_vec());
    }
    let mut decoder = flate2::read::GzDecoder::new(data);
    let mut expanded = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        let read = decoder
            .read(&mut buffer)
            .map_err(|error| format!("升级包不是有效的 tar.gz: {error}"))?;
        if read == 0 {
            break;
        }
        if expanded.len() + read > UPGRADE_BINARY_LIMIT {
            return Err("升级包中的程序过大，已中止".to_owned());
        }
        expanded.extend_from_slice(&buffer[..read]);
    }
    let mut cursor = 0;
    while cursor + 512 <= expanded.len() {
        let header = &expanded[cursor..cursor + 512];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let name = String::from_utf8_lossy(&header[..100])
            .trim_matches('\0')
            .to_owned();
        let prefix = String::from_utf8_lossy(&header[345..500])
            .trim_matches('\0')
            .to_owned();
        let size = parse_tar_octal(&header[124..136])
            .ok_or_else(|| "升级包不是有效的 tar.gz".to_owned())?;
        let kind = header[156];
        let start = cursor + 512;
        let end = start
            .checked_add(size)
            .ok_or_else(|| "升级包不是有效的 tar.gz".to_owned())?;
        if end > expanded.len() {
            return Err("升级包不是有效的 tar.gz".to_owned());
        }
        let full_name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let base = full_name.rsplit('/').next().unwrap_or("");
        if (kind == 0 || kind == b'0') && base == "gately" {
            return Ok(expanded[start..end].to_vec());
        }
        cursor = end + ((512 - size % 512) % 512);
    }
    Err("升级包中没有 gately 可执行文件".to_owned())
}

fn decode_minisig_base64(line: &str) -> Option<Vec<u8>> {
    let raw = line.trim().trim_end_matches('=');
    base64url_decode(&raw.replace('+', "-").replace('/', "_"))
}

fn real_upgrade_verify(checksums: &[u8], signature: &[u8]) -> Result<String, String> {
    let text = String::from_utf8_lossy(signature).replace("\r\n", "\n");
    let lines: Vec<&str> = text.split('\n').collect();
    if lines.len() < 4
        || !lines[0].starts_with("untrusted comment: ")
        || !lines[2].starts_with("trusted comment: ")
    {
        return Err("签名文件格式无效".to_owned());
    }
    if lines[4..].iter().any(|line| !line.trim().is_empty()) {
        return Err("签名文件格式无效：多余的内容".to_owned());
    }
    let raw = decode_minisig_base64(lines[1]).ok_or_else(|| "签名行无法解析".to_owned())?;
    if raw.len() < 10 || &raw[..2] != b"ED" {
        return Err("签名不是预哈希（ED）格式，发布签名只使用该格式".to_owned());
    }
    let id = u64::from_le_bytes(
        raw[2..10]
            .try_into()
            .map_err(|_| "签名文件格式无效".to_owned())?,
    );
    let dir = std::env::temp_dir().join(format!(
        "gately-verify-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).map_err(|error| format!("无法写入临时文件: {error}"))?;
    let sums_path = dir.join("checksums.txt");
    let sig_path = dir.join(UPGRADE_SIGNATURE_FILE);
    let result = (|| -> Result<(), String> {
        fs::write(&sums_path, checksums).map_err(|error| format!("无法写入临时文件: {error}"))?;
        fs::write(&sig_path, signature).map_err(|error| format!("无法写入临时文件: {error}"))?;
        let program = if cfg!(windows) {
            "minisign.exe"
        } else {
            "minisign"
        };
        let output = Command::new(program)
            .args(["-q", "-V", "-P", UPGRADE_PUBLIC_KEY, "-x"])
            .arg(&sig_path)
            .arg(&sums_path)
            .output()
            .map_err(|error| format!("无法执行 minisign: {error}"))?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(format!(
            "签名无效: {}",
            if stderr.is_empty() {
                "minisign 验证失败"
            } else {
                &stderr
            }
        ))
    })();
    let _ = fs::remove_dir_all(&dir);
    result.map(|()| format!("{id:016X}"))
}

fn real_upgrade_probe(path: &Path) -> Result<String, String> {
    let mut child = Command::new(path)
        .arg("-version")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| {
            format!("新版本无法在本机运行，可能与本机架构不符或文件已损坏: {error}")
        })?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "新版本无法在本机运行，无法读取试运行输出".to_owned())?;
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(20));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("新版本无法在本机运行，试运行超时".to_owned());
            }
            Err(error) => {
                return Err(format!(
                    "新版本无法在本机运行，可能与本机架构不符或文件已损坏: {error}"
                ));
            }
        }
    };
    let mut output = Vec::new();
    let _ = stdout.read_to_end(&mut output);
    if !status.success() {
        return Err("新版本无法在本机运行，可能与本机架构不符或文件已损坏".to_owned());
    }
    let parsed: Value = serde_json::from_slice(&output)
        .map_err(|_| "无法读取新版本的版本号，可能不是 Gately 程序".to_owned())?;
    let version = parsed
        .get("version")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "无法读取新版本的版本号，可能不是 Gately 程序".to_owned())?;
    Ok(version.to_owned())
}

fn real_upgrade_package_install(manager: &str, data: &[u8]) -> Result<(), String> {
    let extension = match manager {
        "apk" => "apk",
        "dpkg" => "deb",
        _ => "ipk",
    };
    let path = std::env::temp_dir().join(format!(
        "gately-upgrade-{}-{}.{extension}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let write = fs::write(&path, data);
    let write = match write {
        Ok(()) => Ok(()),
        Err(error) if error.raw_os_error() == Some(28) => Err(format!(
            "临时目录空间不足，升级需要约 {} MB 可用空间",
            (data.len() >> 20) + 1
        )),
        Err(error) => Err(format!("写入安装包失败: {error}")),
    };
    if let Err(error) = write {
        let _ = fs::remove_file(&path);
        return Err(error);
    }
    let mut command = Command::new(manager);
    match manager {
        "apk" => {
            command.arg("add").arg("--allow-untrusted");
        }
        "dpkg" => {
            command.args(["--force-confold", "-i"]);
        }
        _ => {
            command.arg("install");
        }
    }
    let output = command
        .arg(&path)
        .env("GATELY_SELF_UPGRADE", "1")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .output();
    let _ = fs::remove_file(&path);
    let output = output.map_err(|error| format!("{manager} 安装新版本失败: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    let mut tail = output.stdout;
    tail.extend_from_slice(&output.stderr);
    if tail.len() > 600 {
        tail = tail[tail.len() - 600..].to_vec();
    }
    Err(format!(
        "{manager} 安装新版本失败: {}: {}",
        output.status,
        String::from_utf8_lossy(&tail).trim()
    ))
}

fn install_upgrade_binary(deps: &UpgradeDeps, exe: &Path, binary: &[u8]) -> Result<String, String> {
    let Some(dir) = exe.parent() else {
        return Err(format!("无法在 {} 中写入新版本", exe.display()));
    };
    let temp = dir.join(format!(
        ".gately-upgrade-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let result = (|| -> Result<String, String> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|error| format!("无法在 {} 中写入新版本: {error}", dir.display()))?;
        file.write_all(binary).map_err(|error| {
            if error.raw_os_error() == Some(28) {
                format!(
                    "{} 所在磁盘空间不足，升级需要约 {} MB 可用空间",
                    dir.display(),
                    (binary.len() >> 20) + 1
                )
            } else {
                format!("写入新版本失败: {error}")
            }
        })?;
        let _ = file.sync_all();
        drop(file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let mode = fs::metadata(exe)
                .map(|metadata| metadata.mode())
                .unwrap_or(0o755)
                | 0o111;
            fs::set_permissions(&temp, fs::Permissions::from_mode(mode))
                .map_err(|error| format!("写入新版本失败: {error}"))?;
        }
        let version = (deps.probe)(&temp)?;
        let old = PathBuf::from(format!("{}.old", exe.to_string_lossy()));
        if old.exists() {
            fs::remove_file(&old)
                .map_err(|error| format!("无法删除上次保留的旧版本 {}: {error}", old.display()))?;
        }
        if fs::hard_link(exe, &old).is_err() {
            fs::copy(exe, &old)
                .map_err(|error| format!("备份当前版本到 {} 失败: {error}", old.display()))?;
        }
        if cfg!(windows) && exe.exists() {
            fs::remove_file(exe)
                .map_err(|error| format!("替换 {} 失败: {error}", exe.display()))?;
        }
        fs::rename(&temp, exe).map_err(|error| format!("替换 {} 失败: {error}", exe.display()))?;
        Ok(version)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn upgrade_patch(runtime: &UpgradeRuntime, change: impl FnOnce(&mut UpgradeStatus)) {
    let mut state = runtime
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    change(&mut state);
}

fn upgrade_set_cancel(runtime: &UpgradeRuntime, value: Option<Arc<AtomicBool>>) {
    let mut state = runtime
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let mut cancel = runtime
        .cancel
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    *cancel = value;
    let _ = &mut state;
}

fn trigger_restart_later(restart: Option<RestartHook>) {
    let Some(restart) = restart else {
        return;
    };
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(500));
        restart();
    });
}

fn upgrade_verify_release(
    runtime: &UpgradeRuntime,
    release: &UpgradeRelease,
    sums: &[u8],
) -> Result<(), String> {
    let Some(asset) = upgrade_asset(release, UPGRADE_SIGNATURE_FILE) else {
        if release_requires_signature(&release.tag_name) {
            return Err(format!(
                "版本 {} 缺少发布签名（{}），已拒绝升级；如确需安装请从发布页下载后用上传升级包方式升级",
                release.tag_name, UPGRADE_SIGNATURE_FILE
            ));
        }
        upgrade_patch(runtime, |state| state.unsigned = true);
        runtime.logs.push(
            "warn",
            "system",
            format!(
                "版本 {} 没有发布签名（{}），只核对 SHA-256 后继续升级",
                release.tag_name, UPGRADE_SIGNATURE_FILE
            ),
        );
        return Ok(());
    };
    let signature = download_upgrade_asset(
        &runtime.deps,
        &runtime.proxy,
        &asset.browser_download_url,
        64 << 10,
    )?;
    let id = (runtime.deps.verify)(sums, &signature)
        .map_err(|error| format!("checksums.txt 的签名验证失败，已拒绝升级: {error}"))?;
    runtime.logs.push(
        "info",
        "system",
        format!("已验证版本 {} 的发布签名（密钥 {id}）", release.tag_name),
    );
    Ok(())
}

fn upgrade_download_and_install(
    runtime: &UpgradeRuntime,
    cancel: &AtomicBool,
) -> Result<String, String> {
    let release = fetch_upgrade_release(&runtime.deps, &runtime.proxy)?;
    if cancel.load(std::sync::atomic::Ordering::SeqCst) {
        return Err("已取消".to_owned());
    }
    if !upgrade_version_newer(&release.tag_name, &runtime.current) {
        return Err(format!("当前版本 {} 已是最新，无需升级", runtime.current));
    }
    let name = upgrade_asset_name(&release.tag_name, &runtime.support);
    let (Some(package), Some(checksums)) = (
        upgrade_asset(&release, &name),
        upgrade_asset(&release, "checksums.txt"),
    ) else {
        return Err(format!(
            "版本 {} 中缺少 {name} 或 checksums.txt",
            release.tag_name
        ));
    };
    let sums = download_upgrade_asset(
        &runtime.deps,
        &runtime.proxy,
        &checksums.browser_download_url,
        1 << 20,
    )?;
    upgrade_verify_release(runtime, &release, &sums)?;
    let expected = checksum_for(&sums, &name)
        .ok_or_else(|| format!("checksums.txt 中没有 {name} 的校验值"))?;
    upgrade_patch(runtime, |state| {
        state.state = "downloading".to_owned();
        state.to = release.tag_name.clone();
        state.total = package.size.max(0) as u64;
    });
    let data = download_upgrade_asset(
        &runtime.deps,
        &runtime.proxy,
        &package.browser_download_url,
        UPGRADE_ARCHIVE_LIMIT,
    )?;
    upgrade_patch(runtime, |state| state.downloaded = data.len() as u64);
    if cancel.load(std::sync::atomic::Ordering::SeqCst) {
        return Err("已取消".to_owned());
    }
    upgrade_patch(runtime, |state| state.state = "verifying".to_owned());
    if sha256_hex(&data) != expected {
        return Err(format!(
            "{name} 的 SHA-256 校验失败，下载内容可能被篡改或不完整"
        ));
    }
    let binary = if runtime.support.package.is_empty() {
        extract_upgrade_binary(&data)?
    } else {
        Vec::new()
    };
    upgrade_patch(runtime, |state| state.state = "installing".to_owned());
    if !runtime.support.package.is_empty() {
        (runtime.deps.install_package)(&runtime.support.package, &data)?;
        return Ok(release.tag_name);
    }
    let exe = PathBuf::from(&runtime.support.executable);
    install_upgrade_binary(&runtime.deps, &exe, &binary)
}

fn run_upgrade(runtime: UpgradeRuntime, cancel: Arc<AtomicBool>) {
    let result = upgrade_download_and_install(&runtime, &cancel);
    let was_canceled = cancel.load(std::sync::atomic::Ordering::SeqCst);
    match result {
        Ok(to) => {
            upgrade_set_cancel(&runtime, None);
            upgrade_patch(&runtime, |state| {
                state.state = "restarting".to_owned();
                state.to = to.clone();
            });
            if runtime.support.package.is_empty() {
                runtime.logs.push(
                    "warn",
                    "system",
                    format!(
                        "已升级 {} → {to}，旧版本保留为 {}.old，正在重启",
                        runtime.current, runtime.support.executable
                    ),
                );
            } else {
                runtime.logs.push(
                    "warn",
                    "system",
                    format!(
                        "已通过 {} 升级 {} → {to}，正在重启",
                        runtime.support.package, runtime.current
                    ),
                );
            }
            trigger_restart_later(runtime.restart.clone());
        }
        Err(error) => {
            upgrade_set_cancel(&runtime, None);
            upgrade_patch(&runtime, |state| {
                if was_canceled {
                    state.state = "canceled".to_owned();
                    state.error.clear();
                } else {
                    state.state = "failed".to_owned();
                    state.error = error.clone();
                }
            });
            runtime
                .upgrading
                .store(false, std::sync::atomic::Ordering::SeqCst);
            if was_canceled {
                runtime.logs.push("info", "system", "已取消在线升级");
            } else {
                runtime
                    .logs
                    .push("warn", "system", format!("在线升级失败: {error}"));
            }
        }
    }
}

fn parse_upgrade_multipart(body: &[u8], boundary: &str) -> Result<Vec<u8>, String> {
    let delimiter = format!("--{boundary}").into_bytes();
    let mut cursor = 0;
    let mut file = None;
    let mut file_count = 0usize;
    while let Some(found) = find_bytes(&body[cursor..], &delimiter) {
        let mut start = cursor + found + delimiter.len();
        if body.get(start..start + 2) == Some(b"--") {
            break;
        }
        if body.get(start..start + 2) == Some(b"\r\n") {
            start += 2;
        } else if body.get(start..start + 1) == Some(b"\n") {
            start += 1;
        }
        let next = find_bytes(&body[start..], &delimiter)
            .map(|offset| start + offset)
            .unwrap_or(body.len());
        let mut end = next;
        if end >= 2 && &body[end - 2..end] == b"\r\n" {
            end -= 2;
        } else if end >= 1 && &body[end - 1..end] == b"\n" {
            end -= 1;
        }
        let part = &body[start..end];
        let (header_end, separator_len) = find_bytes(part, b"\r\n\r\n")
            .map(|offset| (offset, 4))
            .or_else(|| find_bytes(part, b"\n\n").map(|offset| (offset, 2)))
            .ok_or_else(|| "读取上传文件失败: multipart 片段格式错误".to_owned())?;
        let headers = String::from_utf8_lossy(&part[..header_end]);
        let content = &part[header_end + separator_len..];
        let disposition = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-disposition")
                    .then_some(value.trim())
            })
            .unwrap_or("");
        if disposition_param(disposition, "name").as_deref() == Some("file") {
            file_count += 1;
            if content.len() > UPGRADE_ARCHIVE_LIMIT {
                return Err(format!("升级包超过 {} MB", UPGRADE_ARCHIVE_LIMIT >> 20));
            }
            file = Some(content.to_vec());
        }
        cursor = next;
        if cursor >= body.len() {
            break;
        }
    }
    if file_count != 1 {
        return Err("请上传一个升级包".to_owned());
    }
    file.ok_or_else(|| "请上传一个升级包".to_owned())
}

impl AppHandler {
    fn upgrade_state_snapshot(&self) -> UpgradeStatus {
        self.upgrade_state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn set_upgrade_state(&self, change: impl FnOnce(&mut UpgradeStatus)) {
        let mut state = self
            .upgrade_state
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        change(&mut state);
    }

    fn upgrade_write_guard(&self) -> Option<Response> {
        #[cfg(test)]
        if *self
            .upgrade_allow_default_password
            .lock()
            .unwrap_or_else(|error| error.into_inner())
        {
            return None;
        }
        let issue = self.account_snapshot().password_issue;
        if issue == "default" {
            return Some(json_error(403, "当前仍在使用默认密码，请先修改管理员密码"));
        }
        if !issue.is_empty() {
            return Some(json_error(403, "当前密码强度不足，请先修改管理员密码"));
        }
        None
    }

    fn begin_upgrade(&self, app: &App, online: bool) -> Result<UpgradeSupport, Response> {
        let support = app.upgrade_support();
        if !support.supported {
            return Err(json_error(409, upgrade_reason_text(&support.reason)));
        }
        if online && support.custom {
            return Err(json_error(409, upgrade_reason_text("custom")));
        }
        if !online && !support.package.is_empty() {
            return Err(json_error(409, upgrade_reason_text("package")));
        }
        if self
            .upgrading
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_err()
        {
            return Err(json_error(409, "正在升级中，请稍候"));
        }
        Ok(support)
    }

    fn upgrade_runtime(&self, app: &App, support: UpgradeSupport) -> UpgradeRuntime {
        let deps = self
            .upgrade_deps
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        UpgradeRuntime {
            state: Arc::clone(&self.upgrade_state),
            cancel: Arc::clone(&self.upgrade_cancel),
            upgrading: Arc::clone(&self.upgrading),
            deps,
            proxy: app.settings().update_proxy.clone(),
            logs: Arc::clone(&app.logs),
            restart: self.restart.clone(),
            support,
            current: current_upgrade_version(),
        }
    }

    /// `POST /api/system/upgrade`：立即返回 checking 快照，后台执行在线升级。
    fn handle_upgrade(&self, app: &App) -> Response {
        if let Some(response) = self.upgrade_write_guard() {
            return response;
        }
        let support = match self.begin_upgrade(app, true) {
            Ok(support) => support,
            Err(response) => return response,
        };
        let deps = self
            .upgrade_deps
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let runtime = self.upgrade_runtime(app, support);
        let cancel = Arc::new(AtomicBool::new(false));
        upgrade_set_cancel(&runtime, Some(Arc::clone(&cancel)));
        let started = update_format_rfc3339((deps.now)());
        self.set_upgrade_state(|state| {
            *state = UpgradeStatus {
                state: "checking".to_owned(),
                from: current_upgrade_version(),
                started_at: started,
                ..UpgradeStatus::default()
            };
        });
        let snapshot = self.upgrade_state_snapshot();
        thread::spawn(move || run_upgrade(runtime, cancel));
        Response::json(
            202,
            serde_json::to_string(&snapshot).expect("UpgradeStatus 序列化不会失败"),
        )
    }

    /// `GET /api/system/upgrade/status`：返回在线升级进度快照。
    fn handle_upgrade_status(&self) -> Response {
        let state = self.upgrade_state_snapshot();
        json_response(serde_json::to_value(state).expect("UpgradeStatus 序列化不会失败"))
    }

    /// `POST /api/system/upgrade/cancel`：只允许在替换可执行文件之前取消。
    fn handle_upgrade_cancel(&self) -> Response {
        let (state, cancel) = {
            let state = self.upgrade_state_snapshot();
            let cancel = self
                .upgrade_cancel
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            (state.state, cancel)
        };
        match state.as_str() {
            "checking" | "downloading" | "verifying" => {
                if let Some(cancel) = cancel {
                    cancel.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                json_response(json!({"ok": true}))
            }
            "installing" | "restarting" => json_error(409, "正在安装新版本，无法取消"),
            _ => json_error(409, "当前没有进行中的在线升级"),
        }
    }

    /// `POST /api/system/upgrade/upload`：上传发布包或裸二进制，允许回退版本。
    fn handle_upgrade_upload(&self, app: &App, request: &Request) -> Response {
        if let Some(response) = self.upgrade_write_guard() {
            return response;
        }
        let support = match self.begin_upgrade(app, false) {
            Ok(support) => support,
            Err(response) => return response,
        };
        let done = (|| -> Result<Response, Response> {
            if request.body.len() > UPGRADE_BODY_LIMIT {
                return Err(json_error(
                    400,
                    &format!("升级包超过 {} MB", UPGRADE_ARCHIVE_LIMIT >> 20),
                ));
            }
            let content_type = request.header("content-type").unwrap_or("").to_owned();
            let boundary = multipart_boundary(&content_type)
                .ok_or_else(|| json_error(400, "读取上传文件失败: 缺少 multipart 边界"))?;
            let archive = parse_upgrade_multipart(&request.body, &boundary)
                .map_err(|error| json_error(400, &error))?;
            let binary =
                extract_upgrade_binary(&archive).map_err(|error| json_error(400, &error))?;
            let deps = self
                .upgrade_deps
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone();
            let exe = PathBuf::from(&support.executable);
            let to = install_upgrade_binary(&deps, &exe, &binary)
                .map_err(|error| json_error(400, &error))?;
            app.logs.push(
                "warn",
                "system",
                format!(
                    "已升级 {} → {}，旧版本保留为 {}.old，正在重启",
                    current_upgrade_version(),
                    to,
                    exe.display()
                ),
            );
            let response = json_response(json!({
                "from": current_upgrade_version(),
                "to": to,
                "executable": support.executable,
                "previous": format!("{}.old", support.executable),
            }));
            Ok(response)
        })();
        match done {
            Ok(response) => {
                self.schedule_restart();
                response
            }
            Err(response) => {
                self.upgrading
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                response
            }
        }
    }
}

// ---------- 系统备份、诊断与恢复（批 D） ----------

const BACKUP_MAGIC: &[u8] = b"GATELYBK1";
const BACKUP_SALT_LEN: usize = 16;
const BACKUP_NONCE_LEN: usize = 12;
const MAX_UPLOAD_BODY: usize = 64 * 1024 * 1024;
const MAX_UPLOAD_FILE: usize = 32 * 1024 * 1024;
const MAX_RESTORE_TOTAL: usize = 128 * 1024 * 1024;
const MAX_RESTORE_FILES: usize = 256;

const DIAG_README: &str = "Gately diagnostics bundle / Gately 诊断包\n\
=========================================\n\
All files are plain text or JSON. Review them before attaching them to an issue.\n\
所有文件均为纯文本或 JSON，提交 issue 前请先检查。\n\
- summary.json: version, OS/arch, uptime and redacted config directory.\n\
- modules.json: module ids, titles and enabled state.\n\
- config/*.json: recursively redacted configuration structure.\n\
- logs/*.log: recent redacted logs (unless ?logs=0 was requested).\n\
Passwords, tokens, secrets, raw IPs, e-mails, Bearer/Cookie values and local paths are removed.\n\
密码、令牌、密钥、原始 IP、邮箱、Bearer/Cookie 值与本地路径均会被移除。\n";

const DIAG_SECRET_WORDS: &str = "password|passwd|pwd|passphrase|secret|token|api[-_]?key|access[-_]?key|auth[-_]?key|private[-_]?key|authorization|cookie|credential|signature|salt|hash|otp|totp|auth|code|key";
const DIAG_VERBATIM_KEYS: &[&str] = &[
    "id",
    "title",
    "type",
    "mode",
    "protocol",
    "protocols",
    "proto",
    "network",
    "provider",
    "kind",
    "family",
    "level",
    "minLevel",
    "tlsMode",
    "minTls",
    "lbPolicy",
    "authType",
    "keyType",
    "method",
    "format",
    "countryMode",
    "proxyMode",
    "ipMode",
    "channel",
    "role",
    "state",
    "status",
    "backendState",
    "language",
    "timeZone",
    "schedule",
    "repeat",
    "version",
    "os",
    "arch",
    "scope",
    "scopes",
    "tool",
    "healthStatus",
    "driver",
    "contentType",
    "acme",
    "restart",
    "tlsVersion",
    "shell",
];
const DIAG_TIME_KEYS: &[&str] = &[
    "createdAt",
    "updatedAt",
    "lastRun",
    "nextRun",
    "lastCheck",
    "lastSync",
    "lastAttempt",
    "nextRetry",
    "notBefore",
    "notAfter",
    "expiresAt",
    "lastUsedAt",
    "lastSeen",
    "lastAction",
    "lastActive",
    "started",
    "finished",
    "startedAt",
    "modTime",
    "time",
    "sampledAt",
];
const DIAG_ADDR_KEYS: &[&str] = &[
    "listen",
    "httpsListen",
    "listenAddress",
    "listenIp",
    "bind",
    "bindAddr",
    "localAddr",
    "localIp",
    "target",
    "targets",
    "targetAddresses",
    "to",
    "from",
    "dest",
    "destination",
    "upstreams",
    "addr",
    "addrs",
    "serverAddr",
    "server",
    "publicAddr",
    "stunServer",
    "stunServers",
    "keepAliveServers",
    "checkAddr",
    "upnpGateway",
    "natpmpGateway",
    "dashboardAddr",
    "broadcastIps",
    "ip",
    "ips",
    "ipv4",
    "ipv6",
    "lastUsedIP",
    "ipList",
    "resolvers",
    "dnsServers",
    "dns",
    "curAddr",
    "trustedProxies",
    "realIPFrom",
    "host",
    "hostIp",
    "upnpLocalHost",
    "upnpControlUrl",
    "publicHost",
    "socks5",
    "proxy",
    "configDir",
];
const DIAG_TEXT_KEYS: &[&str] = &[
    "error",
    "lastError",
    "ipError",
    "message",
    "reason",
    "lastExit",
    "warnings",
    "errors",
    "summary",
];

impl AppHandler {
    /// `GET /api/system/backup`：把配置目录顶层 JSON 原样打包下载。
    fn handle_backup(&self, app: &App) -> Response {
        let now = unix_now();
        let files = match collect_top_level_json(app.config_dir()) {
            Ok(files) => files,
            Err(error) => return json_error(500, &error),
        };
        let zip = match zip_build(files) {
            Ok(zip) => zip,
            Err(error) => return json_error(500, &error),
        };
        let label = backup_label();
        let stamp = format_stamp(now, false);
        let filename = if label.is_empty() {
            format!("gately-backup-{stamp}.zip")
        } else {
            format!("gately-backup-{label}-{stamp}.zip")
        };
        let mut response = Response::new(200, zip);
        response.headers.extend([
            ("content-type".to_owned(), "application/zip".to_owned()),
            (
                "content-disposition".to_owned(),
                format!("attachment; filename=\"{filename}\""),
            ),
            ("cache-control".to_owned(), "no-store".to_owned()),
        ]);
        app.logs()
            .push("info", "system", "已导出配置备份".to_owned());
        response
    }

    /// `GET /api/system/diagnostics`：预览脱敏后的文件列表，或下载脱敏诊断包。
    fn handle_diagnostics(&self, app: &App, request: &Request) -> Response {
        let include_logs = query_param(&request.query, "logs").as_deref() != Some("0");
        let preview = query_param(&request.query, "preview").as_deref() == Some("1");
        let files = match build_diagnostics(app, include_logs) {
            Ok(files) => files,
            Err(error) => return json_error(500, &format!("生成诊断包失败: {error}")),
        };
        if preview {
            let items: Vec<Value> = files
                .iter()
                .map(|(name, data)| {
                    json!({
                        "name": name,
                        "size": data.len(),
                        "content": String::from_utf8_lossy(data),
                    })
                })
                .collect();
            return json_response(json!({ "files": items }));
        }
        let zip = match zip_build(files) {
            Ok(zip) => zip,
            Err(error) => return json_error(500, &format!("生成诊断包失败: {error}")),
        };
        let filename = format!("gately-diagnostics-{}.zip", format_stamp(unix_now(), true));
        let mut response = Response::new(200, zip);
        response.headers.extend([
            ("content-type".to_owned(), "application/zip".to_owned()),
            (
                "content-disposition".to_owned(),
                format!("attachment; filename=\"{filename}\""),
            ),
            ("cache-control".to_owned(), "no-store".to_owned()),
        ]);
        app.logs().push("info", "system", "已导出诊断包".to_owned());
        response
    }

    /// `POST /api/system/restore`：解析 multipart 备份、限流校验后逐文件写回配置。
    ///
    /// 加密备份按 Go 版的 scrypt/AES-GCM 解密后交给明文恢复路径；口令缺失返回 422，
    /// 口令错误或文件损坏返回 400。`storagePassword` 字段仅作解析，不重建加密挂载口令的本地密钥。
    fn handle_restore(&self, app: &App, request: &Request) -> Response {
        if request.body.len() > MAX_UPLOAD_BODY {
            return json_error(400, "请求体过大");
        }
        let content_type = request.header("content-type").unwrap_or("");
        let boundary = match multipart_boundary(content_type) {
            Some(boundary) => boundary,
            None => return json_error(400, "需要 multipart/form-data 请求"),
        };
        let form = match parse_multipart(&request.body, &boundary) {
            Ok(form) => form,
            Err(error) => return json_error(400, &error),
        };
        let mut restored = match parse_backup_zip(&form.file, &form.password) {
            Ok(files) => files,
            Err((status, error)) => return json_error(status, &error),
        };
        if form.keep_account {
            restored.remove("account.json");
            restored.remove("tokens.json");
            restored.remove("apitoken.json");
            if let Some(settings) = restored.get_mut("gately.json") {
                let current = fs::read(app.config_dir().join("gately.json")).unwrap_or_default();
                let current: Value = serde_json::from_slice(&current).unwrap_or(Value::Null);
                if let Err(error) = preserve_admin_settings(settings, &current) {
                    return json_error(400, &error);
                }
            }
            if restored.is_empty() {
                return json_error(400, "备份中没有可恢复的配置文件，不像是 Gately 的配置备份");
            }
        } else if !restored.contains_key("account.json") {
            return json_error(400, "备份中缺少 account.json，不像是 Gately 的配置备份");
        }
        if let Some(account) = restored.get_mut("account.json") {
            match rotate_session_secret(account) {
                Ok(()) => {}
                Err(error) => return json_error(400, &error),
            }
        }
        let previous = match backup_current_config(app.config_dir()) {
            Ok(path) => path,
            Err(error) => return json_error(500, &error),
        };
        let store = match Store::open(app.config_dir()) {
            Ok(store) => store,
            Err(error) => return json_error(500, &error.0),
        };
        for (name, value) in &restored {
            let stem = &name[..name.len() - ".json".len()];
            let bytes = match serde_json::to_vec_pretty(value) {
                Ok(bytes) => bytes,
                Err(error) => return json_error(500, &error.to_string()),
            };
            if let Err(error) = store.save_raw(stem, &bytes) {
                return json_error(500, &format!("写入 {name} 失败: {}", error.0));
            }
        }
        let response = json_response(json!({
            "restored": restored.len(),
            "previous": previous.to_string_lossy(),
        }));
        app.logs().push(
            "warn",
            "system",
            format!(
                "已从备份恢复 {} 个配置文件，原配置保存在 {}",
                restored.len(),
                previous.to_string_lossy()
            ),
        );
        self.schedule_restart();
        response
    }
}

#[derive(Clone)]
struct ZipEntry {
    name: String,
    method: u16,
    crc: u32,
    compressed_size: usize,
    uncompressed_size: usize,
    local_offset: usize,
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or_else(|| "ZIP 数据不完整".to_owned())?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| "ZIP 数据不完整".to_owned())?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// 用 std 手写 ZIP 容器，数据区固定使用 deflate（method 8）。
fn zip_build(files: Vec<(String, Vec<u8>)>) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    let count = files.len() as u16;
    let (time, date) = zip_dos_datetime(unix_now());
    for (name, data) in files {
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > u16::MAX as usize {
            return Err("ZIP 文件名无效".to_owned());
        }
        if data.len() > u32::MAX as usize {
            return Err("ZIP 文件过大".to_owned());
        }
        let crc = crc32(&data);
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder
            .write_all(&data)
            .map_err(|error| format!("压缩 {name} 失败: {error}"))?;
        let compressed = encoder
            .finish()
            .map_err(|error| format!("压缩 {name} 失败: {error}"))?;
        if compressed.len() > u32::MAX as usize {
            return Err("ZIP 文件过大".to_owned());
        }
        let offset = u32::try_from(out.len()).map_err(|_| "ZIP 文件过大".to_owned())?;

        push_u32(&mut out, 0x0403_4b50);
        push_u16(&mut out, 20);
        push_u16(&mut out, 0);
        push_u16(&mut out, 8);
        push_u16(&mut out, time);
        push_u16(&mut out, date);
        push_u32(&mut out, crc);
        push_u32(&mut out, compressed.len() as u32);
        push_u32(&mut out, data.len() as u32);
        push_u16(&mut out, name_bytes.len() as u16);
        push_u16(&mut out, 0);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&compressed);

        push_u32(&mut central, 0x0201_4b50);
        push_u16(&mut central, 20);
        push_u16(&mut central, 20);
        push_u16(&mut central, 0);
        push_u16(&mut central, 8);
        push_u16(&mut central, time);
        push_u16(&mut central, date);
        push_u32(&mut central, crc);
        push_u32(&mut central, compressed.len() as u32);
        push_u32(&mut central, data.len() as u32);
        push_u16(&mut central, name_bytes.len() as u16);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, 0);
        push_u32(&mut central, offset);
        central.extend_from_slice(name_bytes);
    }
    let central_offset = u32::try_from(out.len()).map_err(|_| "ZIP 文件过大".to_owned())?;
    out.extend_from_slice(&central);
    push_u32(&mut out, 0x0605_4b50);
    push_u16(&mut out, 0);
    push_u16(&mut out, 0);
    push_u16(&mut out, count); // 调用方数量远小于 u16::MAX
    push_u16(&mut out, count);
    push_u32(&mut out, central.len() as u32);
    push_u32(&mut out, central_offset);
    push_u16(&mut out, 0);
    Ok(out)
}

/// 从 EOCD 与 central directory 解析 ZIP；不依赖本地头中的大小，兼容 Go 写的数据描述符。
fn zip_read_entries(data: &[u8]) -> Result<Vec<ZipEntry>, String> {
    if data.len() < 22 {
        return Err("不是有效的 zip 文件".to_owned());
    }
    let scan_start = data.len().saturating_sub(22 + 65_535);
    let mut eocd = None;
    for offset in (scan_start..=data.len() - 22).rev() {
        if data[offset..offset + 4] == [0x50, 0x4b, 0x05, 0x06] {
            eocd = Some(offset);
            break;
        }
    }
    let eocd = eocd.ok_or_else(|| "不是有效的 zip 文件".to_owned())?;
    let total = read_u16(data, eocd + 10)? as usize;
    let central_size = read_u32(data, eocd + 12)? as usize;
    let mut cursor = read_u32(data, eocd + 16)? as usize;
    let central_end = cursor
        .checked_add(central_size)
        .ok_or_else(|| "ZIP central directory 无效".to_owned())?;
    if central_end > eocd || total > MAX_RESTORE_FILES {
        return Err("ZIP central directory 无效".to_owned());
    }
    let mut entries = Vec::with_capacity(total);
    for _ in 0..total {
        if read_u32(data, cursor)? != 0x0201_4b50 {
            return Err("ZIP central directory 无效".to_owned());
        }
        let flags = read_u16(data, cursor + 8)?;
        if flags & 1 != 0 {
            return Err("不支持加密的 ZIP 条目".to_owned());
        }
        let method = read_u16(data, cursor + 10)?;
        let crc = read_u32(data, cursor + 16)?;
        let compressed_size = read_u32(data, cursor + 20)? as usize;
        let uncompressed_size = read_u32(data, cursor + 24)? as usize;
        let name_len = read_u16(data, cursor + 28)? as usize;
        let extra_len = read_u16(data, cursor + 30)? as usize;
        let comment_len = read_u16(data, cursor + 32)? as usize;
        let local_offset = read_u32(data, cursor + 42)? as usize;
        let name_start = cursor + 46;
        let name_bytes = data
            .get(name_start..name_start + name_len)
            .ok_or_else(|| "ZIP 文件名不完整".to_owned())?;
        let name = String::from_utf8(name_bytes.to_vec())
            .map_err(|_| "ZIP 文件名不是 UTF-8".to_owned())?;
        cursor = name_start
            .checked_add(name_len + extra_len + comment_len)
            .ok_or_else(|| "ZIP central directory 无效".to_owned())?;
        entries.push(ZipEntry {
            name,
            method,
            crc,
            compressed_size,
            uncompressed_size,
            local_offset,
        });
    }
    Ok(entries)
}

fn zip_entry_bytes<'a>(data: &'a [u8], entry: &ZipEntry) -> Result<&'a [u8], String> {
    if read_u32(data, entry.local_offset)? != 0x0403_4b50 {
        return Err("ZIP 本地文件头无效".to_owned());
    }
    let name_len = read_u16(data, entry.local_offset + 26)? as usize;
    let extra_len = read_u16(data, entry.local_offset + 28)? as usize;
    let start = entry
        .local_offset
        .checked_add(30 + name_len + extra_len)
        .ok_or_else(|| "ZIP 本地文件头无效".to_owned())?;
    let end = start
        .checked_add(entry.compressed_size)
        .ok_or_else(|| "ZIP 数据不完整".to_owned())?;
    data.get(start..end)
        .ok_or_else(|| "ZIP 数据不完整".to_owned())
}

fn zip_extract_entry(data: &[u8], entry: &ZipEntry) -> Result<Vec<u8>, String> {
    let compressed = zip_entry_bytes(data, entry)?;
    let mut out = Vec::with_capacity(entry.uncompressed_size.min(MAX_UPLOAD_FILE));
    match entry.method {
        0 => out.extend_from_slice(compressed),
        8 => {
            let mut decoder = flate2::read::DeflateDecoder::new(compressed);
            decoder
                .read_to_end(&mut out)
                .map_err(|error| format!("解压 {} 失败: {error}", entry.name))?;
        }
        _ => return Err(format!("不支持的 ZIP 压缩方式: {}", entry.method)),
    }
    if out.len() != entry.uncompressed_size || crc32(&out) != entry.crc {
        return Err(format!("{} 校验失败", entry.name));
    }
    Ok(out)
}

#[cfg(test)]
fn zip_contents(data: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    for entry in zip_read_entries(data)? {
        let bytes = zip_extract_entry(data, &entry)?;
        out.push((entry.name, bytes));
    }
    Ok(out)
}

fn zip_dos_datetime(secs: i64) -> (u16, u16) {
    let (year, month, day, hour, minute, second) = unix_calendar_parts(secs);
    let year = year.clamp(1980, 2107) as u16;
    let time = ((hour as u16) << 11) | ((minute as u16) << 5) | (second as u16 / 2);
    let date = ((year - 1980) << 9) | ((month as u16) << 5) | day as u16;
    (time, date)
}

fn unix_calendar_parts(secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let seconds = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    if month <= 2 {
        year += 1;
    }
    (
        year as i32,
        month as u32,
        day as u32,
        (seconds / 3600) as u32,
        ((seconds % 3600) / 60) as u32,
        (seconds % 60) as u32,
    )
}

#[cfg(unix)]
fn local_calendar_parts(secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    unsafe {
        let raw = secs as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&raw as *const libc::time_t, &mut tm).is_null() {
            return unix_calendar_parts(secs);
        }
        (
            tm.tm_year + 1900,
            tm.tm_mon as u32 + 1,
            tm.tm_mday as u32,
            tm.tm_hour as u32,
            tm.tm_min as u32,
            tm.tm_sec as u32,
        )
    }
}

#[cfg(windows)]
fn local_calendar_parts(_secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    #[repr(C)]
    struct WinSystemTime {
        year: u16,
        month: u16,
        day_of_week: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        milliseconds: u16,
    }
    extern "system" {
        fn GetLocalTime(time: *mut WinSystemTime);
    }
    let mut time: WinSystemTime = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut time) };
    (
        time.year as i32,
        time.month as u32,
        time.day as u32,
        time.hour as u32,
        time.minute as u32,
        time.second as u32,
    )
}

#[cfg(not(any(unix, windows)))]
fn local_calendar_parts(secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    unix_calendar_parts(secs)
}

fn format_stamp(secs: i64, utc: bool) -> String {
    let (year, month, day, hour, minute, second) = if utc {
        unix_calendar_parts(secs)
    } else {
        local_calendar_parts(secs)
    };
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

fn format_rfc3339_utc(secs: i64) -> String {
    let (year, month, day, hour, minute, second) = unix_calendar_parts(secs);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// ---------- 网卡流量统计：对应 Go 的 internal/nettraffic 与 app/nettraffic.go ----------

/// 演示模式标志；与 gately-nettools 的 `demo_enabled()` 保持一致。
pub fn demo_enabled() -> bool {
    std::env::var_os("GATELY_DEMO").is_some()
}

const NET_TRAFFIC_MAX_DAYS: usize = 365;
const NET_TRAFFIC_DEFAULT_DAYS: usize = 90;
const NET_TRAFFIC_QUERY_DEFAULT_DAYS: usize = 30;
const NET_TRAFFIC_SAMPLE_INTERVAL: i64 = 60;
const NET_TRAFFIC_FLUSH_INTERVAL: i64 = 10 * 60;
const NET_TRAFFIC_COMPACT_INTERVAL: i64 = 24 * 60 * 60;
const NET_TRAFFIC_MAX_LINE_BYTES: usize = 1 << 20;
const NET_TRAFFIC_HOUR_SECONDS: i64 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NetTrafficCounter {
    rx: u64,
    tx: u64,
}

type NetTrafficCounters = HashMap<String, NetTrafficCounter>;
type NetTrafficBuckets = HashMap<i64, HashMap<String, [u64; 2]>>;

trait NetTrafficSource: Send + Sync {
    fn counters(&self) -> NetTrafficCounters;
}

struct SystemNetTrafficSource;

impl NetTrafficSource for SystemNetTrafficSource {
    fn counters(&self) -> NetTrafficCounters {
        #[cfg(unix)]
        {
            let content = match fs::read_to_string("/proc/net/dev") {
                Ok(content) => content,
                Err(_) => return HashMap::new(),
            };
            content
                .lines()
                .filter_map(parse_proc_net_dev_line)
                .collect()
        }
        #[cfg(not(unix))]
        {
            // Windows 没有不依赖第三方库的累计网卡计数器接口，按 Go 的 sysstat 空结果处理。
            HashMap::new()
        }
    }
}

/// 解析 `/proc/net/dev` 的一行：接收字节是第 1 个字段，发送字节是第 9 个字段。
#[cfg(unix)]
fn parse_proc_net_dev_line(line: &str) -> Option<(String, NetTrafficCounter)> {
    let (name, rest) = line.split_once(':')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut fields = rest.split_whitespace();
    let rx = fields.next()?.parse::<u64>().ok()?;
    for _ in 0..7 {
        fields.next()?;
    }
    let tx = fields.next()?.parse::<u64>().ok()?;
    Some((name.to_owned(), NetTrafficCounter { rx, tx }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NetTrafficLocalParts {
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
}

impl NetTrafficLocalParts {
    fn from_unix(secs: i64) -> Self {
        let (year, month, day, hour, _, _) = unix_calendar_parts(secs);
        Self {
            year,
            month,
            day,
            hour,
        }
    }

    fn date_label(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

trait NetTrafficClock: Send + Sync {
    fn now(&self) -> i64;
    fn local_parts(&self, secs: i64) -> NetTrafficLocalParts;
}

struct SystemNetTrafficClock;

impl NetTrafficClock for SystemNetTrafficClock {
    fn now(&self) -> i64 {
        unix_seconds()
    }

    fn local_parts(&self, secs: i64) -> NetTrafficLocalParts {
        system_net_traffic_local_parts(secs)
    }
}

#[cfg(unix)]
fn system_net_traffic_local_parts(secs: i64) -> NetTrafficLocalParts {
    unsafe {
        let raw = secs as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&raw as *const libc::time_t, &mut tm).is_null() {
            return NetTrafficLocalParts {
                year: tm.tm_year + 1900,
                month: tm.tm_mon as u32 + 1,
                day: tm.tm_mday as u32,
                hour: tm.tm_hour as u32,
            };
        }
    }
    NetTrafficLocalParts::from_unix(secs)
}

#[cfg(windows)]
fn system_net_traffic_local_parts(secs: i64) -> NetTrafficLocalParts {
    // Windows 的 GetLocalTime 只返回当前时间；用“当前本地时间与 UTC 的差值”近似历史小时。
    let current = unix_seconds();
    let (ly, lm, ld, lh, lmin, lsec) = local_calendar_parts(current);
    let (uy, um, ud, uh, umin, usec) = unix_calendar_parts(current);
    let offset = (days_from_civil(ly as i64, lm as i64, ld as i64)
        - days_from_civil(uy as i64, um as i64, ud as i64))
        * 86_400
        + (lh as i64 - uh as i64) * 3600
        + (lmin as i64 - umin as i64) * 60
        + (lsec as i64 - usec as i64);
    NetTrafficLocalParts::from_unix(secs + offset)
}

#[cfg(not(any(unix, windows)))]
fn system_net_traffic_local_parts(secs: i64) -> NetTrafficLocalParts {
    NetTrafficLocalParts::from_unix(secs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct NetTrafficDate {
    year: i32,
    month: u32,
    day: u32,
}

impl NetTrafficDate {
    fn label(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

fn net_traffic_days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    }
}

fn parse_net_traffic_date(raw: &str) -> Option<NetTrafficDate> {
    let bytes = raw.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    if !bytes[..4]
        .iter()
        .chain(&bytes[5..7])
        .chain(&bytes[8..10])
        .all(u8::is_ascii_digit)
    {
        return None;
    }
    let digits = |start: usize, end: usize| -> u32 {
        bytes[start..end]
            .iter()
            .fold(0, |value, byte| value * 10 + (byte - b'0') as u32)
    };
    let date = NetTrafficDate {
        year: digits(0, 4) as i32,
        month: digits(5, 7),
        day: digits(8, 10),
    };
    if date.month < 1 || date.month > 12 {
        return None;
    }
    if date.day < 1 || date.day > net_traffic_days_in_month(date.year, date.month) {
        return None;
    }
    Some(date)
}

fn clamp_net_traffic_days(days: i32) -> usize {
    if days <= 0 {
        NET_TRAFFIC_DEFAULT_DAYS
    } else if days > NET_TRAFFIC_MAX_DAYS as i32 {
        NET_TRAFFIC_MAX_DAYS
    } else {
        days as usize
    }
}

/// 一年中的第几天（Go `time.Time.YearDay`），用于演示数据按日期生成稳定波动。
fn net_traffic_year_day(year: i32, month: u32, day: u32) -> i64 {
    days_from_civil(year as i64, month as i64, day as i64) - days_from_civil(year as i64, 1, 1) + 1
}

/// 演示模式的网流量合成响应，对应 Go `demo_overlay.go:60` 与 `nettraffic.go:111-151`。
/// 演示实例不启动采样器，也不暴露真实网卡计数；数值由日期种子确定性推出，同一天多次查询一致。
/// 查询校验在本函数内按 Go 的宽松语义处理：非法 date 退化为当天，非法 days 退化为 30，均不报错。
fn demo_net_traffic_response(query: &str, now: i64) -> Value {
    use std::f64::consts::PI;

    let nic = query_param(query, "nic").unwrap_or_default();
    let nic = nic.trim().to_owned();
    let local = system_net_traffic_local_parts(now);
    let today = NetTrafficDate {
        year: local.year,
        month: local.month,
        day: local.day,
    };
    let today_day = days_from_civil(today.year as i64, today.month as i64, today.day as i64);

    // wave 对应 Go 的闭包：base * (0.55 + 0.45*|sin(seed*1.7)|)。
    let wave = |seed: i64, base: f64| -> u64 {
        (base * (0.55 + 0.45 * ((seed as f64) * 1.7).sin().abs())) as u64
    };

    let mut points = Vec::new();
    let mut mode = "daily".to_owned();
    let mut date_label: Option<String> = None;

    if let Some(raw_date) = query_param(query, "date").filter(|raw| !raw.trim().is_empty()) {
        // Go 解析失败时退化为 now，不返回 400。
        let day = parse_net_traffic_date(raw_date.trim()).unwrap_or(today);
        mode = "hourly".to_owned();
        date_label = Some(day.label());
        let seed_day = net_traffic_year_day(day.year, day.month, day.day);
        for hour in 0..24i64 {
            let load = 0.35 + 0.65 * (((hour - 6) as f64 / 24.0) * 2.0 * PI * 1.1).sin().max(0.0);
            let rx = wave(seed_day * 24 + hour, 3.2e9 * load);
            points.push(json!({"label": format!("{hour:02}"), "rx": rx, "tx": rx / 5}));
        }
    } else {
        let days = query_param(query, "days")
            .and_then(|raw| raw.trim().parse::<i64>().ok())
            .filter(|days| (1..=NET_TRAFFIC_MAX_DAYS as i64).contains(days))
            .unwrap_or(NET_TRAFFIC_QUERY_DEFAULT_DAYS as i64);
        for offset in (0..days).rev() {
            let ordinal = today_day - offset;
            let (year, month, day) = civil_from_days(ordinal);
            let rx = wave(
                net_traffic_year_day(year as i32, month as u32, day as u32),
                48e9,
            );
            points.push(json!({
                "label": format!("{year:04}-{month:02}-{day:02}"),
                "rx": rx,
                "tx": rx / 4,
            }));
        }
    }

    let mut rx_total = 0u64;
    let mut tx_total = 0u64;
    for point in &points {
        rx_total = rx_total.saturating_add(point["rx"].as_u64().unwrap_or_default());
        tx_total = tx_total.saturating_add(point["tx"].as_u64().unwrap_or_default());
    }

    let mut body = json!({
        "enabled": true,
        "supported": true,
        "days": NET_TRAFFIC_DEFAULT_DAYS,
        "fileBytes": 0,
        "mode": mode,
        "points": points,
        "rx": rx_total,
        "tx": tx_total,
        "nics": [{"name": "eth0", "rx": rx_total, "tx": tx_total}],
        "since": now - 60 * 86400,
    });
    if let Some(label) = date_label {
        body["date"] = json!(label);
    }
    if !nic.is_empty() {
        body["nic"] = json!(nic);
    }
    body
}

fn net_floor_hour(secs: i64) -> i64 {
    secs - secs.rem_euclid(NET_TRAFFIC_HOUR_SECONDS)
}

fn add_net_traffic(buckets: &mut NetTrafficBuckets, hour: i64, name: &str, rx: u64, tx: u64) {
    let bucket = buckets.entry(hour).or_default();
    let value = bucket.entry(name.to_owned()).or_insert([0, 0]);
    value[0] = value[0].saturating_add(rx);
    value[1] = value[1].saturating_add(tx);
}

#[derive(Debug, Clone)]
struct NetTrafficInfo {
    days: usize,
    file_bytes: i64,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct NetTrafficPoint {
    label: String,
    rx: u64,
    tx: u64,
}

#[derive(Debug, Clone, Serialize)]
struct NetTrafficNICTotal {
    name: String,
    rx: u64,
    tx: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
struct NetTrafficResult {
    mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nic: Option<String>,
    points: Vec<NetTrafficPoint>,
    rx: u64,
    tx: u64,
    nics: Vec<NetTrafficNICTotal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    since: Option<i64>,
}

struct NetTrafficRecorder {
    path: PathBuf,
    days: usize,
    source: Arc<dyn NetTrafficSource>,
    clock: Arc<dyn NetTrafficClock>,
    prev: HashMap<String, NetTrafficCounter>,
    hours: NetTrafficBuckets,
    pending: NetTrafficBuckets,
    last_sample: Option<i64>,
    last_flush: Option<i64>,
    compacted: Option<i64>,
    file_bytes: i64,
    save_err: String,
    no_rewrite: bool,
    supported: bool,
}

impl NetTrafficRecorder {
    fn open(
        path: PathBuf,
        days: i32,
        source: Arc<dyn NetTrafficSource>,
        clock: Arc<dyn NetTrafficClock>,
    ) -> Self {
        let mut recorder = Self {
            path,
            days: clamp_net_traffic_days(days),
            source,
            clock,
            prev: HashMap::new(),
            hours: HashMap::new(),
            pending: HashMap::new(),
            last_sample: None,
            last_flush: None,
            compacted: None,
            file_bytes: 0,
            save_err: String::new(),
            no_rewrite: false,
            supported: false,
        };
        recorder.load();
        recorder
    }

    fn load(&mut self) {
        let file = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => {
                self.no_rewrite = true;
                self.fail(&error.to_string());
                return;
            }
        };
        let mut reader = BufReader::with_capacity(64 << 10, file);
        loop {
            let mut line = Vec::new();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let content_len = if line.last() == Some(&b'\n') {
                        line.len() - 1
                    } else {
                        line.len()
                    };
                    if content_len <= NET_TRAFFIC_MAX_LINE_BYTES {
                        self.load_line(&line);
                    }
                }
                Err(error) => {
                    self.no_rewrite = true;
                    self.fail(&error.to_string());
                    return;
                }
            }
        }
        let now = self.clock.now();
        self.prune(now);
        if self.no_rewrite {
            return;
        }
        if let Err(error) = self.rewrite() {
            self.fail(&error);
            return;
        }
        self.compacted = Some(now);
    }

    fn load_line(&mut self, line: &[u8]) {
        let Ok(text) = std::str::from_utf8(line) else {
            return;
        };
        let Ok(value) = serde_json::from_str::<Value>(text.trim()) else {
            return;
        };
        let Some(t) = value.get("t").and_then(Value::as_i64) else {
            return;
        };
        if t <= 0 {
            return;
        }
        let Some(n) = value.get("n").and_then(Value::as_object) else {
            return;
        };
        let hour = net_floor_hour(t);
        for (name, entry) in n {
            let Some(values) = entry.as_array() else {
                continue;
            };
            if values.len() < 2 {
                continue;
            }
            let (Some(rx), Some(tx)) = (values[0].as_u64(), values[1].as_u64()) else {
                continue;
            };
            add_net_traffic(&mut self.hours, hour, name, rx, tx);
        }
    }

    fn supported(&self) -> bool {
        self.supported
    }

    fn info(&self) -> NetTrafficInfo {
        NetTrafficInfo {
            days: self.days,
            file_bytes: self.file_bytes,
            error: if self.save_err.is_empty() {
                None
            } else {
                Some(self.save_err.clone())
            },
        }
    }

    /// GET 时按需采样：距上次采样不足 60 秒直接跳过；关闭统计时只清基准。
    fn maybe_sample(&mut self, enabled: bool, retention_days: i32) {
        self.days = clamp_net_traffic_days(retention_days);
        let now = self.clock.now();
        if !enabled {
            self.prev.clear();
            self.last_sample = Some(now);
            return;
        }
        if let Some(last) = self.last_sample {
            if now < last.saturating_add(NET_TRAFFIC_SAMPLE_INTERVAL) {
                return;
            }
        }
        let counters = self.source.counters();
        self.supported = !counters.is_empty();
        self.last_sample = Some(now);
        self.sample(now, counters);
    }

    /// 首次出现的网卡只建立基准；回退按新值整体计入；零增量跳过；消失后重现按首次出现处理。
    fn sample(&mut self, now: i64, counters: NetTrafficCounters) {
        if counters.is_empty() {
            return;
        }
        let hour = net_floor_hour(now);
        for (name, current) in &counters {
            let Some(previous) = self.prev.get(name) else {
                continue;
            };
            let rx = if current.rx >= previous.rx {
                current.rx - previous.rx
            } else {
                current.rx
            };
            let tx = if current.tx >= previous.tx {
                current.tx - previous.tx
            } else {
                current.tx
            };
            if rx == 0 && tx == 0 {
                continue;
            }
            add_net_traffic(&mut self.hours, hour, name, rx, tx);
            add_net_traffic(&mut self.pending, hour, name, rx, tx);
        }
        self.prev = counters;
        if !self.pending.is_empty()
            && self
                .last_flush
                .is_none_or(|last| now.saturating_sub(last) >= NET_TRAFFIC_FLUSH_INTERVAL)
        {
            self.flush(now);
        }
    }

    fn flush(&mut self, now: i64) {
        self.last_flush = Some(now);
        if self
            .compacted
            .is_none_or(|last| now.saturating_sub(last) >= NET_TRAFFIC_COMPACT_INTERVAL)
        {
            self.prune(now);
            if let Err(error) = self.rewrite() {
                self.fail(&error);
                return;
            }
            self.compacted = Some(now);
            self.pending.clear();
            return;
        }
        if self.pending.is_empty() {
            return;
        }
        if let Err(error) = self.append_pending() {
            self.fail(&error);
        }
    }

    fn prune(&mut self, now: i64) {
        let cutoff = now.saturating_sub(self.days as i64 * 86_400);
        self.hours.retain(|hour, _| *hour >= cutoff);
    }

    fn serialized_buckets(&self, buckets: &NetTrafficBuckets) -> Vec<u8> {
        let mut hours: Vec<i64> = buckets.keys().copied().collect();
        hours.sort_unstable();
        let mut out = String::new();
        for hour in hours {
            let bucket = &buckets[&hour];
            let mut names: Vec<&String> = bucket.keys().collect();
            names.sort_unstable();
            let mut nics = serde_json::Map::new();
            for name in names {
                let values = &bucket[name];
                nics.insert(name.clone(), json!([values[0], values[1]]));
            }
            let nics = serde_json::to_string(&nics).expect("JSON 对象序列化不会失败");
            out.push_str(&format!("{{\"t\":{hour},\"n\":{nics}}}"));
            out.push('\n');
        }
        out.into_bytes()
    }

    fn rewrite(&mut self) -> Result<(), String> {
        if let Some(parent) = self
            .path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|error| error.to_string())?;
        }
        let bytes = self.serialized_buckets(&self.hours);
        let tmp = self.path.with_extension("jsonl.tmp");
        {
            let mut file = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp)
                .map_err(|error| error.to_string())?;
            file.write_all(&bytes).map_err(|error| error.to_string())?;
            file.sync_all().map_err(|error| error.to_string())?;
        }
        if let Err(error) = fs::rename(&tmp, &self.path) {
            let _ = fs::remove_file(&tmp);
            return Err(error.to_string());
        }
        self.file_bytes = bytes.len() as i64;
        self.save_err.clear();
        Ok(())
    }

    fn append_pending(&mut self) -> Result<(), String> {
        let bytes = self.serialized_buckets(&self.pending);
        if bytes.is_empty() {
            return Ok(());
        }
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|error| error.to_string())?;
        let before = file.metadata().map(|meta| meta.len()).ok();
        if let Err(error) = file.write_all(&bytes) {
            if let Some(before) = before {
                let _ = file.set_len(before);
            }
            return Err(error.to_string());
        }
        file.sync_all().map_err(|error| error.to_string())?;
        self.file_bytes = self.file_bytes.saturating_add(bytes.len() as i64);
        self.save_err.clear();
        self.pending.clear();
        Ok(())
    }

    fn fail(&mut self, error: &str) {
        self.save_err = error.to_owned();
    }

    fn clear(&mut self) -> Result<(), String> {
        self.hours.clear();
        self.pending.clear();
        self.prev.clear();
        let now = self.clock.now();
        self.compacted = Some(now);
        self.last_flush = Some(now);
        self.file_bytes = 0;
        self.save_err.clear();
        match fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => {
                self.fail(&error.to_string());
                Err(error.to_string())
            }
        }
    }

    fn daily(&self, days: usize, nic: &str) -> NetTrafficResult {
        let days = days.clamp(1, NET_TRAFFIC_MAX_DAYS);
        let parts = self.clock.local_parts(self.clock.now());
        let today = days_from_civil(parts.year as i64, parts.month as i64, parts.day as i64);
        let mut index = HashMap::with_capacity(days);
        let mut points = Vec::with_capacity(days);
        for i in 0..days {
            let (year, month, day) = civil_from_days(today - days as i64 + 1 + i as i64);
            let label = format!("{year:04}-{month:02}-{day:02}");
            index.insert(label.clone(), i);
            points.push(NetTrafficPoint {
                label,
                rx: 0,
                tx: 0,
            });
        }
        let clock = Arc::clone(&self.clock);
        let mut result = NetTrafficResult {
            mode: "daily".into(),
            points,
            ..NetTrafficResult::default()
        };
        self.collect(&mut result, nic, |hour| {
            let label = clock.local_parts(hour).date_label();
            index.get(&label).copied()
        });
        result
    }

    fn hourly(&self, date: &NetTrafficDate, nic: &str) -> NetTrafficResult {
        let label = date.label();
        let points = (0..24)
            .map(|hour| NetTrafficPoint {
                label: format!("{hour:02}"),
                rx: 0,
                tx: 0,
            })
            .collect();
        let clock = Arc::clone(&self.clock);
        let mut result = NetTrafficResult {
            mode: "hourly".into(),
            date: Some(label.clone()),
            points,
            ..NetTrafficResult::default()
        };
        self.collect(&mut result, nic, |hour| {
            let parts = clock.local_parts(hour);
            if parts.date_label() == label && parts.hour < 24 {
                Some(parts.hour as usize)
            } else {
                None
            }
        });
        result
    }

    fn collect<F>(&self, result: &mut NetTrafficResult, nic: &str, slot: F)
    where
        F: Fn(i64) -> Option<usize>,
    {
        let mut totals: HashMap<String, (u64, u64)> = HashMap::new();
        let mut first: Option<i64> = None;
        for (&hour, bucket) in &self.hours {
            first = Some(first.map_or(hour, |value| value.min(hour)));
            let Some(index) = slot(hour) else {
                continue;
            };
            if index >= result.points.len() {
                continue;
            }
            for (name, values) in bucket {
                let total = totals.entry(name.clone()).or_insert((0, 0));
                total.0 = total.0.saturating_add(values[0]);
                total.1 = total.1.saturating_add(values[1]);
                if !nic.is_empty() && name != nic {
                    continue;
                }
                result.points[index].rx = result.points[index].rx.saturating_add(values[0]);
                result.points[index].tx = result.points[index].tx.saturating_add(values[1]);
                result.rx = result.rx.saturating_add(values[0]);
                result.tx = result.tx.saturating_add(values[1]);
            }
        }
        result.nic = if nic.is_empty() {
            None
        } else {
            Some(nic.to_owned())
        };
        result.since = first;
        result.nics = totals
            .into_iter()
            .map(|(name, (rx, tx))| NetTrafficNICTotal { name, rx, tx })
            .collect();
        result.nics.sort_by(|left, right| {
            let left_total = left.rx.saturating_add(left.tx);
            let right_total = right.rx.saturating_add(right.tx);
            right_total
                .cmp(&left_total)
                .then_with(|| left.name.cmp(&right.name))
        });
    }
}

fn sanitize_backup_label(raw: &str) -> String {
    let lower = raw.trim().to_lowercase();
    let mut label: String = lower
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    while label.len() > 48 {
        label.pop();
    }
    label.trim_matches(|ch| ch == '-' || ch == '.').to_owned()
}

fn backup_label() -> String {
    let label = sanitize_backup_label(&server_name::get());
    if !label.is_empty() {
        return label;
    }
    sanitize_backup_label(&server_name::hostname())
}

fn collect_top_level_json(dir: &Path) -> Result<Vec<(String, Vec<u8>)>, String> {
    let entries = fs::read_dir(dir).map_err(|error| format!("读取配置目录失败: {error}"))?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| format!("读取配置目录失败: {error}"))?;
        let file_type = entry
            .file_type()
            .map_err(|error| format!("读取配置目录失败: {error}"))?;
        if !file_type.is_file() || entry.path().extension().and_then(|v| v.to_str()) != Some("json")
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let data = fs::read(entry.path()).map_err(|error| format!("读取 {name} 失败: {error}"))?;
        files.push((name, data));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = &input[index + 1..index + 3];
                if let Ok(value) = u8::from_str_radix(hex, 16) {
                    out.push(value);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        (url_decode(name) == key).then(|| url_decode(value))
    })
}

fn build_diagnostics(app: &App, include_logs: bool) -> Result<Vec<(String, Vec<u8>)>, String> {
    let redactor = DiagRedactor::new(app.config_dir());
    let now = unix_now();
    let mut files = vec![("README.txt".to_owned(), DIAG_README.as_bytes().to_vec())];

    let mut summary = json!({
        "generatedAt": format_rfc3339_utc(now),
        "version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "uptimeSec": now.saturating_sub(app.started_at),
        "current": "gately",
        "configDir": "<config-dir>",
    });
    redactor.sanitize_value(&mut summary, "");
    files.push((
        "summary.json".to_owned(),
        serde_json::to_vec_pretty(&summary).map_err(|error| error.to_string())?,
    ));

    let mut modules: Vec<Value> = app
        .modules()
        .iter()
        .map(|entry| {
            json!({
                "id": entry.id,
                "title": entry.title,
                "enabled": entry.enabled,
            })
        })
        .collect();
    for module in &mut modules {
        redactor.sanitize_value(module, "");
    }
    files.push((
        "modules.json".to_owned(),
        serde_json::to_vec_pretty(&modules).map_err(|error| error.to_string())?,
    ));

    for (name, raw) in collect_top_level_json(app.config_dir())? {
        let stem = name.trim_end_matches(".json");
        if matches!(stem, "account" | "tokens" | "apitoken") {
            continue;
        }
        let mut value: Value = match serde_json::from_slice(&raw) {
            Ok(value) => value,
            Err(_) => json!({"error": "config file is not valid JSON"}),
        };
        redactor.sanitize_value(&mut value, "");
        let bytes = serde_json::to_vec_pretty(&value).map_err(|error| error.to_string())?;
        files.push((format!("config/{name}"), bytes));
    }

    if include_logs {
        files.push((
            "logs/system.log".to_owned(),
            format_diag_logs(&redactor, app.logs()),
        ));
        for entry in app.modules() {
            files.push((
                format!("logs/{}.log", entry.id),
                format_diag_logs(&redactor, &entry.logs),
            ));
        }
    }
    Ok(files)
}

fn format_diag_logs(redactor: &DiagRedactor, buffer: &LogBuffer) -> Vec<u8> {
    let entries = buffer.lines(usize::MAX);
    let skip = entries.len().saturating_sub(1000);
    let mut out = String::new();
    for entry in entries.iter().skip(skip) {
        let time = format_rfc3339_utc(entry.time / 1000);
        let source = redactor.text(&entry.source);
        let message = redactor.text(&entry.message).replace('\n', "\n    ");
        if source.is_empty() {
            out.push_str(&format!("{time} {} {message}\n", entry.level));
        } else {
            out.push_str(&format!("{time} {} [{source}] {message}\n", entry.level));
        }
    }
    out.into_bytes()
}

struct DiagRegexes {
    user_path: regex::Regex,
    url: regex::Regex,
    email: regex::Regex,
    kv: regex::Regex,
    header: regex::Regex,
    bearer: regex::Regex,
    basic: regex::Regex,
    mac: regex::Regex,
    ipv4: regex::Regex,
    ipv6: regex::Regex,
    domain: regex::Regex,
    long_token: regex::Regex,
    plain_key: regex::Regex,
    digit_run: regex::Regex,
    hex_like: regex::Regex,
    number_only: regex::Regex,
    sensitive_key: regex::Regex,
}

fn diag_regexes() -> &'static DiagRegexes {
    static RE: OnceLock<DiagRegexes> = OnceLock::new();
    RE.get_or_init(|| DiagRegexes {
        user_path: regex::Regex::new(r"(?i)(/Users/|/home/|[A-Za-z]:\\Users\\)[^/\\\s]+")
            .expect("内置正则不会失败"),
        url: regex::Regex::new(r#"(?i)\b([a-z][a-z0-9+.-]{1,15})://[^\s"'<>]+"#)
            .expect("内置正则不会失败"),
        email: regex::Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
            .expect("内置正则不会失败"),
        kv: regex::Regex::new(&format!(
            r#"(?i)([A-Za-z0-9_.-]*(?:{DIAG_SECRET_WORDS})[A-Za-z0-9_-]*)(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|\S+)"#
        ))
        .expect("内置正则不会失败"),
        header: regex::Regex::new(
            r#"(?i)\b((?:proxy-)?authorization|(?:set-)?cookie)\b(\s*[:=]\s*)([^\s"'][^\r\n]*)"#,
        )
        .expect("内置正则不会失败"),
        bearer: regex::Regex::new(r"(?i)\bbearer\s+\S+").expect("内置正则不会失败"),
        basic: regex::Regex::new(r"(?i)\b(basic|digest|negotiate|ntlm)(\s+)([A-Za-z0-9+/._~-]{8,}={0,2})")
            .expect("内置正则不会失败"),
        mac: regex::Regex::new(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")
            .expect("内置正则不会失败"),
        ipv4: regex::Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}\b").expect("内置正则不会失败"),
        ipv6: regex::Regex::new(
            r"[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(?:%[A-Za-z0-9]+)?",
        )
        .expect("内置正则不会失败"),
        domain: regex::Regex::new(
            r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b",
        )
        .expect("内置正则不会失败"),
        long_token: regex::Regex::new(r"\b[A-Za-z0-9_-]{32,}\b").expect("内置正则不会失败"),
        plain_key: regex::Regex::new(r"^[A-Za-z][A-Za-z0-9_]{0,39}$")
            .expect("内置正则不会失败"),
        digit_run: regex::Regex::new(r"\d{6,}").expect("内置正则不会失败"),
        hex_like: regex::Regex::new(r"^[0-9a-fA-F]{12,}$").expect("内置正则不会失败"),
        number_only: regex::Regex::new(r"^\d+$").expect("内置正则不会失败"),
        sensitive_key: regex::Regex::new(&format!(r"(?i){DIAG_SECRET_WORDS}"))
            .expect("内置正则不会失败"),
    })
}

struct DiagRedactor {
    literals: Vec<(String, &'static str)>,
}

impl DiagRedactor {
    fn new(config_dir: &Path) -> Self {
        let mut literals = Vec::new();
        let mut add = |raw: String, replacement: &'static str| {
            let raw = raw.trim().to_owned();
            if raw.len() >= 3 {
                literals.push((raw, replacement));
            }
        };
        add(config_dir.to_string_lossy().into_owned(), "<config-dir>");
        add(
            absolute_path(config_dir).to_string_lossy().into_owned(),
            "<config-dir>",
        );
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            add(home, "<home>");
        }
        add(server_name::hostname(), "<hostname>");
        add(server_name::custom(), "<server-name>");
        add(backup_label(), "<server-name>");
        literals.sort_by_key(|item| std::cmp::Reverse(item.0.len()));
        Self { literals }
    }

    fn text(&self, input: &str) -> String {
        let re = diag_regexes();
        let mut out = self.replace_literals(input);
        out = re.user_path.replace_all(&out, "${1}<user>").into_owned();
        out = re.url.replace_all(&out, "${1}://<url>").into_owned();
        out = re.email.replace_all(&out, "<email>").into_owned();
        out = re
            .header
            .replace_all(&out, "${1}${2}<redacted>")
            .into_owned();
        out = re
            .bearer
            .replace_all(&out, "Bearer <redacted>")
            .into_owned();
        out = re
            .basic
            .replace_all(&out, |caps: &regex::Captures| {
                if credential_like(&caps[3]) {
                    format!("{}{}<redacted>", &caps[1], &caps[2])
                } else {
                    caps[0].to_owned()
                }
            })
            .into_owned();
        out = re.kv.replace_all(&out, "${1}${2}<redacted>").into_owned();
        out = re.mac.replace_all(&out, "<mac>").into_owned();
        out = re
            .ipv6
            .replace_all(&out, |caps: &regex::Captures| {
                if caps[0].parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6()) {
                    "<ipv6>".to_owned()
                } else {
                    caps[0].to_owned()
                }
            })
            .into_owned();
        out = re
            .ipv4
            .replace_all(&out, |caps: &regex::Captures| {
                if caps[0].parse::<IpAddr>().is_ok() {
                    "<ipv4>".to_owned()
                } else {
                    caps[0].to_owned()
                }
            })
            .into_owned();
        out = re.domain.replace_all(&out, "<domain>").into_owned();
        out = re.long_token.replace_all(&out, "<secret>").into_owned();
        self.replace_literals(&out)
    }

    fn replace_literals(&self, input: &str) -> String {
        let mut out = input.to_owned();
        for (from, to) in &self.literals {
            out = out.replace(from, to);
        }
        out
    }

    fn addr(&self, input: &str) -> String {
        let raw = input.trim();
        if raw.is_empty() || raw.parse::<f64>().is_ok() {
            return self.text(raw);
        }
        let (scheme, rest) = match raw.find("://") {
            Some(index) => (&raw[..index + 3], &raw[index + 3..]),
            None => ("", raw),
        };
        let rest = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let rest = rest.rsplit_once('@').map(|(_, host)| host).unwrap_or(rest);
        let (host, port) = match rest.rsplit_once(':') {
            Some((host, port)) if port.chars().all(|ch| ch.is_ascii_digit()) => {
                (host, format!(":{port}"))
            }
            _ => (rest, String::new()),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let placeholder = match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                let class = if ip.is_loopback() {
                    "loopback"
                } else if ip.is_private() {
                    "private"
                } else if ip.is_link_local() {
                    "linklocal"
                } else if ip.is_multicast() {
                    "multicast"
                } else {
                    "public"
                };
                format!("<ipv4:{class}>")
            }
            Ok(IpAddr::V6(_)) => "<ipv6>".to_owned(),
            Err(_) if host.is_empty() => String::new(),
            Err(_) => "<host>".to_owned(),
        };
        format!("{scheme}{placeholder}{port}")
    }

    fn sanitize_string(&self, input: &str, key: &str) -> String {
        if input.is_empty() {
            return String::new();
        }
        let re = diag_regexes();
        if key.eq_ignore_ascii_case("configDir") {
            return "<config-dir>".to_owned();
        }
        if re.sensitive_key.is_match(key)
            && !diag_key_in(DIAG_VERBATIM_KEYS, key)
            && !diag_key_in(DIAG_TIME_KEYS, key)
        {
            return "<redacted>".to_owned();
        }
        if diag_key_in(DIAG_VERBATIM_KEYS, key) || diag_key_in(DIAG_TIME_KEYS, key) {
            return self.text(input);
        }
        if diag_key_in(DIAG_ADDR_KEYS, key) {
            return self.addr(input);
        }
        if diag_key_in(DIAG_TEXT_KEYS, key) {
            return self.text(input);
        }
        "<redacted>".to_owned()
    }

    fn sanitize_value(&self, value: &mut Value, key: &str) {
        match value {
            Value::Object(map) => {
                let mut next = serde_json::Map::new();
                let mut anonymous = 0;
                for (name, mut child) in std::mem::take(map) {
                    let re = diag_regexes();
                    let valid = re.plain_key.is_match(&name)
                        && !re.digit_run.is_match(&name)
                        && !re.hex_like.is_match(&name)
                        && !re.number_only.is_match(&name);
                    if valid {
                        self.sanitize_value(&mut child, &name);
                        next.insert(name, child);
                    } else {
                        anonymous += 1;
                        self.sanitize_value(&mut child, "");
                        next.insert(format!("<key-{anonymous}>"), child);
                    }
                }
                *map = next;
            }
            Value::Array(items) => {
                let total = items.len();
                let mut next: Vec<Value> = std::mem::take(items)
                    .into_iter()
                    .take(100)
                    .map(|mut item| {
                        self.sanitize_value(&mut item, key);
                        item
                    })
                    .collect();
                if total > 100 {
                    next.push(Value::String(format!(
                        "<{} more items omitted>",
                        total - 100
                    )));
                }
                *items = next;
            }
            Value::String(text) => *text = self.sanitize_string(text, key),
            Value::Number(_) => {
                let re = diag_regexes();
                if re.sensitive_key.is_match(key) && !diag_key_in(DIAG_VERBATIM_KEYS, key) {
                    *value = Value::String("<redacted>".to_owned());
                }
            }
            _ => {}
        }
    }
}

fn diag_key_in(keys: &[&str], key: &str) -> bool {
    keys.iter()
        .any(|candidate| key.eq_ignore_ascii_case(candidate))
}

fn credential_like(value: &str) -> bool {
    value.chars().any(|ch| {
        ch.is_ascii_digit() || ch.is_ascii_uppercase() || ch == '+' || ch == '/' || ch == '='
    })
}

fn multipart_boundary(content_type: &str) -> Option<String> {
    let mut parts = content_type.split(';');
    if !parts
        .next()?
        .trim()
        .eq_ignore_ascii_case("multipart/form-data")
    {
        return None;
    }
    for part in parts {
        let (name, value) = part.trim().split_once('=')?;
        if !name.trim().eq_ignore_ascii_case("boundary") {
            continue;
        }
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(value);
        if value.is_empty() {
            return None;
        }
        return Some(value.to_owned());
    }
    None
}

#[derive(Default)]
struct UploadForm {
    file: Vec<u8>,
    password: String,
    keep_account: bool,
    storage_password: String,
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn disposition_param(value: &str, key: &str) -> Option<String> {
    for item in value.split(';').skip(1) {
        let (name, raw) = item.trim().split_once('=')?;
        if name.trim().eq_ignore_ascii_case(key) {
            let raw = raw.trim();
            let raw = raw
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(raw);
            return Some(raw.replace("\\\"", "\"").replace("\\\\", "\\"));
        }
    }
    None
}

fn parse_multipart(body: &[u8], boundary: &str) -> Result<UploadForm, String> {
    let delimiter = format!("--{boundary}").into_bytes();
    let mut cursor = 0;
    let mut form = UploadForm::default();
    let mut file_count = 0usize;
    while let Some(found) = find_bytes(&body[cursor..], &delimiter) {
        let mut start = cursor + found + delimiter.len();
        if body.get(start..start + 2) == Some(b"--") {
            break;
        }
        if body.get(start..start + 2) == Some(b"\r\n") {
            start += 2;
        } else if body.get(start..start + 1) == Some(b"\n") {
            start += 1;
        }
        let next = find_bytes(&body[start..], &delimiter)
            .map(|offset| start + offset)
            .unwrap_or(body.len());
        let mut end = next;
        if end >= 2 && &body[end - 2..end] == b"\r\n" {
            end -= 2;
        } else if end >= 1 && &body[end - 1..end] == b"\n" {
            end -= 1;
        }
        let part = &body[start..end];
        let (header_end, separator_len) = find_bytes(part, b"\r\n\r\n")
            .map(|offset| (offset, 4))
            .or_else(|| find_bytes(part, b"\n\n").map(|offset| (offset, 2)))
            .ok_or_else(|| "multipart 片段格式错误".to_owned())?;
        let headers = String::from_utf8_lossy(&part[..header_end]);
        let content = &part[header_end + separator_len..];
        let disposition = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-disposition")
                    .then_some(value.trim())
            })
            .unwrap_or("");
        let name = disposition_param(disposition, "name").unwrap_or_default();
        match name.as_str() {
            "file" => {
                file_count += 1;
                if content.len() > MAX_UPLOAD_FILE {
                    return Err("备份文件超过 32MiB".to_owned());
                }
                form.file = content.to_vec();
            }
            "password" => form.password = String::from_utf8_lossy(content).into_owned(),
            "keepAccount" => form.keep_account = String::from_utf8_lossy(content).trim() == "1",
            "storagePassword" => {
                form.storage_password = String::from_utf8_lossy(content).into_owned()
            }
            _ => {}
        }
        cursor = next;
        if cursor >= body.len() {
            break;
        }
    }
    if file_count != 1 {
        return Err("请上传一个备份文件".to_owned());
    }
    let _ = &form.storage_password;
    Ok(form)
}

fn validate_restore_name(name: &str) -> Result<String, String> {
    if name.is_empty()
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || !name.ends_with(".json")
        || name.len() <= ".json".len()
    {
        return Err(format!("备份中存在非法条目: {name}"));
    }
    let stem = &name[..name.len() - ".json".len()];
    if !gately_config::valid_name(stem) {
        return Err(format!("备份中存在非法条目: {name}"));
    }
    Ok(name.to_owned())
}

/// 与 Go `backup.Decrypt` 对齐：scrypt(N=2^15,r=8,p=1) 派生密钥，AES-256-GCM 解密，
/// magic 同时作为 AAD。口令缺失与解密失败分别映射 422 / 400。
fn decrypt_backup(data: &[u8], password: &str) -> Result<Vec<u8>, (u16, String)> {
    use aes_gcm::aead::{Aead, Nonce, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit};

    if password.is_empty() {
        return Err((422, "备份已加密，需要提供备份口令".to_owned()));
    }
    let header = BACKUP_MAGIC.len() + BACKUP_SALT_LEN + BACKUP_NONCE_LEN;
    if data.len() <= header {
        return Err((400, "备份口令错误或文件已损坏".to_owned()));
    }
    let rest = &data[BACKUP_MAGIC.len()..];
    let salt = &rest[..BACKUP_SALT_LEN];
    let nonce = &rest[BACKUP_SALT_LEN..header - BACKUP_MAGIC.len()];
    let sealed = &rest[header - BACKUP_MAGIC.len()..];
    let params = scrypt::Params::new(15, 8, 1, 32)
        .map_err(|error| (400, format!("派生备份密钥失败: {error}")))?;
    let mut key = [0u8; 32];
    scrypt::scrypt(password.as_bytes(), salt, &params, &mut key)
        .map_err(|error| (400, format!("派生备份密钥失败: {error}")))?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|error| (400, format!("创建备份解密器失败: {error}")))?;
    cipher
        .decrypt(
            Nonce::<Aes256Gcm>::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: BACKUP_MAGIC,
            },
        )
        .map_err(|_| (400, "备份口令错误或文件已损坏".to_owned()))
}

fn parse_backup_zip(
    data: &[u8],
    password: &str,
) -> Result<std::collections::BTreeMap<String, Value>, (u16, String)> {
    let plain;
    let data = if data.starts_with(BACKUP_MAGIC) {
        plain = decrypt_backup(data, password)?;
        plain.as_slice()
    } else {
        data
    };
    let entries = zip_read_entries(data).map_err(|error| (400, error))?;
    if entries.len() > MAX_RESTORE_FILES {
        return Err((400, "备份文件数量过多".to_owned()));
    }
    let mut files = std::collections::BTreeMap::new();
    let mut total = 0usize;
    for entry in entries {
        let name = validate_restore_name(&entry.name).map_err(|error| (400, error))?;
        if files.contains_key(&name) {
            return Err((400, format!("备份中存在重复条目: {name}")));
        }
        if entry.uncompressed_size > MAX_UPLOAD_FILE
            || total.saturating_add(entry.uncompressed_size) > MAX_RESTORE_TOTAL
        {
            return Err((400, "备份解压后过大".to_owned()));
        }
        let bytes = zip_extract_entry(data, &entry).map_err(|error| (400, error))?;
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|_| (400, format!("{name} 不是有效的 JSON")))?;
        if !value.is_object() {
            return Err((400, format!("{name} 不是有效的 JSON")));
        }
        files.insert(name, value);
        total = total.saturating_add(bytes.len());
    }
    Ok(files)
}

fn preserve_admin_settings(settings: &mut Value, current: &Value) -> Result<(), String> {
    let object = settings
        .as_object_mut()
        .ok_or_else(|| "gately.json 格式错误: 不是 JSON 对象".to_owned())?;
    let current_object = current.as_object();
    for key in ["thirdLogin", "apiToken"] {
        if let Some(value) = current_object.and_then(|map| map.get(key)) {
            object.insert(key.to_owned(), value.clone());
        } else {
            object.remove(key);
        }
    }
    Ok(())
}

fn rotate_session_secret(account: &mut Value) -> Result<(), String> {
    let object = account
        .as_object_mut()
        .ok_or_else(|| "account.json 格式错误: 不是 JSON 对象".to_owned())?;
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|error| format!("生成会话密钥失败: {error}"))?;
    let secret: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    object.insert("sessionSecret".to_owned(), Value::String(secret));
    object.remove("sessionEpoch");
    object.remove("revoked");
    Ok(())
}

fn backup_current_config(dir: &Path) -> Result<PathBuf, String> {
    let previous = dir.join(format!("backup-{}", format_stamp(unix_now(), false)));
    fs::create_dir_all(&previous).map_err(|error| format!("创建原配置备份目录失败: {error}"))?;
    set_permissions_best_effort(&previous, false);
    for (name, data) in collect_top_level_json(dir)? {
        let destination = previous.join(&name);
        fs::write(&destination, data).map_err(|error| format!("备份 {name} 失败: {error}"))?;
        set_permissions_best_effort(&destination, true);
    }
    Ok(previous)
}

fn set_permissions_best_effort(path: &Path, file: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if file { 0o600 } else { 0o700 };
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, file);
}

#[cfg(test)]
mod tests {
    use super::{
        access_changed_fields, access_item_risks, access_loose_equal, advisory_affects,
        check_result_json, clock_result, compute_security, etag_matches, extract_public_ip,
        has_security_section, is_overlay_iface, list_etag, listen_exposed, nat_checks,
        new_etag_salt, parse_advisories, parse_backup_zip, parse_http_date, parse_probe_target,
        parse_releases, parse_version, port_result, public_ip_result, release_base,
        request_from_public, resolve_enabled, run_probe, run_self_check, summary_has_issue,
        unix_calendar_parts, unix_now, upgrade_goarch, upgrade_goos, validate_disabled,
        version_parsed_in_range, AccessPathHop, AdvisoryRange, App, AppHandler, DiskUsage,
        GhAdvisory, GhRelease, IfaceAddr, IpFamily, NetTrafficClock, NetTrafficCounter,
        NetTrafficCounters, NetTrafficLocalParts, NetTrafficRecorder, NetTrafficSource,
        OnboardingState, Options, PortBindState, ProbeDeps, ProbeFailure, ProbeReason, ProbeTarget,
        PublicIPResult, ReleaseBrief, RouteStatus, SecurityAdvisory, SelfCheckDeps, Snapshot,
        UpdateCache, UpdateDeps, UpgradeDeps, UpgradeSupport, ADVISORIES_API, BACKUP_MAGIC,
        NET_TRAFFIC_MAX_LINE_BYTES, ONBOARDING_NAME, PROBE_MAX_INFLIGHT, RELEASES_API,
        UPDATE_CHECK_NAME, UPGRADE_RELEASE_API,
    };
    use crate::geoip_api::{parse_lookup_addr, query_values};
    use crate::log_api;
    use crate::metrics_api::{write_samples, Sample};
    use crate::storage_api::{storage_usage, storage_usage_with_limits, StorageLimits};
    use gately_apitoken::{Input, Manager as TokenManager};
    use gately_auth::{
        webauthn::test_support::SoftKey, AccountManager, COOKIE_NAME, DEFAULT_PASSWORD,
        ROLE_READONLY,
    };
    use gately_config::Store;
    use gately_http::Handler;
    use gately_module::{
        hops, CheckEnv, CheckResult, Identity, LogSourcer, Module, ModuleError, PublicRouter,
        Request, Response, Route, Runtime, SelfChecker, Summarizer, CHECK_FAIL, CHECK_INFO,
        CHECK_OK, CHECK_WARN,
    };
    use serde_json::{json, Value};
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::net::IpAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard};
    use std::thread;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    fn lifecycle_lock() -> MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn applyhold_lock() -> MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|error| error.into_inner())
    }

    fn log_request(method: &str, path: &str, query: &str) -> Request {
        let mut request = Request::new(method, path);
        request.query = query.to_owned();
        request
    }

    fn bearer_log_request(method: &str, path: &str, query: &str, token: &str) -> Request {
        let mut request = bearer(method, path, token);
        request.query = query.to_owned();
        request
    }

    fn response_header<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
        response
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn static_root_and_index_serve_built_frontend() {
        let handler =
            AppHandler::new(App::new(Options::new(temp_config_dir("static-root"))).unwrap());

        let response = handler.handle(&Request::new("GET", "/"));
        assert_eq!(response.status, 200);
        assert_eq!(
            response_header(&response, "content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(
            response_header(&response, "cache-control"),
            Some("no-cache")
        );
        assert_eq!(
            response_header(&response, "x-content-type-options"),
            Some("nosniff")
        );
        let body = String::from_utf8(response.body).unwrap();
        assert!(body.contains("/assets/"), "首页必须引用绝对路径静态资源");
        assert!(!body.contains("./assets/"), "相对引用必须改写为绝对路径");

        let direct = handler.handle(&Request::new("GET", "/index.html"));
        assert_eq!(direct.status, 200);
        assert_eq!(response_header(&direct, "cache-control"), Some("no-cache"));
    }

    #[test]
    fn static_gzip_asset_handles_accepted_and_unaccepted_clients() {
        let handler =
            AppHandler::new(App::new(Options::new(temp_config_dir("static-gzip"))).unwrap());

        // 客户端接受 gzip：返回预压缩字节与 gzip 头。
        let mut accepted = Request::new("GET", "/assets/index-RGHrriew.js");
        accepted
            .headers
            .push(("accept-encoding".into(), "deflate, gzip;q=0.8".into()));
        let response = handler.handle(&accepted);
        assert_eq!(response.status, 200);
        assert_eq!(response_header(&response, "content-encoding"), Some("gzip"));
        assert_eq!(response_header(&response, "vary"), Some("Accept-Encoding"));
        assert_eq!(
            response_header(&response, "content-type"),
            Some("text/javascript; charset=utf-8")
        );
        assert_eq!(
            response_header(&response, "cache-control"),
            Some("public, max-age=31536000, immutable")
        );
        let decompressed = gately_http::decompress_gzip(&response.body).unwrap();

        // 客户端不接受 gzip：解压后返回原文，保留 vary 与缓存语义，状态码仍为 200。
        let rejected = handler.handle(&Request::new("GET", "/assets/index-RGHrriew.js"));
        assert_eq!(rejected.status, 200);
        assert_eq!(response_header(&rejected, "content-encoding"), None);
        assert_eq!(response_header(&rejected, "vary"), Some("Accept-Encoding"));
        assert_eq!(
            response_header(&rejected, "cache-control"),
            Some("public, max-age=31536000, immutable")
        );
        assert_eq!(
            response_header(&rejected, "content-type"),
            Some("text/javascript; charset=utf-8")
        );
        assert_eq!(rejected.body, decompressed);
    }

    #[test]
    fn static_icon_and_spa_fallback_are_served() {
        let handler =
            AppHandler::new(App::new(Options::new(temp_config_dir("static-spa"))).unwrap());

        let icon = handler.handle(&Request::new("GET", "/favicon.svg"));
        assert_eq!(icon.status, 200);
        assert_eq!(
            response_header(&icon, "content-type"),
            Some("image/svg+xml")
        );
        assert_eq!(
            response_header(&icon, "cache-control"),
            Some("private, max-age=86400")
        );

        let spa = handler.handle(&Request::new("GET", "/some/spa/route"));
        assert_eq!(spa.status, 200);
        let body = String::from_utf8(spa.body).unwrap();
        assert!(body.contains("/assets/index-RGHrriew.js"));
        assert!(body.contains("/favicon.svg"));
        assert!(!body.contains("./assets/"));
    }

    #[test]
    fn static_assets_respect_safe_path_prefix() {
        let mut opts = Options::new(temp_config_dir("static-safe-path"));
        opts.safe_path = Some("/entry".into());
        let handler = AppHandler::new(App::new(opts).unwrap());

        let root = handler.handle(&Request::new("GET", "/entry"));
        assert_eq!(root.status, 200);
        assert!(String::from_utf8_lossy(&root.body).contains("/assets/"));

        let mut request = Request::new("GET", "/entry/favicon.svg");
        request
            .headers
            .push(("accept-encoding".into(), "gzip".into()));
        let icon = handler.handle(&request);
        assert_eq!(icon.status, 200);
        assert_eq!(
            response_header(&icon, "content-type"),
            Some("image/svg+xml")
        );
    }

    #[test]
    fn api_status_still_requires_authentication_with_static_enabled() {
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
                .handle(&bearer("GET", "/api/status", &fixtures.session))
                .status,
            200
        );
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

    struct PublicPingModule;

    impl Module for PublicPingModule {
        fn id(&self) -> &'static str {
            "pubping"
        }

        fn title(&self) -> &'static str {
            "pubping"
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
            vec![Route::new("GET", "ping")]
        }

        fn handle(&self, request: &Request) -> Option<Response> {
            if request.path.starts_with("/api/pubping/public/") {
                Some(Response::text(200, "public-pong"))
            } else if request.path == "/api/pubping/ping" {
                Some(Response::text(200, "pong"))
            } else {
                None
            }
        }

        fn as_public_router(&self) -> Option<&dyn PublicRouter> {
            Some(self)
        }
    }

    impl PublicRouter for PublicPingModule {
        fn public_routes(&self) -> Vec<Route> {
            vec![Route::new("GET", "ping")]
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

    struct SourceModule {
        inner: RecordingModule,
        sources: Vec<String>,
    }

    impl Module for SourceModule {
        fn id(&self) -> &'static str {
            self.inner.id()
        }

        fn title(&self) -> &'static str {
            self.inner.title()
        }

        fn init(&mut self, env: &gately_module::Env) -> Result<(), ModuleError> {
            self.inner.init(env)
        }

        fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
            self.inner.start(runtime)
        }

        fn stop(&mut self) -> Result<(), ModuleError> {
            self.inner.stop()
        }

        fn as_log_sourcer(&self) -> Option<&dyn LogSourcer> {
            Some(self)
        }
    }

    impl LogSourcer for SourceModule {
        fn log_sources(&self) -> Vec<String> {
            self.sources.clone()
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
    fn cron_log_routes_support_query_export_and_delete() {
        let mut opts = Options::new(temp_config_dir("cron-logs"));
        opts.modules = vec![Box::new(RecordingModule::new(
            "cron",
            Arc::new(Mutex::new(Vec::new())),
        ))];
        let app = App::new(opts).unwrap();
        let logs = Arc::clone(app.module_logs("cron").unwrap());
        let mut fields = HashMap::new();
        fields.insert("ip".to_owned(), "10.0.0.8".to_owned());
        fields.insert("host".to_owned(), "nas.example.com".to_owned());
        fields.insert("site".to_owned(), "NAS".to_owned());
        fields.insert("status".to_owned(), "200".to_owned());
        fields.insert("listener".to_owned(), "v4".to_owned());
        logs.push_fields("info", "daily-task", "hello world", fields);
        logs.push("error", "another-task", "boom");
        logs.push("info", "daily-task", "hello again");
        logs.push("warn", "daily-task", "=SUM(A1:A2)");
        let handler = AppHandler::new(app);

        let filtered = handler.handle(&log_request(
            "GET",
            "/api/cron/logs",
            "level=info&source=daily-task&q=%22hello+world%22&ip=10.0.0.0%2F8&host=example&site=nas&status=200-299&listener=v4&from=1000000000000&to=9999999999999",
        ));
        assert_eq!(filtered.status, 200);
        let body: Value = serde_json::from_slice(&filtered.body).unwrap();
        let entries = body.as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["seq"], 1);
        assert_eq!(entries[0]["source"], "daily-task");
        assert!(entries[0]["time"].as_str().unwrap().contains('T'));
        assert_eq!(entries[0]["fields"]["status"], "200");

        let paged = handler.handle(&log_request(
            "GET",
            "/api/cron/logs",
            "since=1&before=3&limit=1",
        ));
        let paged: Value = serde_json::from_slice(&paged.body).unwrap();
        assert_eq!(paged.as_array().unwrap().len(), 1);
        assert_eq!(paged[0]["seq"], 2);

        for query in [
            "level=verbose",
            "since=abc",
            "before=-1",
            "limit=-2",
            "from=2026",
        ] {
            let invalid = handler.handle(&log_request("GET", "/api/cron/logs", query));
            assert_eq!(invalid.status, 400, "{query}");
            let error: Value = serde_json::from_slice(&invalid.body).unwrap();
            assert!(error["error"].as_str().is_some(), "{query}");
        }
        let invalid_range = handler.handle(&log_request(
            "GET",
            "/api/cron/logs",
            "from=9999999999999&to=1",
        ));
        assert_eq!(invalid_range.status, 400);

        let sources = handler.handle(&log_request("GET", "/api/cron/logs/sources", ""));
        assert_eq!(sources.status, 200);
        let sources: Value = serde_json::from_slice(&sources.body).unwrap();
        assert_eq!(sources, json!(["another-task", "daily-task"]));

        let csv = handler.handle(&log_request(
            "GET",
            "/api/cron/logs/export",
            "format=csv&level=info&q=hello",
        ));
        assert_eq!(csv.status, 200);
        assert_eq!(
            csv.headers
                .iter()
                .find(|(name, _)| name == "content-type")
                .map(|(_, value)| value.as_str()),
            Some("text/csv; charset=utf-8")
        );
        assert!(csv.headers.iter().any(|(name, value)| {
            name == "content-disposition"
                && value.starts_with("attachment; filename=\"gately-cron-logs-")
        }));
        assert!(csv.headers.iter().any(|(name, _)| name == "cache-control"));
        assert!(csv
            .headers
            .iter()
            .any(|(name, _)| name == "x-content-type-options"));
        let csv_text = String::from_utf8_lossy(&csv.body);
        assert!(csv_text.starts_with('\u{feff}'));
        assert!(csv_text
            .contains("time,level,source,message,ip,host,site,status,method,path,rule,user,deny"));
        assert!(csv_text.contains("daily-task"));
        assert!(!csv_text.contains("another-task"));

        let all_csv = handler.handle(&log_request("GET", "/api/cron/logs/export", "format=csv"));
        let all_csv = String::from_utf8_lossy(&all_csv.body);
        assert!(all_csv.contains("'=SUM(A1:A2)"));
        let invalid_format =
            handler.handle(&log_request("GET", "/api/cron/logs/export", "format=xls"));
        assert_eq!(invalid_format.status, 400);

        let jsonl = handler.handle(&log_request("GET", "/api/cron/logs/export", "format=jsonl"));
        assert_eq!(jsonl.status, 200);
        let jsonl = String::from_utf8_lossy(&jsonl.body);
        assert_eq!(jsonl.lines().count(), 4);
        for line in jsonl.lines() {
            let entry: Value = serde_json::from_str(line).unwrap();
            assert!(entry["seq"].as_u64().unwrap() > 0);
            assert!(entry["time"].as_str().unwrap().contains('T'));
        }

        let deleted = handler.handle(&log_request("DELETE", "/api/cron/logs", ""));
        assert_eq!(deleted.status, 200);
        assert_eq!(json_body(&deleted), json!({"ok": true}));
        let empty = handler.handle(&log_request("GET", "/api/cron/logs", ""));
        assert_eq!(json_body(&empty), json!([]));
    }

    #[test]
    fn logs_hide_banned_uses_live_banlist() {
        let mut opts = Options::new(temp_config_dir("logs-hide-banned"));
        opts.modules = vec![Box::new(RecordingModule::new(
            "cron",
            Arc::new(Mutex::new(Vec::new())),
        ))];
        let app = App::new(opts).unwrap();
        let logs = Arc::clone(app.module_logs("cron").unwrap());
        let mut fields = HashMap::new();
        fields.insert("ip".to_owned(), "198.51.100.77".to_owned());
        logs.push_fields("info", "request", "banned source", fields);
        logs.push("info", "request", "other source");
        let handler = AppHandler::new(app);
        let store = gately_banlist::default_store();
        let options = gately_banlist::Options {
            permanent: true,
            force: true,
            ..gately_banlist::Options::default()
        };
        store.ban("198.51.100.77", options).unwrap();

        let hidden = handler.handle(&log_request("GET", "/api/cron/logs", "hideBanned=1"));
        let hidden: Value = serde_json::from_slice(&hidden.body).unwrap();
        assert_eq!(hidden.as_array().unwrap().len(), 1);
        assert_eq!(hidden[0]["message"], "other source");

        let all = handler.handle(&log_request("GET", "/api/cron/logs", ""));
        let all: Value = serde_json::from_slice(&all.body).unwrap();
        assert_eq!(all.as_array().unwrap().len(), 2);

        assert!(store.unban("198.51.100.77"));
        let visible = handler.handle(&log_request("GET", "/api/cron/logs", "hideBanned=1"));
        let visible: Value = serde_json::from_slice(&visible.body).unwrap();
        assert_eq!(visible.as_array().unwrap().len(), 2);
    }

    #[test]
    fn logs_sources_merge_module_configuration() {
        let mut opts = Options::new(temp_config_dir("logs-sources-merge"));
        opts.modules = vec![Box::new(SourceModule {
            inner: RecordingModule::new("cron", Arc::new(Mutex::new(Vec::new()))),
            sources: vec!["动态域名".to_owned(), "Web 服务".to_owned(), String::new()],
        })];
        let app = App::new(opts).unwrap();
        let logs = Arc::clone(app.module_logs("cron").unwrap());
        logs.push("info", "seen", "one");
        logs.push("info", "动态域名", "two");
        let handler = AppHandler::new(app);
        let mut request = log_request("GET", "/api/cron/logs/sources", "");
        request
            .headers
            .push(("accept-language".to_owned(), "en".to_owned()));
        let response = handler.handle(&request);
        assert_eq!(response.status, 200);
        let sources: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(sources, json!(["Web service", "seen", "Dynamic DNS"]));
    }

    #[test]
    fn logs_translate_and_redact_for_read_only_views() {
        let mut opts = Options::new(temp_config_dir("logs-translate-redact"));
        opts.modules = vec![Box::new(RecordingModule::new(
            "cron",
            Arc::new(Mutex::new(Vec::new())),
        ))];
        let app = App::new(opts).unwrap();
        let logs = Arc::clone(app.module_logs("cron").unwrap());
        let mut fields = HashMap::new();
        fields.insert("password".to_owned(), "hunter2".to_owned());
        fields.insert("site".to_owned(), "动态域名".to_owned());
        logs.push_fields("info", "动态域名", "动态域名", fields);
        let handler = AppHandler::new(app);

        let mut admin_request = log_request("GET", "/api/cron/logs", "");
        admin_request
            .headers
            .push(("accept-language".to_owned(), "zh-CN".to_owned()));
        let admin = handler.handle(&admin_request);
        let admin: Value = serde_json::from_slice(&admin.body).unwrap();
        assert_eq!(admin[0]["message"], "动态域名");
        assert_eq!(admin[0]["fields"]["password"], "hunter2");

        let mut readonly_request = log_request("GET", "/api/cron/logs", "");
        readonly_request
            .headers
            .push(("accept-language".to_owned(), "en".to_owned()));
        readonly_request = readonly_request.with_identity(Identity {
            user: "viewer".to_owned(),
            role: ROLE_READONLY.to_owned(),
            scopes: Vec::new(),
        });
        let readonly = handler.handle(&readonly_request);
        let readonly: Value = serde_json::from_slice(&readonly.body).unwrap();
        assert_eq!(readonly[0]["message"], "Dynamic DNS");
        assert_eq!(readonly[0]["source"], "Dynamic DNS");
        assert_eq!(readonly[0]["fields"]["site"], "Dynamic DNS");
        assert_eq!(readonly[0]["fields"]["password"], log_api::SECRET_MASK);

        let mut export_request =
            log_request("GET", "/api/cron/logs/export", "format=jsonl&lang=en");
        export_request = export_request.with_identity(Identity {
            user: "viewer".to_owned(),
            role: ROLE_READONLY.to_owned(),
            scopes: Vec::new(),
        });
        let exported = handler.handle(&export_request);
        let exported = String::from_utf8_lossy(&exported.body);
        assert!(exported.contains("\"message\":\"Dynamic DNS\""));
        assert!(exported.contains("\"password\":\"********\""));
    }

    #[test]
    fn logs_filter_uses_request_language_and_export_lang_parameter() {
        let mut opts = Options::new(temp_config_dir("logs-translation-filter"));
        opts.modules = vec![Box::new(RecordingModule::new(
            "cron",
            Arc::new(Mutex::new(Vec::new())),
        ))];
        let app = App::new(opts).unwrap();
        let logs = Arc::clone(app.module_logs("cron").unwrap());
        logs.push("info", "动态域名", "动态域名");
        logs.push("info", "request", "动态域名");
        logs.push("info", "request", "404 not found");
        let handler = AppHandler::new(app);

        let get = |query: &str| {
            let mut request = log_request("GET", "/api/cron/logs", query);
            request
                .headers
                .push(("accept-language".to_owned(), "en".to_owned()));
            let response = handler.handle(&request);
            assert_eq!(response.status, 200);
            serde_json::from_slice::<Value>(&response.body).unwrap()
        };

        let translated = get("q=dynamic");
        assert_eq!(translated.as_array().unwrap().len(), 2);
        assert!(translated
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["message"] == "Dynamic DNS"));

        let original = get("q=404");
        assert_eq!(original.as_array().unwrap().len(), 1);

        let source = get("source=Dynamic+DNS");
        assert_eq!(source.as_array().unwrap().len(), 1);
        assert_eq!(source[0]["source"], "Dynamic DNS");

        let mut export_request = log_request(
            "GET",
            "/api/cron/logs/export",
            "format=jsonl&lang=en&q=dynamic",
        );
        export_request
            .headers
            .push(("accept-language".to_owned(), "zh-CN".to_owned()));
        let exported = handler.handle(&export_request);
        assert_eq!(exported.status, 200);
        let exported = String::from_utf8_lossy(&exported.body);
        assert_eq!(exported.lines().count(), 2);
        assert!(exported.contains("\"message\":\"Dynamic DNS\""));
        assert!(!exported.contains("404 not found"));
    }

    #[test]
    fn api_error_responses_follow_request_language() {
        let dir = temp_config_dir("i18n-error-response");
        let mut opts = Options::new(dir.clone());
        opts.modules = vec![Box::new(RecordingModule::new(
            "cron",
            Arc::new(Mutex::new(Vec::new())),
        ))];
        let app = App::new(opts).unwrap();
        let handler = AppHandler::with_auth(app, &dir).unwrap();

        let mut english = log_request("POST", "/api/system/selfcheck", "");
        english
            .headers
            .push(("accept-language".to_owned(), "en".to_owned()));
        let response = handler.handle(&english);
        assert_eq!(response.status, 401);
        assert_eq!(
            json_body(&response),
            json!({"error": "Not signed in or session expired"})
        );

        let mut chinese = log_request("POST", "/api/system/selfcheck", "");
        chinese
            .headers
            .push(("accept-language".to_owned(), "zh-CN".to_owned()));
        let response = handler.handle(&chinese);
        assert_eq!(json_body(&response), json!({"error": "未登录或登录已过期"}));
    }

    #[test]
    fn response_translation_preserves_binary_and_log_success() {
        let handler = AppHandler::new(
            App::new(Options::new(temp_config_dir("i18n-response-guard"))).unwrap(),
        );
        let mut request = log_request("GET", "/api/example", "");
        request
            .headers
            .push(("accept-language".to_owned(), "en".to_owned()));

        let mut binary = Response::new(200, vec![0x1f, 0x8b, 0x08, 0xff, 0x00]);
        binary
            .headers
            .push(("content-type".to_owned(), "application/gzip".to_owned()));
        let binary = handler.finish_response(&request, binary);
        assert_eq!(binary.body, vec![0x1f, 0x8b, 0x08, 0xff, 0x00]);

        let mut cron = log_request("GET", "/api/cron/logs", "");
        cron.headers
            .push(("accept-language".to_owned(), "en".to_owned()));
        let success = Response::json(200, r#"[{"message":"动态域名"}]"#.to_string());
        let success = handler.finish_response(&cron, success);
        assert_eq!(
            String::from_utf8(success.body).unwrap(),
            r#"[{"message":"动态域名"}]"#
        );

        let error = Response::json(400, r#"{"error":"请求体为空"}"#.to_string());
        let error = handler.finish_response(&cron, error);
        assert_eq!(
            String::from_utf8(error.body).unwrap(),
            r#"{"error":"Request body is empty"}"#
        );
    }

    #[test]
    fn module_logs_persist_across_restart_and_delete_clears_files() {
        let dir = temp_config_dir("logs-persist");
        let build = || {
            let mut opts = Options::new(dir.clone());
            opts.modules = vec![Box::new(RecordingModule::new(
                "cron",
                Arc::new(Mutex::new(Vec::new())),
            ))];
            App::new(opts).unwrap()
        };
        {
            let app = build();
            let logs = Arc::clone(app.module_logs("cron").unwrap());
            logs.push("info", "persisted-source", "before restart");
        }
        let log_path = dir.join("logs").join("cron.log");
        let sources_path = dir.join("logs").join("cron.sources");
        assert!(log_path.exists());
        assert!(sources_path.exists());

        let app = build();
        let handler = AppHandler::new(app);
        let restored = handler.handle(&log_request("GET", "/api/cron/logs", ""));
        let restored: Value = serde_json::from_slice(&restored.body).unwrap();
        assert_eq!(restored[0]["message"], "before restart");
        let sources = handler.handle(&log_request("GET", "/api/cron/logs/sources", ""));
        assert_eq!(json_body(&sources), json!(["persisted-source"]));

        let deleted = handler.handle(&log_request("DELETE", "/api/cron/logs", ""));
        assert_eq!(deleted.status, 200);
        assert!(!sources_path.exists());
        let after = handler.handle(&log_request("GET", "/api/cron/logs", ""));
        assert_eq!(json_body(&after), json!([]));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn settings_update_applies_log_persistence() {
        let dir = temp_config_dir("logs-settings-reconfigure");
        let initial = gately_core::Settings {
            disable_log_persist: true,
            ..gately_core::Settings::default()
        };
        let mut opts = Options::new(dir.clone());
        opts.settings = Some(initial);
        let mut app = App::new(opts).unwrap();
        let path = dir.join("logs").join("gately.log");
        assert!(!path.exists());

        let mut settings = app.settings().clone();
        settings.disable_log_persist = false;
        app.update_settings(settings).unwrap();
        app.logs().push("info", "app", "after settings");
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains("after settings"));

        let mut settings = app.settings().clone();
        settings.disable_log_persist = true;
        app.update_settings(settings).unwrap();
        app.logs().push("info", "app", "memory only");
        assert!(!std::fs::read_to_string(&path)
            .unwrap()
            .contains("memory only"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn cron_log_routes_report_disabled_and_absent_modules() {
        let mut opts = Options::new(temp_config_dir("cron-logs-disabled"));
        opts.modules = vec![Box::new(RecordingModule::new(
            "cron",
            Arc::new(Mutex::new(Vec::new())),
        ))];
        opts.settings = Some(gately_core::Settings {
            disabled_modules: vec!["cron".into()],
            ..gately_core::Settings::default()
        });
        let disabled = AppHandler::new(App::new(opts).unwrap());
        for (method, path) in [
            ("GET", "/api/cron/logs"),
            ("GET", "/api/cron/logs/sources"),
            ("GET", "/api/cron/logs/export"),
            ("DELETE", "/api/cron/logs"),
        ] {
            assert_eq!(
                disabled.handle(&log_request(method, path, "")).status,
                403,
                "{method} {path}"
            );
        }

        let mut opts = Options::new(temp_config_dir("cron-logs-absent"));
        opts.absent.insert("cron".into());
        let absent = AppHandler::new(App::new(opts).unwrap());
        for (method, path) in [
            ("GET", "/api/cron/logs"),
            ("GET", "/api/cron/logs/sources"),
            ("GET", "/api/cron/logs/export"),
            ("DELETE", "/api/cron/logs"),
        ] {
            assert_eq!(
                absent.handle(&log_request(method, path, "")).status,
                404,
                "{method} {path}"
            );
        }
    }

    #[test]
    fn system_log_routes_use_independent_buffer() {
        let app = App::new(Options::new(temp_config_dir("system-logs"))).unwrap();
        app.logs().push("info", "app", "started");
        let handler = AppHandler::new(app);

        let entries = handler.handle(&log_request("GET", "/api/logs", "source=app&q=started"));
        assert_eq!(entries.status, 200);
        let body = json_body(&entries);
        assert_eq!(body.as_array().unwrap().len(), 1);
        assert_eq!(body[0]["level"], "info");

        let sources = handler.handle(&log_request("GET", "/api/logs/sources", ""));
        assert_eq!(json_body(&sources), json!(["app"]));

        let deleted = handler.handle(&log_request("DELETE", "/api/logs", ""));
        assert_eq!(deleted.status, 404);
        assert_eq!(
            json_body(&handler.handle(&log_request("GET", "/api/logs", "")))
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn system_log_routes_respect_tokens_readonly_and_safe_path() {
        let fixtures = auth_fixtures();
        {
            let app = fixtures
                .handler
                .app
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            app.logs().push("info", "audit", "kept");
        }

        assert_eq!(
            fixtures
                .handler
                .handle(&bearer_log_request(
                    "GET",
                    "/api/logs",
                    "",
                    &fixtures.status_token
                ))
                .status,
            403
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer_log_request(
                    "GET",
                    "/api/logs",
                    "",
                    &fixtures.logs_token
                ))
                .status,
            200
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer_log_request(
                    "DELETE",
                    "/api/logs",
                    "",
                    &fixtures.logs_token
                ))
                .status,
            403
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer_log_request(
                    "GET",
                    "/api/logs",
                    "",
                    &fixtures.viewer
                ))
                .status,
            200
        );

        {
            let mut app = fixtures
                .handler
                .app
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let mut settings = app.settings().clone();
            settings.safe_path = "/entry".into();
            app.update_settings(settings).unwrap();
        }
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer_log_request(
                    "GET",
                    "/entry/api/logs",
                    "",
                    &fixtures.logs_token
                ))
                .status,
            200
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer_log_request(
                    "GET",
                    "/entry/api/logs",
                    "",
                    &fixtures.viewer
                ))
                .status,
            200
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer_log_request(
                    "DELETE",
                    "/entry/api/logs",
                    "",
                    &fixtures.logs_token
                ))
                .status,
            403
        );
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
    fn public_router_routes_are_dispatched_without_login() {
        let mut opts = Options::new("data");
        opts.modules = vec![Box::new(PublicPingModule)];
        let handler = AppHandler::new(App::new(opts).unwrap());

        // 普通路由仍可达
        assert_eq!(
            handler
                .handle(&Request::new("GET", "/api/pubping/ping"))
                .status,
            200
        );
        // 免登录路由挂在 /api/<id>/public/ 前缀下，由 PublicRouter 提供
        let response = handler.handle(&Request::new("GET", "/api/pubping/public/ping"));
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"public-pong");
        // 未注册的 public 路径仍为 404
        assert_eq!(
            handler
                .handle(&Request::new("GET", "/api/pubping/public/missing"))
                .status,
            404
        );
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
        let dir = temp_config_dir("token-provider");
        let mut opts = Options::new(dir);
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
    fn listeners_etag_inputs_and_weak_matching() {
        let salt = [7u8; 16];
        let tag = list_etag(&salt, "en", true, b"[]");
        assert!(tag.starts_with("W/\""));
        assert_eq!(tag.len(), 36);
        assert_eq!(tag, list_etag(&salt, "en", true, b"[]"));
        assert_ne!(tag, list_etag(&salt, "zh-CN", true, b"[]"));
        assert_ne!(tag, list_etag(&salt, "en", false, b"[]"));
        assert_ne!(tag, list_etag(&salt, "en", true, b"[{},{}]"));
        assert_ne!(tag, list_etag(&[8u8; 16], "en", true, b"[]"));

        assert!(!etag_matches(None, &tag));
        assert!(!etag_matches(Some("W/\"stale\""), &tag));
        assert!(etag_matches(Some(tag.strip_prefix("W/").unwrap()), &tag));
        assert!(etag_matches(Some(&tag), &tag));
        assert!(etag_matches(Some(&format!("\"bad\", {tag}")), &tag));
        assert!(etag_matches(Some("*"), &tag));
        assert_ne!(new_etag_salt(), new_etag_salt());
    }

    fn listeners_etag_fixture() -> (AppHandler, String, String) {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-app-etag-{nanos}"));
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
        let mut opts = Options::new(dir);
        opts.modules = vec![Box::new(gately_webservice::Module::new())];
        let app = App::new(opts).unwrap();
        let tokens = TokenManager::open(store, &["webservice".to_owned()]).unwrap();
        (
            AppHandler::with_managers(app, accounts, tokens),
            session,
            viewer,
        )
    }

    #[test]
    fn listeners_get_uses_weak_etag_and_returns_304() {
        let (handler, session, _) = listeners_etag_fixture();
        let base = bearer("GET", "/api/webservice/listeners", &session);
        let first = handler.handle(&base);
        assert_eq!(first.status, 200);
        let tag = response_header(&first, "etag").unwrap().to_owned();
        assert!(tag.starts_with("W/\""));
        assert_eq!(response_header(&first, "vary"), Some("Accept-Language"));
        assert!(response_header(&first, "cache-control").is_none());

        let mut conditional = base.clone();
        conditional
            .headers
            .push(("if-none-match".into(), tag.clone()));
        let not_modified = handler.handle(&conditional);
        assert_eq!(not_modified.status, 304);
        assert!(not_modified.body.is_empty());
        assert_eq!(response_header(&not_modified, "etag"), Some(tag.as_str()));
        assert_eq!(
            response_header(&not_modified, "vary"),
            Some("Accept-Language")
        );
        assert_eq!(
            response_header(&not_modified, "cache-control"),
            Some("no-store")
        );
        assert!(response_header(&not_modified, "content-type").is_none());

        let mut star = base.clone();
        star.headers.push(("if-none-match".into(), "*".into()));
        assert_eq!(handler.handle(&star).status, 304);

        let mut stale = base;
        stale
            .headers
            .push(("if-none-match".into(), "W/\"stale\"".into()));
        let fresh = handler.handle(&stale);
        assert_eq!(fresh.status, 200);
        assert_eq!(response_header(&fresh, "etag"), Some(tag.as_str()));
    }

    #[test]
    fn listeners_etag_varies_with_language_and_permission() {
        let (handler, session, viewer) = listeners_etag_fixture();
        let mut en = bearer("GET", "/api/webservice/listeners", &session);
        en.headers.push(("accept-language".into(), "en".into()));
        let mut zh = bearer("GET", "/api/webservice/listeners", &session);
        zh.headers.push(("accept-language".into(), "zh-CN".into()));
        let en_tag = response_header(&handler.handle(&en), "etag")
            .unwrap()
            .to_owned();
        let zh_tag = response_header(&handler.handle(&zh), "etag")
            .unwrap()
            .to_owned();
        assert_ne!(en_tag, zh_tag);
        let readonly = handler.handle(&bearer("GET", "/api/webservice/listeners", &viewer));
        assert_eq!(readonly.status, 200);
        assert_ne!(response_header(&readonly, "etag"), Some(en_tag.as_str()));
    }

    #[test]
    fn listeners_etag_tracks_content_changes() {
        let (handler, session, _) = listeners_etag_fixture();
        let request = bearer("GET", "/api/webservice/listeners", &session);
        let before = response_header(&handler.handle(&request), "etag")
            .unwrap()
            .to_owned();
        let created = handler.handle(&bearer_json(
            "POST",
            "/api/webservice/listeners",
            &session,
            json!({
                "name": "etag", "port": 8080, "sites": [{
                    "name": "app", "enable": true, "domains": ["a.example.com"],
                    "targets": ["http://127.0.0.1:8080"]
                }]
            }),
        ));
        assert_eq!(created.status, 200);
        let after = response_header(&handler.handle(&request), "etag")
            .unwrap()
            .to_owned();
        assert_ne!(before, after);
    }

    #[test]
    fn etag_only_applies_to_successful_listeners_get() {
        let (handler, session, _) = listeners_etag_fixture();
        let status = handler.handle(&bearer("GET", "/api/status", &session));
        assert_eq!(status.status, 200);
        assert!(response_header(&status, "etag").is_none());

        let unauthorized = handler.handle(&Request::new("GET", "/api/webservice/listeners"));
        assert_eq!(unauthorized.status, 401);
        assert!(response_header(&unauthorized, "etag").is_none());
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
            400
        );
    }

    #[test]
    fn password_login_endpoint_creates_session() {
        let fixtures = auth_fixtures();
        let mut login = Request::new("POST", "/api/login");
        login.body = serde_json::to_vec(&json!({
            "username": "admin",
            "password": DEFAULT_PASSWORD,
        }))
        .unwrap();
        let response = fixtures.handler.handle(&login);
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["username"], json!("admin"));
        let token = cookie_token(&response);
        let mut session = Request::new("GET", "/api/status");
        session
            .headers
            .push(("cookie".into(), format!("gately_token={token}")));
        assert_eq!(fixtures.handler.handle(&session).status, 200);

        let mut logout = bearer("POST", "/api/logout", &token);
        logout.body = serde_json::to_vec(&json!({})).unwrap();
        let logged_out = fixtures.handler.handle(&logout);
        assert_eq!(logged_out.status, 200);
        assert_eq!(fixtures.handler.handle(&session).status, 401);

        let anonymous_logout = fixtures
            .handler
            .handle(&Request::new("POST", "/api/logout"));
        assert_eq!(anonymous_logout.status, 200);
        assert_eq!(json_body(&anonymous_logout), json!({"ok": true}));
    }

    #[test]
    fn password_login_endpoint_rejects_disabled_password_login() {
        let fixtures = auth_fixtures();
        {
            let auth = fixtures.handler.auth.as_ref().unwrap();
            auth.accounts
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .add_passkey(
                    DEFAULT_PASSWORD,
                    json!({
                        "id": "cred-1",
                        "name": "test key",
                        "createdAt": "2026-01-01T00:00:00Z"
                    }),
                )
                .unwrap();
        }
        let disabled = fixtures.handler.handle(&bearer_json(
            "PUT",
            "/api/account/password-login",
            &fixtures.session,
            json!({"password": DEFAULT_PASSWORD, "disabled": true}),
        ));
        assert_eq!(disabled.status, 200);

        let mut login = Request::new("POST", "/api/login");
        login.body = serde_json::to_vec(&json!({
            "username": "admin",
            "password": DEFAULT_PASSWORD,
        }))
        .unwrap();
        assert_eq!(fixtures.handler.handle(&login).status, 401);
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
    fn security_global_limit_matches_go_rules() {
        let snapshot = Snapshot {
            username: "boss".into(),
            password_issue: String::new(),
            totp: true,
            passkeys: 0,
            password_login_off: false,
            max_fail: 50,
            lock_duration_secs: 900,
        };
        let settings = gately_core::Settings {
            safe_path: "/entry".into(),
            ..gately_core::Settings::default()
        };
        let enabled = compute_security(&snapshot, &settings, true, true);
        assert_eq!(enabled["score"], 90);
        assert_eq!(enabled["level"], "good");
        assert_eq!(enabled["items"][5]["id"], "globalLimit");
        assert_eq!(enabled["items"][5]["status"], "ok");
        assert_eq!(enabled["items"][5]["points"], 0);

        let zero = gately_core::Settings {
            login_global_limit: 0,
            ..settings.clone()
        };
        let zero_status = compute_security(&snapshot, &zero, true, true);
        assert_eq!(zero_status["items"][5]["status"], "ok");
        assert_eq!(zero_status["items"][5]["points"], 0);

        let disabled = gately_core::Settings {
            login_global_limit: -1,
            ..settings
        };
        let status = compute_security(&snapshot, &disabled, true, true);
        assert_eq!(
            status["items"][5],
            serde_json::json!({
                "id": "globalLimit",
                "status": "warn",
                "points": 5,
                "max": 5,
            })
        );
        assert_eq!(status["score"], 85);
        assert_eq!(status["level"], "warn");
    }

    #[test]
    fn security_view_reflects_disabled_global_limit_setting() {
        let dir = temp_config_dir("security-global-limit");
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());
        let mut body = json_body(&handler.handle(&Request::new("GET", "/api/system/settings")));
        body["loginGlobalLimit"] = serde_json::json!(-1);
        let saved = put_json(&handler, "/api/system/settings", body);
        assert_eq!(saved.status, 200);

        let response = handler.handle(&Request::new("GET", "/api/system/security"));
        assert_eq!(response.status, 200);
        let status = json_body(&response);
        assert_eq!(status["items"][5]["id"], "globalLimit");
        assert_eq!(status["items"][5]["status"], "warn");
        assert_eq!(status["items"][5]["points"], 5);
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

    fn temp_config_dir(name: &str) -> std::path::PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("gately-app-{name}-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn put_json(handler: &AppHandler, path: &str, value: serde_json::Value) -> Response {
        let mut request = Request::new("PUT", path);
        request.body = serde_json::to_vec(&value).unwrap();
        handler.handle(&request)
    }

    fn read_config(dir: &std::path::Path, name: &str) -> serde_json::Value {
        let bytes = std::fs::read(dir.join(format!("{name}.json"))).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn settings_view_masks_secrets_and_exposes_contract_fields() {
        let dir = temp_config_dir("settings-view");
        let mut settings = gately_core::Settings {
            legacy_api_token: "legacy".into(),
            github_token: "ghp_secret".into(),
            security_ack: "entry,https".into(),
            third_login: serde_json::json!({
                "providers": [{"key": "github", "clientId": "id", "clientSecret": "real-secret"}]
            }),
            ..gately_core::Settings::default()
        };
        settings.normalize();
        let mut opts = Options::new(&dir);
        opts.settings = Some(settings);
        opts.modules = vec![Box::new(PingModule)];
        opts.requires = HashMap::from([("ping".into(), vec!["ssl".into()])]);
        let handler = AppHandler::new(App::new(opts).unwrap());

        let response = handler.handle(&Request::new("GET", "/api/system/settings"));
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body["apiToken"], "");
        assert_eq!(body["githubToken"], "ghp_secret");
        assert_eq!(
            body["thirdLogin"]["providers"][0]["clientSecret"],
            "********"
        );
        assert_eq!(body["sessionHours"], 72);
        assert_eq!(body["restartRequired"], false);
        assert_eq!(body["gatewayAvailable"], false);
        assert_eq!(body["securityAck"], "entry,https");
        assert_eq!(body["modules"][0]["id"], "ping");
        assert_eq!(body["modules"][0]["requires"][0], "ssl");

        let secrets = handler.handle(&Request::new("GET", "/api/system/settings/secrets"));
        assert_eq!(
            json_body(&secrets),
            serde_json::json!({"github": "real-secret"})
        );
    }

    #[test]
    fn settings_put_preserves_ignored_fields_and_restores_secrets() {
        let dir = temp_config_dir("settings-put");
        let settings = gately_core::Settings {
            legacy_api_token: "legacy".into(),
            ui_language: "ja".into(),
            server_name: "kept-name".into(),
            security_ack: "entry".into(),
            third_login: serde_json::json!({
                "providers": [{"key": "github", "clientId": "id", "clientSecret": "real-secret"}]
            }),
            ..gately_core::Settings::default()
        };
        let mut opts = Options::new(&dir);
        opts.settings = Some(settings);
        let handler = AppHandler::new(App::new(opts).unwrap());

        let mut body = json_body(&handler.handle(&Request::new("GET", "/api/system/settings")));
        body["listen"] = serde_json::json!(":18081");
        body["apiToken"] = serde_json::json!("attacker-token");
        body["uiLanguage"] = serde_json::json!("en");
        body["serverName"] = serde_json::json!("attacker-name");
        body["securityAck"] = serde_json::json!("https");
        let response = put_json(&handler, "/api/system/settings", body);
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        let view = json_body(&response);
        assert_eq!(view["apiToken"], "");
        assert_eq!(view["uiLanguage"], "ja");
        assert_eq!(view["serverName"], "kept-name");
        assert_eq!(view["securityAck"], "entry");
        assert_eq!(view["restartRequired"], true);
        assert_eq!(
            view["thirdLogin"]["providers"][0]["clientSecret"],
            "********"
        );

        let secrets = handler.handle(&Request::new("GET", "/api/system/settings/secrets"));
        assert_eq!(
            json_body(&secrets),
            serde_json::json!({"github": "real-secret"})
        );

        let saved = read_config(&dir, "gately");
        assert_eq!(saved["apiToken"], "legacy");
        assert_eq!(saved["uiLanguage"], "ja");
        assert_eq!(saved["serverName"], "kept-name");
        assert_eq!(saved["securityAck"], "entry");
        assert_eq!(
            saved["thirdLogin"]["providers"][0]["clientSecret"],
            "real-secret"
        );
    }

    #[test]
    fn settings_put_rejects_invalid_payloads() {
        let dir = temp_config_dir("settings-invalid");
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());

        let mut request = Request::new("PUT", "/api/system/settings");
        request.body = b"{".to_vec();
        assert_eq!(handler.handle(&request).status, 400);

        let body = serde_json::json!({
            "thirdLogin": {"enable": true, "providers": []}
        });
        assert_eq!(put_json(&handler, "/api/system/settings", body).status, 400);
    }

    #[test]
    fn openapi_endpoint_serves_frozen_contract() {
        let dir = temp_config_dir("openapi-endpoint");
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());
        let response = handler.handle(&Request::new("GET", "/api/openapi.json"));
        assert_eq!(response.status, 200);
        assert_eq!(
            String::from_utf8(response.body).expect("utf-8 response"),
            gately_openapi::openapi_json()
        );
    }

    #[test]
    fn server_name_endpoint_normalizes_and_persists() {
        let dir = temp_config_dir("server-name");
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());
        let response = put_json(
            &handler,
            "/api/system/server-name",
            serde_json::json!({"serverName": "  My NAS  "}),
        );
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body["custom"], "My NAS");
        assert!(!body["serverName"].as_str().unwrap().is_empty());
        assert_eq!(read_config(&dir, "gately")["serverName"], "My NAS");
    }

    #[test]
    fn ui_theme_round_trip_and_validation() {
        let dir = temp_config_dir("ui-theme");
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());

        let initial = handler.handle(&Request::new("GET", "/api/account/ui-theme"));
        assert_eq!(initial.status, 200);
        assert_eq!(json_body(&initial)["family"], "");

        let theme = serde_json::json!({
            "family": "nord",
            "mode": "dark",
            "accent": "#3b82f6",
            "radius": "round"
        });
        let saved = put_json(&handler, "/api/account/ui-theme", theme.clone());
        assert_eq!(saved.status, 200);
        assert_eq!(json_body(&saved), theme);

        let reloaded = handler.handle(&Request::new("GET", "/api/account/ui-theme"));
        assert_eq!(json_body(&reloaded), theme);
        assert_eq!(read_config(&dir, "uitheme"), theme);

        let invalid = serde_json::json!({"family": "nord", "mode": "dark", "accent": "blue"});
        assert_eq!(
            put_json(&handler, "/api/account/ui-theme", invalid).status,
            400
        );
        assert_eq!(read_config(&dir, "uitheme"), theme);
    }

    #[test]
    fn ui_language_normalizes_and_persists() {
        let dir = temp_config_dir("ui-language");
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());

        let response = put_json(
            &handler,
            "/api/account/ui-language",
            serde_json::json!({"language": "EN-us"}),
        );
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["uiLanguage"], "en");
        assert_eq!(read_config(&dir, "gately")["uiLanguage"], "en");

        assert_eq!(
            put_json(
                &handler,
                "/api/account/ui-language",
                serde_json::json!({"language": "xx"})
            )
            .status,
            400
        );
    }

    #[test]
    fn security_acknowledgement_matches_go_rules() {
        let snapshot = Snapshot {
            username: "ops".into(),
            password_issue: String::new(),
            totp: true,
            passkeys: 0,
            password_login_off: false,
            max_fail: 5,
            lock_duration_secs: 900,
        };
        let settings = gately_core::Settings::default();
        let status = compute_security(&snapshot, &settings, true, false);
        assert_eq!(status["score"], 75);
        assert_eq!(status["level"], "warn");
        assert_eq!(status["acknowledged"], false);

        let acked = gately_core::Settings {
            security_ack: "entry,https".into(),
            ..settings
        };
        let status = compute_security(&snapshot, &acked, true, false);
        assert_eq!(status["acknowledged"], true);
        assert_eq!(status["ackItems"][0], "entry");
    }

    fn bearer_json(method: &str, path: &str, token: &str, value: serde_json::Value) -> Request {
        let mut request = bearer(method, path, token);
        request.body = serde_json::to_vec(&value).unwrap();
        request
    }

    fn issue_admin(fixtures: &AuthFixtures) -> String {
        let auth = fixtures.handler.auth.as_ref().unwrap();
        auth.accounts
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .issue_admin()
            .token
    }

    #[test]
    fn account_credentials_and_password_check_endpoints() {
        let fixtures = auth_fixtures();
        let weak = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/account/password-check",
            &fixtures.session,
            serde_json::json!({"username": "admin", "password": "short"}),
        ));
        assert_eq!(weak.status, 200);
        assert_eq!(json_body(&weak)["ok"], false);
        assert_eq!(json_body(&weak)["code"], "tooShort");

        let strong = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/account/password-check",
            &fixtures.session,
            serde_json::json!({"username": "admin", "password": "Tide-Lamp-47-Oak"}),
        ));
        assert_eq!(strong.status, 200);
        assert_eq!(json_body(&strong)["ok"], true);

        let changed = fixtures.handler.handle(&bearer_json(
            "PUT",
            "/api/account",
            &fixtures.session,
            serde_json::json!({
                "oldPassword": DEFAULT_PASSWORD,
                "username": "owner",
                "newPassword": "Tide-Lamp-47-Oak"
            }),
        ));
        assert_eq!(
            changed.status,
            200,
            "{}",
            String::from_utf8_lossy(&changed.body)
        );
        assert_eq!(json_body(&changed)["ok"], true);
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/session", &fixtures.session))
                .status,
            401
        );

        let new_session = {
            let auth = fixtures.handler.auth.as_ref().unwrap();
            auth.accounts
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .login("1.2.3.4", "owner", "Tide-Lamp-47-Oak")
                .unwrap()
                .token
        };
        let session = fixtures
            .handler
            .handle(&bearer("GET", "/api/session", &new_session));
        assert_eq!(session.status, 200);
        assert_eq!(json_body(&session)["username"], "owner");

        assert_eq!(
            fixtures
                .handler
                .handle(&bearer_json(
                    "PUT",
                    "/api/account",
                    &fixtures.status_token,
                    serde_json::json!({"oldPassword": "x", "username": "x", "newPassword": "y"})
                ))
                .status,
            403
        );
    }

    #[test]
    fn password_login_endpoint_requires_passkey_and_password() {
        let fixtures = auth_fixtures();
        let initial = fixtures.handler.handle(&bearer(
            "GET",
            "/api/account/password-login",
            &fixtures.session,
        ));
        assert_eq!(
            json_body(&initial),
            serde_json::json!({"disabled": false, "passkeys": 0})
        );

        let without_key = fixtures.handler.handle(&bearer_json(
            "PUT",
            "/api/account/password-login",
            &fixtures.session,
            serde_json::json!({"password": DEFAULT_PASSWORD, "disabled": true}),
        ));
        assert_eq!(without_key.status, 400);

        {
            let auth = fixtures.handler.auth.as_ref().unwrap();
            auth.accounts
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .add_passkey(
                    DEFAULT_PASSWORD,
                    serde_json::json!({
                        "id": "cred-1",
                        "name": "test key",
                        "createdAt": "2026-01-01T00:00:00Z"
                    }),
                )
                .unwrap();
        }
        let disabled = fixtures.handler.handle(&bearer_json(
            "PUT",
            "/api/account/password-login",
            &fixtures.session,
            serde_json::json!({"password": DEFAULT_PASSWORD, "disabled": true}),
        ));
        assert_eq!(disabled.status, 200);
        assert_eq!(json_body(&disabled)["disabled"], true);

        let status = fixtures.handler.handle(&bearer(
            "GET",
            "/api/account/password-login",
            &fixtures.session,
        ));
        assert_eq!(
            json_body(&status),
            serde_json::json!({"disabled": true, "passkeys": 1})
        );

        let keys =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/account/passkeys", &fixtures.session));
        assert_eq!(keys.status, 200);
        assert_eq!(json_body(&keys)[0]["id"], "cred-1");
    }

    #[test]
    fn sessions_revoke_invalidates_sessions_but_not_api_tokens() {
        let fixtures = auth_fixtures();
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/status", &fixtures.status_token))
                .status,
            200
        );
        let response = fixtures.handler.handle(&bearer(
            "POST",
            "/api/account/sessions/revoke",
            &fixtures.session,
        ));
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["ok"], true);
        assert!(response
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("set-cookie")
                && value.contains("gately_token=")));

        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/session", &fixtures.session))
                .status,
            401
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/session", &fixtures.viewer))
                .status,
            401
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
                .handle(&bearer(
                    "POST",
                    "/api/account/sessions/revoke",
                    &fixtures.status_token
                ))
                .status,
            403
        );
    }

    #[test]
    fn user_management_endpoints_round_trip() {
        let fixtures = auth_fixtures();
        let initial =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/account/users", &fixtures.session));
        assert_eq!(initial.status, 200);
        assert_eq!(json_body(&initial).as_array().unwrap().len(), 1);

        let created = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/account/users",
            &fixtures.session,
            serde_json::json!({"username": "editor", "password": "Tide-Lamp-47-Oak"}),
        ));
        assert_eq!(created.status, 200);
        assert_eq!(json_body(&created).as_array().unwrap().len(), 2);

        let reset = fixtures.handler.handle(&bearer_json(
            "PUT",
            "/api/account/users/editor",
            &fixtures.session,
            serde_json::json!({"password": "Amber-Frost-73-River"}),
        ));
        assert_eq!(reset.status, 200);
        assert_eq!(json_body(&reset)["ok"], true);

        let deleted = fixtures.handler.handle(&bearer(
            "DELETE",
            "/api/account/users/editor",
            &fixtures.session,
        ));
        assert_eq!(deleted.status, 200);
        assert_eq!(json_body(&deleted).as_array().unwrap().len(), 1);

        assert_eq!(
            fixtures
                .handler
                .handle(&bearer_json(
                    "PUT",
                    "/api/account/users/missing",
                    &fixtures.session,
                    serde_json::json!({"password": "Tide-Lamp-47-Oak"})
                ))
                .status,
            404
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer(
                    "DELETE",
                    "/api/account/users/missing",
                    &fixtures.session
                ))
                .status,
            404
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/account/users", &fixtures.viewer))
                .status,
            403
        );
    }

    #[test]
    fn totp_endpoints_round_trip() {
        let fixtures = auth_fixtures();
        let initial =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/account/totp", &fixtures.session));
        assert_eq!(json_body(&initial), serde_json::json!({"enabled": false}));

        let early = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/account/totp/enable",
            &fixtures.session,
            serde_json::json!({"password": DEFAULT_PASSWORD, "code": "000000"}),
        ));
        assert_eq!(early.status, 400);

        let setup = fixtures.handler.handle(&bearer(
            "POST",
            "/api/account/totp/setup",
            &fixtures.session,
        ));
        assert_eq!(setup.status, 200);
        let body = json_body(&setup);
        let secret = body["secret"].as_str().unwrap().to_owned();
        assert!(!secret.is_empty());
        assert!(body["url"].as_str().unwrap().starts_with("otpauth://totp/"));

        let code = gately_auth::totp_code(&secret, unix_now() / gately_auth::TOTP_PERIOD).unwrap();
        let enabled = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/account/totp/enable",
            &fixtures.session,
            serde_json::json!({"password": DEFAULT_PASSWORD, "code": code}),
        ));
        assert_eq!(
            enabled.status,
            200,
            "{}",
            String::from_utf8_lossy(&enabled.body)
        );
        assert_eq!(json_body(&enabled)["ok"], true);

        let admin = issue_admin(&fixtures);
        let status = fixtures
            .handler
            .handle(&bearer("GET", "/api/account/totp", &admin));
        assert_eq!(json_body(&status), serde_json::json!({"enabled": true}));

        let code = gately_auth::totp_code(&secret, unix_now() / gately_auth::TOTP_PERIOD).unwrap();
        let disabled = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/account/totp/disable",
            &admin,
            serde_json::json!({"password": DEFAULT_PASSWORD, "code": code}),
        ));
        assert_eq!(
            disabled.status,
            200,
            "{}",
            String::from_utf8_lossy(&disabled.body)
        );

        let admin = issue_admin(&fixtures);
        let status = fixtures
            .handler
            .handle(&bearer("GET", "/api/account/totp", &admin));
        assert_eq!(json_body(&status), serde_json::json!({"enabled": false}));
    }

    #[test]
    fn security_ack_endpoint_persists_and_rejects_risk() {
        let fixtures = auth_fixtures();
        let risk = fixtures.handler.handle(&bearer_json(
            "PUT",
            "/api/system/security/ack",
            &fixtures.session,
            serde_json::json!({"acknowledged": true}),
        ));
        assert_eq!(risk.status, 400);

        let changed = fixtures.handler.handle(&bearer_json(
            "PUT",
            "/api/account",
            &fixtures.session,
            serde_json::json!({
                "oldPassword": DEFAULT_PASSWORD,
                "username": "owner",
                "newPassword": "Tide-Lamp-47-Oak"
            }),
        ));
        assert_eq!(changed.status, 200);
        let admin = issue_admin(&fixtures);
        let settings_view = fixtures
            .handler
            .handle(&bearer("GET", "/api/system/settings", &admin));
        assert_eq!(settings_view.status, 200);
        let mut settings = json_body(&settings_view);
        settings["safePath"] = serde_json::json!("/entry");
        let saved = fixtures.handler.handle(&bearer_json(
            "PUT",
            "/api/system/settings",
            &admin,
            settings,
        ));
        assert_eq!(
            saved.status,
            200,
            "{}",
            String::from_utf8_lossy(&saved.body)
        );

        let acknowledged = fixtures.handler.handle(&bearer_json(
            "PUT",
            "/entry/api/system/security/ack",
            &admin,
            serde_json::json!({"acknowledged": true}),
        ));
        assert_eq!(
            acknowledged.status,
            200,
            "{}",
            String::from_utf8_lossy(&acknowledged.body)
        );
        let body = json_body(&acknowledged);
        assert_eq!(body["level"], "warn");
        assert_eq!(body["acknowledged"], true);
        assert_eq!(body["ackItems"], serde_json::json!(["https", "twoFactor"]));

        let cleared = fixtures.handler.handle(&bearer_json(
            "PUT",
            "/entry/api/system/security/ack",
            &admin,
            serde_json::json!({"acknowledged": false}),
        ));
        assert_eq!(cleared.status, 200);
        assert_eq!(json_body(&cleared)["acknowledged"], false);
    }

    #[test]
    fn confirm_header_tracks_and_rolls_back_settings() {
        let _guard = applyhold_lock();
        let dir = temp_config_dir("confirm-rollback");
        let initial = gately_core::Settings::default();
        let bytes = serde_json::to_vec_pretty(&initial).unwrap();
        Store::open(&dir)
            .unwrap()
            .save_raw("gately", &bytes)
            .unwrap();
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());

        let mut body = json_body(&handler.handle(&Request::new("GET", "/api/system/settings")));
        body["listen"] = json!(":18081");
        let mut request = Request::new("PUT", "/api/system/settings");
        request
            .headers
            .push(("x-gately-confirm".into(), "1".into()));
        request.body = serde_json::to_vec(&body).unwrap();
        let response = handler.handle(&request);
        assert_eq!(response.status, 200);
        assert_eq!(read_config(&dir, "gately")["listen"], ":18081");

        let status = handler.handle(&Request::new("GET", "/api/system/confirm"));
        assert_eq!(status.status, 200);
        let status = json_body(&status);
        assert_eq!(status["enabled"], true);
        assert_eq!(status["timeout"], 90);
        assert_eq!(status["pending"]["configs"][0], "gately");
        assert!(status["pending"]["remaining"].as_i64().unwrap() > 0);

        let rollback = handler.handle(&Request::new("POST", "/api/system/confirm/rollback"));
        assert_eq!(rollback.status, 200);
        assert_eq!(json_body(&rollback)["ok"], true);
        assert_eq!(read_config(&dir, "gately")["listen"], ":16680");
        assert_eq!(
            json_body(&handler.handle(&Request::new("GET", "/api/system/confirm")))["pending"],
            Value::Null
        );
        assert_eq!(
            handler
                .handle(&Request::new("POST", "/api/system/confirm/rollback"))
                .status,
            409
        );
    }

    #[test]
    fn changeset_begin_check_apply_and_discard() {
        let _guard = applyhold_lock();
        gately_applyhold::drop();
        let dir = temp_config_dir("changeset");
        let store = Store::open(&dir).unwrap();
        store
            .save_raw(
                "gately",
                &serde_json::to_vec_pretty(&gately_core::Settings::default()).unwrap(),
            )
            .unwrap();
        store
            .save_raw(
                "portforward",
                br#"{"first":{"name":"demo","enable":true,"listenAddress":"192.0.2.1"}}"#,
            )
            .unwrap();
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());

        let mut body = json_body(&handler.handle(&Request::new("GET", "/api/system/settings")));
        body["listen"] = json!(":18081");
        let mut request = Request::new("PUT", "/api/system/settings");
        request
            .headers
            .push(("x-gately-confirm".into(), "1".into()));
        request.body = serde_json::to_vec(&body).unwrap();
        assert_eq!(handler.handle(&request).status, 200);

        let begin = handler.handle(&Request::new("POST", "/api/system/changeset/begin"));
        assert_eq!(begin.status, 200);
        assert_eq!(json_body(&begin)["configs"][0], "gately");
        assert_eq!(
            handler
                .handle(&Request::new("POST", "/api/system/changeset/begin"))
                .status,
            200
        );

        assert!(gately_applyhold::defer("portforward", "first", || {}));
        let check = handler.handle(&Request::new("POST", "/api/system/changeset/check"));
        assert_eq!(check.status, 200);
        let problems = json_body(&check)["problems"].as_array().unwrap().clone();
        let problem = problems
            .iter()
            .find(|item| item["key"] == "first")
            .expect("缺少不可用监听地址");
        assert_eq!(problem["module"], "portforward");
        assert_eq!(problem["name"], "demo");
        assert_eq!(problem["addr"], "192.0.2.1");
        assert!(!problem["error"].as_str().unwrap().is_empty());

        let apply = handler.handle(&Request::new("POST", "/api/system/changeset/apply"));
        assert_eq!(apply.status, 200);
        let applied = json_body(&apply);
        assert_eq!(applied["applied"], 1);
        assert_eq!(applied["confirm"], true);
        assert_eq!(applied["timeout"], 90);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while gately_applyhold::active() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!gately_applyhold::active(), "applyhold 未在 5 秒内释放");
        let status = json_body(&handler.handle(&Request::new("GET", "/api/system/confirm")));
        assert_eq!(status["pending"]["hold"], false);
        assert_eq!(status["hold"], Value::Null);

        assert_eq!(
            handler
                .handle(&Request::new("POST", "/api/system/changeset/begin"))
                .status,
            200
        );
        assert!(gately_applyhold::defer("portforward", "second", || {}));
        let discard = handler.handle(&Request::new("POST", "/api/system/changeset/discard"));
        assert_eq!(discard.status, 200);
        assert_eq!(json_body(&discard)["restart"], true);
        assert!(!gately_applyhold::active());
        assert!(gately_applyhold::pending().is_empty());

        let restarted = App::new(Options::new(&dir)).unwrap();
        assert_eq!(read_config(&dir, "gately")["listen"], ":16680");
        assert_eq!(restarted.confirm_view()["pending"], Value::Null);
        gately_applyhold::drop();
    }

    #[test]
    fn restart_endpoint_prepares_confirm_and_triggers_hook() {
        let _guard = applyhold_lock();
        let dir = temp_config_dir("restart-endpoint");
        Store::open(&dir)
            .unwrap()
            .save_raw(
                "gately",
                &serde_json::to_vec_pretty(&gately_core::Settings::default()).unwrap(),
            )
            .unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let handler =
            AppHandler::new(App::new(Options::new(&dir)).unwrap()).with_restart(move || {
                let _ = tx.send(());
            });

        let mut body = json_body(&handler.handle(&Request::new("GET", "/api/system/settings")));
        body["listen"] = json!(":18082");
        let mut request = Request::new("PUT", "/api/system/settings");
        request
            .headers
            .push(("x-gately-confirm".into(), "1".into()));
        request.body = serde_json::to_vec(&body).unwrap();
        assert_eq!(handler.handle(&request).status, 200);

        let mut restart = Request::new("POST", "/api/system/restart");
        restart
            .headers
            .push(("x-gately-confirm".into(), "1".into()));
        let response = handler.handle(&restart);
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["ok"], true);
        let status = json_body(&handler.handle(&Request::new("GET", "/api/system/confirm")));
        assert_eq!(status["pending"]["waitRestart"], true);
        assert_eq!(status["pending"]["remaining"], 90);
        assert!(rx.recv_timeout(std::time::Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn confirm_socket_requires_upgrade_and_reports_status() {
        let _guard = applyhold_lock();
        let dir = temp_config_dir("confirm-socket");
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());
        assert_eq!(
            handler
                .handle(&Request::new("GET", "/api/system/confirm/connect"))
                .status,
            400
        );

        let mut request = Request::new("GET", "/api/system/confirm/connect");
        request.headers = vec![
            ("upgrade".into(), "websocket".into()),
            ("connection".into(), "Upgrade".into()),
            (
                "sec-websocket-key".into(),
                "dGhlIHNhbXBsZSBub25jZQ==".into(),
            ),
            ("sec-websocket-version".into(), "13".into()),
        ];
        let response = handler.handle(&request);
        assert_eq!(response.status, 101);
        assert!(response.headers.iter().any(|(name, value)| name
            .eq_ignore_ascii_case("x-gately-websocket")
            && value == "confirm"));
        assert_eq!(json_body(&response), json!({"status": "none"}));

        {
            let shared = handler.app();
            let mut app = shared.lock().unwrap_or_else(|error| error.into_inner());
            app.begin_confirm(HashMap::from([(
                "gately".to_owned(),
                Some("{}".to_owned()),
            )]))
            .unwrap();
            app.mark_confirm_rollback().unwrap();
        }
        let response = handler.handle(&request);
        assert_eq!(json_body(&response)["status"], "rollingBack");
    }

    #[test]
    fn history_list_diff_and_restore_round_trip() {
        let _guard = applyhold_lock();
        let dir = temp_config_dir("history");
        let store = Store::open(&dir).unwrap().with_history(30);
        store
            .save_raw(
                "gately",
                &serde_json::to_vec_pretty(&json!({"listen": ":16680"})).unwrap(),
            )
            .unwrap();
        store
            .save_raw(
                "gately",
                &serde_json::to_vec_pretty(&json!({"listen": ":18081"})).unwrap(),
            )
            .unwrap();
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());

        let list = handler.handle(&Request::new("GET", "/api/history"));
        assert_eq!(list.status, 200);
        let entries = json_body(&list).as_array().unwrap().clone();
        let gately = entries
            .iter()
            .find(|entry| entry["name"] == "gately")
            .expect("缺少 gately 历史");
        let versions = gately["versions"].as_array().unwrap();
        assert!(!versions.is_empty());
        let id = versions[0]["id"].as_str().unwrap().to_owned();
        assert!(!versions[0]["time"].as_str().unwrap().is_empty());

        let diff = handler.handle(&Request::new(
            "GET",
            format!("/api/history/gately/{id}/diff"),
        ));
        assert_eq!(diff.status, 200);
        let lines = json_body(&diff)["lines"].as_array().unwrap().clone();
        assert!(lines.iter().any(|line| line["op"] == "-"));
        assert!(lines.iter().any(|line| line["op"] == "+"));

        let restore = handler.handle(&Request::new(
            "POST",
            format!("/api/history/gately/{id}/restore"),
        ));
        assert_eq!(restore.status, 200);
        assert_eq!(json_body(&restore)["ok"], true);
        assert_eq!(read_config(&dir, "gately")["listen"], ":16680");
    }

    #[test]
    fn confirm_and_history_routes_reject_readonly_and_tokens() {
        let fixtures = auth_fixtures();
        for path in [
            "/api/system/confirm",
            "/api/system/confirm/connect",
            "/api/history",
        ] {
            assert_eq!(
                fixtures
                    .handler
                    .handle(&bearer("GET", path, &fixtures.viewer))
                    .status,
                403
            );
            assert_eq!(
                fixtures
                    .handler
                    .handle(&bearer("GET", path, &fixtures.status_token))
                    .status,
                403
            );
        }
        for token in [&fixtures.viewer, &fixtures.status_token] {
            for path in [
                "/api/system/confirm/rollback",
                "/api/system/restart",
                "/api/system/changeset/begin",
                "/api/system/changeset/check",
                "/api/system/changeset/apply",
                "/api/system/changeset/discard",
            ] {
                assert_eq!(
                    fixtures.handler.handle(&bearer("POST", path, token)).status,
                    403,
                    "{path} 不应允许只读会话或 API 令牌访问"
                );
            }
        }
    }

    const PASSKEY_HOST: &str = "example.com:8443";
    const PASSKEY_ORIGIN: &str = "https://example.com:8443";

    fn with_passkey_host(request: &mut Request) {
        request
            .headers
            .push(("host".into(), PASSKEY_HOST.to_owned()));
        request
            .headers
            .push(("x-forwarded-for".into(), "1.2.3.4".to_owned()));
    }

    fn passkey_bearer(method: &str, path: &str, token: &str) -> Request {
        let mut request = bearer(method, path, token);
        with_passkey_host(&mut request);
        request
    }

    fn passkey_bearer_json(
        method: &str,
        path: &str,
        token: &str,
        value: serde_json::Value,
    ) -> Request {
        let mut request = bearer_json(method, path, token, value);
        with_passkey_host(&mut request);
        request
    }

    fn passkey_public(method: &str, path: &str) -> Request {
        let mut request = Request::new(method, path);
        with_passkey_host(&mut request);
        request
    }

    fn passkey_public_json(method: &str, path: &str, value: serde_json::Value) -> Request {
        let mut request = Request::new(method, path);
        request.body = serde_json::to_vec(&value).unwrap();
        with_passkey_host(&mut request);
        request
    }

    fn cookie_token(response: &Response) -> String {
        let header = response
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
            .unwrap();
        header
            .1
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1
            .to_owned()
    }

    #[test]
    fn passkey_endpoints_lifecycle_and_permissions() {
        let fixtures = auth_fixtures();
        let key = SoftKey::new();

        let begin = fixtures
            .handler
            .handle(&passkey_public("POST", "/api/login/passkey/begin"));
        assert_eq!(begin.status, 400);
        assert_eq!(json_body(&begin)["error"], "尚未注册 Passkey");

        let list = fixtures.handler.handle(&passkey_bearer(
            "GET",
            "/api/account/passkeys",
            &fixtures.session,
        ));
        assert_eq!(list.status, 200);
        assert_eq!(json_body(&list), json!([]));

        let begin = fixtures.handler.handle(&passkey_bearer(
            "POST",
            "/api/account/passkeys/begin",
            &fixtures.session,
        ));
        assert_eq!(begin.status, 200);
        let begin_body = json_body(&begin);
        assert_eq!(begin_body["challenge"].as_str().unwrap().len(), 43);
        assert_eq!(begin_body["rp"]["id"], "example.com");
        assert_eq!(begin_body["rp"]["name"], "Gately");
        assert_eq!(begin_body["user"]["name"], "admin");
        assert_eq!(begin_body["user"]["displayName"], "admin");
        assert_eq!(begin_body["pubKeyCredParams"][0]["type"], "public-key");
        assert_eq!(begin_body["pubKeyCredParams"][0]["alg"], -7);
        assert_eq!(
            begin_body["authenticatorSelection"]["residentKey"],
            "required"
        );
        assert_eq!(
            begin_body["authenticatorSelection"]["userVerification"],
            "required"
        );
        assert_eq!(begin_body["attestation"], "none");
        assert_eq!(begin_body["timeout"], 120000);
        assert_eq!(begin_body["excludeCredentials"], json!([]));
        let registration_challenge = begin_body["challenge"].as_str().unwrap().to_owned();
        let credential = key.registration(&registration_challenge, PASSKEY_ORIGIN, PASSKEY_HOST);

        let wrong_password = fixtures.handler.handle(&passkey_bearer_json(
            "POST",
            "/api/account/passkeys",
            &fixtures.session,
            json!({
                "name": "desk",
                "password": "wrong-password",
                "challenge": registration_challenge,
                "credential": credential,
            }),
        ));
        assert_eq!(wrong_password.status, 400);
        let replayed_challenge = fixtures.handler.handle(&passkey_bearer_json(
            "POST",
            "/api/account/passkeys",
            &fixtures.session,
            json!({
                "name": "desk",
                "password": DEFAULT_PASSWORD,
                "challenge": registration_challenge,
                "credential": credential,
            }),
        ));
        assert_eq!(replayed_challenge.status, 400);
        assert_eq!(
            json_body(&replayed_challenge)["error"],
            "挑战已过期，请重新开始"
        );

        let begin = fixtures.handler.handle(&passkey_bearer(
            "POST",
            "/api/account/passkeys/begin",
            &fixtures.session,
        ));
        let registration_challenge = json_body(&begin)["challenge"].as_str().unwrap().to_owned();
        let credential = key.registration(&registration_challenge, PASSKEY_ORIGIN, PASSKEY_HOST);
        let registered = fixtures.handler.handle(&passkey_bearer_json(
            "POST",
            "/api/account/passkeys",
            &fixtures.session,
            json!({
                "name": "desk",
                "password": DEFAULT_PASSWORD,
                "challenge": registration_challenge,
                "credential": credential,
            }),
        ));
        assert_eq!(
            registered.status,
            200,
            "{}",
            String::from_utf8_lossy(&registered.body)
        );
        let stored = json_body(&registered);
        assert_eq!(stored.as_array().unwrap().len(), 1);
        assert_eq!(stored[0]["name"], "desk");
        assert_eq!(stored[0]["id"], credential["id"]);
        let credential_id = stored[0]["id"].as_str().unwrap().to_owned();

        let login_begin = fixtures
            .handler
            .handle(&passkey_public("POST", "/api/login/passkey/begin"));
        assert_eq!(login_begin.status, 200);
        let login_body = json_body(&login_begin);
        assert_eq!(login_body["rpId"], "example.com");
        assert_eq!(login_body["userVerification"], "required");
        assert_eq!(login_body["timeout"], 120000);
        assert_eq!(login_body["allowCredentials"], json!([]));
        let login_challenge = login_body["challenge"].as_str().unwrap().to_owned();
        let assertion = key.assertion(&login_challenge, PASSKEY_ORIGIN, PASSKEY_HOST, 1);
        let finish_request = passkey_public_json(
            "POST",
            "/api/login/passkey/finish",
            json!({"challenge": login_challenge, "credential": assertion}),
        );
        let finished = fixtures.handler.handle(&finish_request);
        assert_eq!(
            finished.status,
            200,
            "{}",
            String::from_utf8_lossy(&finished.body)
        );
        let login_body = json_body(&finished);
        assert_eq!(login_body["username"], "admin");
        assert!(login_body["expires"].as_str().unwrap().ends_with('Z'));
        let cookie = finished
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
            .unwrap()
            .1
            .clone();
        assert!(cookie.starts_with(&format!("{COOKIE_NAME}=")));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
        assert!(cookie.contains("Expires="));
        let issued = cookie_token(&finished);
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/session", &issued))
                .status,
            200
        );

        let replayed = fixtures.handler.handle(&finish_request);
        assert_eq!(replayed.status, 400);
        assert_eq!(json_body(&replayed)["error"], "挑战已过期，请重新开始");

        let delete_path = format!("/api/account/passkeys/{credential_id}");
        for token in [&fixtures.viewer, &fixtures.status_token] {
            assert_eq!(
                fixtures
                    .handler
                    .handle(&bearer("GET", "/api/account/passkeys", token))
                    .status,
                403
            );
            assert_eq!(
                fixtures
                    .handler
                    .handle(&bearer("POST", "/api/account/passkeys/begin", token))
                    .status,
                403
            );
            assert_eq!(
                fixtures
                    .handler
                    .handle(&passkey_bearer_json(
                        "DELETE",
                        &delete_path,
                        token,
                        json!({"password": DEFAULT_PASSWORD}),
                    ))
                    .status,
                403
            );
        }
        let mut anonymous = Request::new("GET", "/api/account/passkeys");
        with_passkey_host(&mut anonymous);
        assert_eq!(fixtures.handler.handle(&anonymous).status, 401);

        let deleted = fixtures.handler.handle(&passkey_bearer_json(
            "DELETE",
            &delete_path,
            &fixtures.session,
            json!({"password": DEFAULT_PASSWORD}),
        ));
        assert_eq!(deleted.status, 200);
        assert_eq!(json_body(&deleted), json!([]));
        let begin = fixtures
            .handler
            .handle(&passkey_public("POST", "/api/login/passkey/begin"));
        assert_eq!(begin.status, 400);
    }

    #[test]
    fn audit_writer_records_passkey_login_success_and_failure() {
        let fixtures = auth_fixtures();
        let key = SoftKey::new();

        let reg_begin = fixtures.handler.handle(&passkey_bearer(
            "POST",
            "/api/account/passkeys/begin",
            &fixtures.session,
        ));
        assert_eq!(reg_begin.status, 200);
        let reg_challenge = json_body(&reg_begin)["challenge"]
            .as_str()
            .unwrap()
            .to_owned();
        let credential = key.registration(&reg_challenge, PASSKEY_ORIGIN, PASSKEY_HOST);
        let registered = fixtures.handler.handle(&passkey_bearer_json(
            "POST",
            "/api/account/passkeys",
            &fixtures.session,
            json!({
                "name": "audit",
                "password": DEFAULT_PASSWORD,
                "challenge": reg_challenge,
                "credential": credential,
            }),
        ));
        assert_eq!(registered.status, 200);

        let bad_begin = fixtures
            .handler
            .handle(&passkey_public("POST", "/api/login/passkey/begin"));
        assert_eq!(bad_begin.status, 200);
        let bad_challenge = json_body(&bad_begin)["challenge"]
            .as_str()
            .unwrap()
            .to_owned();
        let bad_finish = fixtures.handler.handle(&passkey_public_json(
            "POST",
            "/api/login/passkey/finish",
            json!({"challenge": bad_challenge, "credential": {"id": "missing"}}),
        ));
        assert_eq!(bad_finish.status, 401);

        let ok_begin = fixtures
            .handler
            .handle(&passkey_public("POST", "/api/login/passkey/begin"));
        assert_eq!(ok_begin.status, 200);
        let ok_challenge = json_body(&ok_begin)["challenge"]
            .as_str()
            .unwrap()
            .to_owned();
        let assertion = key.assertion(&ok_challenge, PASSKEY_ORIGIN, PASSKEY_HOST, 1);
        let finished = fixtures.handler.handle(&passkey_public_json(
            "POST",
            "/api/login/passkey/finish",
            json!({"challenge": ok_challenge, "credential": assertion}),
        ));
        assert_eq!(finished.status, 200);

        let body = json_body(&fixtures.handler.handle(&audit_bearer_request(
            "category=login&q=passkey&limit=10",
            &fixtures.session,
        )));
        assert_eq!(body["total"], 2);
        let entries = body["entries"].as_array().unwrap();
        let failure = entries
            .iter()
            .find(|entry| entry["status"].as_i64() == Some(401))
            .unwrap();
        assert_eq!(failure["actor"], "admin");
        assert_eq!(failure["ip"], "1.2.3.4");
        assert_eq!(failure["path"], "/api/login/passkey/finish");
        assert_eq!(failure["method"], "POST");
        assert!(!failure["detail"].as_str().unwrap().is_empty());
        let success = entries
            .iter()
            .find(|entry| entry["status"].as_i64() == Some(200))
            .unwrap();
        assert_eq!(success["actor"], "admin");
        assert_eq!(success["detail"], "Passkey 登录");
        assert_eq!(success["path"], "/api/login/passkey/finish");
        assert_eq!(success["method"], "POST");
    }

    #[test]
    fn passkey_name_validation_and_challenge_limits() {
        let fixtures = auth_fixtures();
        let key = SoftKey::new();

        let begin = fixtures.handler.handle(&passkey_bearer(
            "POST",
            "/api/account/passkeys/begin",
            &fixtures.session,
        ));
        let challenge = json_body(&begin)["challenge"].as_str().unwrap().to_owned();
        let credential = key.registration(&challenge, PASSKEY_ORIGIN, PASSKEY_HOST);
        let too_long = fixtures.handler.handle(&passkey_bearer_json(
            "POST",
            "/api/account/passkeys",
            &fixtures.session,
            json!({
                "name": "x".repeat(41),
                "password": DEFAULT_PASSWORD,
                "challenge": challenge.clone(),
                "credential": credential.clone(),
            }),
        ));
        assert_eq!(too_long.status, 400);
        assert_eq!(json_body(&too_long)["error"], "名称过长");
        let expired = fixtures.handler.handle(&passkey_bearer_json(
            "POST",
            "/api/account/passkeys",
            &fixtures.session,
            json!({
                "name": "ok",
                "password": DEFAULT_PASSWORD,
                "challenge": challenge,
                "credential": credential.clone(),
            }),
        ));
        assert_eq!(expired.status, 400);
        assert_eq!(json_body(&expired)["error"], "挑战已过期，请重新开始");

        let begin = fixtures.handler.handle(&passkey_bearer(
            "POST",
            "/api/account/passkeys/begin",
            &fixtures.session,
        ));
        let challenge = json_body(&begin)["challenge"].as_str().unwrap().to_owned();
        let credential = key.registration(&challenge, PASSKEY_ORIGIN, PASSKEY_HOST);
        let registered = fixtures.handler.handle(&passkey_bearer_json(
            "POST",
            "/api/account/passkeys",
            &fixtures.session,
            json!({
                "password": DEFAULT_PASSWORD,
                "challenge": challenge,
                "credential": credential,
            }),
        ));
        assert_eq!(registered.status, 200);
        assert_eq!(json_body(&registered)[0]["name"], "Passkey");

        let begin = fixtures.handler.handle(&passkey_bearer(
            "POST",
            "/api/account/passkeys/begin",
            &fixtures.session,
        ));
        assert_eq!(
            json_body(&begin)["excludeCredentials"][0]["id"],
            credential["id"]
        );

        for _ in 0..16 {
            let response = fixtures
                .handler
                .handle(&passkey_public("POST", "/api/login/passkey/begin"));
            assert_eq!(response.status, 200);
        }
        let limited = fixtures
            .handler
            .handle(&passkey_public("POST", "/api/login/passkey/begin"));
        assert_eq!(limited.status, 429);
        assert_eq!(json_body(&limited)["error"], "请求过于频繁，请稍后再试");
        assert_eq!(
            fixtures
                .handler
                .handle(&passkey_bearer(
                    "POST",
                    "/api/account/passkeys/begin",
                    &fixtures.session,
                ))
                .status,
            200
        );
    }

    // ---------- 自检端点测试：全部通过注入依赖完成，不发公网请求、不绑定特权端口 ----------

    fn fake_deps() -> SelfCheckDeps {
        SelfCheckDeps {
            lookup_ip: Arc::new(|family| match family {
                IpFamily::V4 => Ok("203.0.113.7".parse().unwrap()),
                IpFamily::V6 => Err("ipv6 查询失败".to_owned()),
            }),
            clock_skew: Arc::new(|| Some(3)),
            port_bind: Arc::new(|_| PortBindState::Ok),
            interfaces: Arc::new(Vec::new),
        }
    }

    fn deps_with(
        v4: Result<IpAddr, String>,
        v6: Result<IpAddr, String>,
        skew: Option<i64>,
        ports: PortBindState,
        ifaces: Vec<IfaceAddr>,
    ) -> SelfCheckDeps {
        SelfCheckDeps {
            lookup_ip: Arc::new(move |family| match family {
                IpFamily::V4 => v4.clone(),
                IpFamily::V6 => v6.clone(),
            }),
            clock_skew: Arc::new(move || skew),
            port_bind: Arc::new(move |_| ports.clone()),
            interfaces: Arc::new(move || ifaces.clone()),
        }
    }

    #[test]
    fn selfcheck_result_serializes_as_camel_case_json() {
        let result = CheckResult::with_param("port.80", CHECK_INFO, "state", "inuse");
        let json = check_result_json(&result);
        assert_eq!(json["id"], "port.80");
        assert_eq!(json["status"], "info");
        assert_eq!(json["params"]["state"], "inuse");
        let omitted = check_result_json(&CheckResult::ok("net.direct"));
        assert!(omitted.get("params").is_none());
    }

    #[test]
    fn selfcheck_public_ip_ok_and_missing_ipv6() {
        let app = App::new(Options::new(temp_config_dir("selfcheck-ips"))).unwrap();
        let mut app = app;
        app.selfcheck_deps = fake_deps();
        let results = run_self_check(&app);
        let v4 = results
            .iter()
            .find(|item| item.id() == "net.publicIPv4")
            .unwrap();
        assert_eq!(v4.status(), CHECK_OK);
        assert_eq!(v4.params().unwrap()["ip"], "203.0.113.7");
        let v6 = results
            .iter()
            .find(|item| item.id() == "net.publicIPv6")
            .unwrap();
        assert_eq!(v6.status(), CHECK_INFO);
        assert!(v6.params().is_none());
    }

    #[test]
    fn selfcheck_public_ip_failure_is_fail() {
        let mut app = App::new(Options::new(temp_config_dir("selfcheck-ipfail"))).unwrap();
        app.selfcheck_deps = deps_with(
            Err("查询失败".to_owned()),
            Err("无 IPv6".to_owned()),
            None,
            PortBindState::Ok,
            Vec::new(),
        );
        let results = run_self_check(&app);
        let v4 = results
            .iter()
            .find(|item| item.id() == "net.publicIPv4")
            .unwrap();
        assert_eq!(v4.status(), CHECK_FAIL);
        assert_eq!(v4.params().unwrap()["error"], "查询失败");
        assert_eq!(
            results
                .iter()
                .find(|item| item.id() == "net.publicIPv6")
                .unwrap()
                .status(),
            CHECK_INFO
        );
    }

    fn iface(name: &str, addrs: &[&str]) -> IfaceAddr {
        IfaceAddr {
            name: name.to_owned(),
            addrs: addrs.iter().map(|addr| addr.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn selfcheck_nat_direct_and_direct6() {
        let ifaces = vec![iface("eth0", &["203.0.113.7", "2001:db8::1"])];
        let results = nat_checks(&ifaces, "203.0.113.7", "2001:db8::1");
        assert!(results
            .iter()
            .any(|item| item.id() == "net.direct" && item.status() == CHECK_OK));
        assert!(results
            .iter()
            .any(|item| item.id() == "net.direct6" && item.status() == CHECK_OK));
        assert!(!results.iter().any(|item| item.id() == "net.behindNat"));
    }

    #[test]
    fn selfcheck_nat_cgnat_is_warn() {
        let ifaces = vec![iface("eth0", &["100.64.3.9", "10.0.0.2"])];
        let results = nat_checks(&ifaces, "198.51.100.8", "");
        assert!(results
            .iter()
            .any(|item| item.id() == "net.behindNat" && item.status() == CHECK_INFO));
        let cgnat = results
            .iter()
            .find(|item| item.id() == "net.cgnat")
            .unwrap();
        assert_eq!(cgnat.status(), CHECK_WARN);
        assert_eq!(cgnat.params().unwrap()["ip"], "100.64.3.9");
    }

    #[test]
    fn selfcheck_nat_overlay_interfaces_are_ignored() {
        assert!(is_overlay_iface(&iface("tailscale0", &["100.64.0.1"])));
        assert!(is_overlay_iface(&iface("zt0", &["100.100.0.1"])));
        assert!(is_overlay_iface(&iface("utun3", &[])));
        assert!(is_overlay_iface(&iface("eth9", &["fd7a:115c:a1e0::1"])));
        assert!(!is_overlay_iface(&iface("eth0", &["100.64.0.1"])));
        let results = nat_checks(&[iface("tailscale0", &["100.64.0.1"])], "198.51.100.8", "");
        assert!(!results.iter().any(|item| item.id() == "net.cgnat"));
        assert!(results.iter().any(|item| item.id() == "net.behindNat"));
    }

    #[test]
    fn selfcheck_nat_behind_nat_without_cgnat() {
        let results = nat_checks(&[iface("eth0", &["192.168.1.20"])], "198.51.100.8", "");
        let nat = results
            .iter()
            .find(|item| item.id() == "net.behindNat")
            .unwrap();
        assert_eq!(nat.status(), CHECK_INFO);
        assert_eq!(nat.params().unwrap()["ip"], "198.51.100.8");
        assert!(nat_checks(&[], "", "").is_empty());
    }

    #[test]
    fn selfcheck_clock_status_boundary() {
        let ok = clock_result(Some(60));
        assert_eq!(ok.status(), CHECK_OK);
        assert_eq!(ok.params().unwrap()["seconds"], "60");
        let warn = clock_result(Some(61));
        assert_eq!(warn.status(), CHECK_WARN);
        assert_eq!(clock_result(None).status(), CHECK_INFO);
    }

    #[test]
    fn selfcheck_http_date_parsing() {
        assert_eq!(
            parse_http_date("Sun, 06 Nov 1994 08:49:37 GMT"),
            Some(784_111_777)
        );
        assert_eq!(parse_http_date("not a date"), None);
        assert_eq!(parse_http_date("Sun, 06 Foo 1994 08:49:37 GMT"), None);
        assert_eq!(parse_http_date("Sun, 06 Nov 1994 08:49:37 UTC"), None);
    }

    #[test]
    fn selfcheck_extract_public_ip_from_response_body() {
        let body = "ip=<html>203.0.113.9</html> 10.0.0.4";
        assert_eq!(
            extract_public_ip(body, IpFamily::V4),
            Some("203.0.113.9".parse().unwrap())
        );
        assert_eq!(
            extract_public_ip("2001:db8::5 2606:4700::1111", IpFamily::V6),
            Some("2606:4700::1111".parse().unwrap())
        );
        assert_eq!(extract_public_ip("garbage", IpFamily::V4), None);
    }

    #[test]
    fn selfcheck_port_states() {
        assert_eq!(port_result(80, PortBindState::Ok).status(), CHECK_OK);
        let inuse = port_result(80, PortBindState::InUse);
        assert_eq!(inuse.status(), CHECK_INFO);
        assert_eq!(inuse.params().unwrap()["state"], "inuse");
        let denied = port_result(443, PortBindState::Denied);
        assert_eq!(denied.status(), CHECK_WARN);
        assert_eq!(denied.params().unwrap()["state"], "denied");
        let error = port_result(443, PortBindState::Error("oops".to_owned()));
        assert_eq!(error.status(), CHECK_WARN);
        assert_eq!(error.params().unwrap()["error"], "oops");
    }

    #[test]
    fn selfcheck_summary_keyword_detection() {
        assert!(summary_has_issue("防火墙 未生效"));
        assert!(summary_has_issue("规则异常: 2"));
        assert!(summary_has_issue("签发失败"));
        assert!(summary_has_issue("WARN: something"));
        assert!(!summary_has_issue("证书: 3"));
    }

    struct SelfCheckModule {
        seen: Arc<Mutex<Vec<String>>>,
        summary: String,
    }

    impl Module for SelfCheckModule {
        fn id(&self) -> &'static str {
            "testcheck"
        }
        fn title(&self) -> &'static str {
            "测试模块"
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
        fn as_self_checker(&self) -> Option<&dyn SelfChecker> {
            Some(self)
        }
        fn as_summarizer(&self) -> Option<&dyn Summarizer> {
            Some(self)
        }
    }

    impl SelfChecker for SelfCheckModule {
        fn self_check(&self, env: &CheckEnv) -> Vec<CheckResult> {
            self.seen
                .lock()
                .unwrap()
                .push(format!("{}|{}", env.public_ipv4(), env.public_ipv6()));
            vec![CheckResult::with_param(
                "test.module",
                CHECK_OK,
                "ip",
                env.public_ipv4(),
            )]
        }
    }

    impl Summarizer for SelfCheckModule {
        fn summary(&self) -> String {
            self.summary.clone()
        }
    }

    fn module_app(summary: &str, disabled: bool) -> (App, Arc<Mutex<Vec<String>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let mut opts = Options::new(temp_config_dir("selfcheck-module"));
        if disabled {
            opts.settings = Some(gately_core::Settings {
                disabled_modules: vec!["testcheck".to_owned()],
                ..gately_core::Settings::default()
            });
        }
        opts.modules = vec![Box::new(SelfCheckModule {
            seen: Arc::clone(&seen),
            summary: summary.to_owned(),
        })];
        let mut app = App::new(opts).unwrap();
        app.selfcheck_deps = deps_with(
            Ok("203.0.113.7".parse().unwrap()),
            Err(String::new()),
            Some(0),
            PortBindState::Ok,
            Vec::new(),
        );
        (app, seen)
    }

    #[test]
    fn selfcheck_aggregates_module_checker_and_summary() {
        let (app, seen) = module_app("防火墙 未生效", false);
        let results = run_self_check(&app);
        let module = results
            .iter()
            .find(|item| item.id() == "test.module")
            .unwrap();
        assert_eq!(module.status(), CHECK_OK);
        assert_eq!(module.params().unwrap()["ip"], "203.0.113.7");
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            &["203.0.113.7|".to_owned()]
        );
        let summary = results
            .iter()
            .find(|item| item.id() == "module.summary")
            .unwrap();
        assert_eq!(summary.status(), CHECK_WARN);
        assert_eq!(summary.params().unwrap()["module"], "测试模块");
        assert_eq!(summary.params().unwrap()["summary"], "防火墙 未生效");
    }

    #[test]
    fn selfcheck_skips_disabled_modules() {
        let (app, seen) = module_app("未生效", true);
        let results = run_self_check(&app);
        assert!(!results.iter().any(|item| item.id() == "test.module"));
        assert!(!results.iter().any(|item| item.id() == "module.summary"));
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn selfcheck_endpoint_requires_login_session() {
        let fixtures = auth_fixtures();
        fixtures.handler.set_selfcheck_deps(fake_deps());
        assert_eq!(
            fixtures
                .handler
                .handle(&Request::new("POST", "/api/system/selfcheck"))
                .status,
            401
        );
        let denied = fixtures.handler.handle(&bearer(
            "POST",
            "/api/system/selfcheck",
            &fixtures.status_token,
        ));
        assert_eq!(denied.status, 403);
        assert!(String::from_utf8_lossy(&denied.body).contains("登录会话"));
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("POST", "/api/system/selfcheck", &fixtures.viewer))
                .status,
            403
        );
        let ok =
            fixtures
                .handler
                .handle(&bearer("POST", "/api/system/selfcheck", &fixtures.session));
        assert_eq!(ok.status, 200);
    }

    #[test]
    fn selfcheck_endpoint_returns_results_array() {
        let fixtures = auth_fixtures();
        fixtures.handler.set_selfcheck_deps(fake_deps());
        let response =
            fixtures
                .handler
                .handle(&bearer("POST", "/api/system/selfcheck", &fixtures.session));
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        let results = body["results"].as_array().unwrap();
        // 公网 IPv4 + IPv6 + behindNat + 时钟 + 两个端口 = 6 项框架检查。
        assert_eq!(results.len(), 6);
        assert_eq!(results[0]["id"], "net.publicIPv4");
        assert_eq!(results[0]["status"], "ok");
        assert_eq!(results[0]["params"]["ip"], "203.0.113.7");
        assert_eq!(results[1]["id"], "net.publicIPv6");
        assert_eq!(results[1]["status"], "info");
        assert!(results[1].get("params").is_none());
        assert!(results
            .iter()
            .any(|item| item["id"] == "time.clock" && item["status"] == "ok"));
        assert!(results
            .iter()
            .any(|item| item["id"] == "port.80" && item["status"] == "ok"));
        assert!(results
            .iter()
            .any(|item| item["id"] == "port.443" && item["status"] == "ok"));
    }

    #[test]
    fn selfcheck_end_to_end_result_shapes_with_injected_states() {
        let mut app = App::new(Options::new(temp_config_dir("selfcheck-shapes"))).unwrap();
        app.selfcheck_deps = deps_with(
            Ok("198.51.100.8".parse().unwrap()),
            Ok("2001:db8::1".parse().unwrap()),
            Some(120),
            PortBindState::InUse,
            vec![iface("eth0", &["100.64.2.3"])],
        );
        let results = run_self_check(&app);
        assert!(results
            .iter()
            .any(|item| item.id() == "net.cgnat" && item.status() == CHECK_WARN));
        assert!(results
            .iter()
            .any(|item| item.id() == "time.clock" && item.status() == CHECK_WARN));
        assert_eq!(
            results
                .iter()
                .find(|item| item.id() == "port.80")
                .unwrap()
                .params()
                .unwrap()["state"],
            "inuse"
        );
        assert_eq!(
            results
                .iter()
                .find(|item| item.id() == "port.443")
                .unwrap()
                .params()
                .unwrap()["state"],
            "inuse"
        );
    }

    // ---------- public-ip / onboarding 端点测试：查询一律走注入的假 lookup_ip ----------

    fn counting_deps(
        v4: Result<IpAddr, String>,
        v6: Result<IpAddr, String>,
        calls: Arc<AtomicUsize>,
    ) -> SelfCheckDeps {
        SelfCheckDeps {
            lookup_ip: Arc::new(move |family| {
                calls.fetch_add(1, Ordering::SeqCst);
                match family {
                    IpFamily::V4 => v4.clone(),
                    IpFamily::V6 => v6.clone(),
                }
            }),
            clock_skew: Arc::new(|| Some(0)),
            port_bind: Arc::new(|_| PortBindState::Ok),
            interfaces: Arc::new(Vec::new),
        }
    }

    #[test]
    fn public_ip_get_empty_cache_returns_empty_object() {
        let fixtures = auth_fixtures();
        let response =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/public-ip", &fixtures.session));
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response), json!({}));
    }

    #[test]
    fn public_ip_refresh_records_ok_and_per_family_errors() {
        let fixtures = auth_fixtures();
        fixtures.handler.set_selfcheck_deps(fake_deps());
        let response =
            fixtures
                .handler
                .handle(&bearer("POST", "/api/system/public-ip", &fixtures.session));
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body["ipv4"], "203.0.113.7");
        assert!(body.get("ipv6").is_none());
        assert_eq!(body["errors"]["ipv6"], "ipv6 查询失败");
        assert!(body["checkedAt"].as_str().unwrap().ends_with('Z'));

        // GET 纯读缓存，结果相同且不再查询。
        let cached =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/public-ip", &fixtures.session));
        assert_eq!(cached.status, 200);
        assert_eq!(json_body(&cached), body);
    }

    #[test]
    fn public_ip_result_serialization_matches_go_omitempty() {
        let result = public_ip_result(Err("v4 失败".to_owned()), Err("v6 失败".to_owned()));
        let body = serde_json::to_value(&result).unwrap();
        assert!(body.get("ipv4").is_none());
        assert!(body.get("ipv6").is_none());
        assert_eq!(body["errors"]["ipv4"], "v4 失败");
        assert_eq!(body["errors"]["ipv6"], "v6 失败");
        assert_eq!(
            serde_json::to_value(PublicIPResult::default()).unwrap(),
            json!({})
        );
    }

    #[test]
    fn public_ip_refresh_dedups_within_ten_seconds() {
        let fixtures = auth_fixtures();
        let calls = Arc::new(AtomicUsize::new(0));
        fixtures.handler.set_selfcheck_deps(counting_deps(
            Ok("198.51.100.8".parse().unwrap()),
            Ok("2001:db8::1".parse().unwrap()),
            Arc::clone(&calls),
        ));
        let first =
            fixtures
                .handler
                .handle(&bearer("POST", "/api/system/public-ip", &fixtures.session));
        assert_eq!(first.status, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let second =
            fixtures
                .handler
                .handle(&bearer("POST", "/api/system/public-ip", &fixtures.session));
        assert_eq!(calls.load(Ordering::SeqCst), 2, "10 秒内不能重新查询");
        assert_eq!(json_body(&second), json_body(&first));

        // 把缓存时间推到 11 秒前，验证过期后重新查询。
        {
            let mut cache = fixtures
                .handler
                .public_ip_cache
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let (_, result) = cache.take().unwrap();
            *cache = Some((Instant::now() - Duration::from_secs(11), result));
        }
        let third =
            fixtures
                .handler
                .handle(&bearer("POST", "/api/system/public-ip", &fixtures.session));
        assert_eq!(third.status, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert_eq!(json_body(&third)["ipv4"], "198.51.100.8");
    }

    #[test]
    fn public_ip_auth_matrix() {
        let fixtures = auth_fixtures();
        fixtures.handler.set_selfcheck_deps(fake_deps());
        assert_eq!(
            fixtures
                .handler
                .handle(&Request::new("GET", "/api/system/public-ip"))
                .status,
            401
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer(
                    "GET",
                    "/api/system/public-ip",
                    &fixtures.logs_token
                ))
                .status,
            403
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer(
                    "GET",
                    "/api/system/public-ip",
                    &fixtures.status_token
                ))
                .status,
            200
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/public-ip", &fixtures.viewer))
                .status,
            200
        );
        for token in [
            &fixtures.status_token,
            &fixtures.logs_token,
            &fixtures.viewer,
        ] {
            assert_eq!(
                fixtures
                    .handler
                    .handle(&bearer("POST", "/api/system/public-ip", token))
                    .status,
                403
            );
        }
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("POST", "/api/system/public-ip", &fixtures.session))
                .status,
            200
        );
    }

    fn fixture_config_dir(fixtures: &AuthFixtures) -> std::path::PathBuf {
        fixtures
            .handler
            .app()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .config_dir()
            .to_path_buf()
    }

    #[test]
    fn onboarding_get_initial_view() {
        let fixtures = auth_fixtures();
        let response =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/onboarding", &fixtures.session));
        assert_eq!(response.status, 200);
        assert_eq!(
            json_body(&response),
            json!({"pending": true, "scenePending": false, "scenes": [], "done": []})
        );
    }

    #[test]
    fn onboarding_get_reflects_scene_pending_and_normalizes_slices() {
        let fixtures = auth_fixtures();
        Store::open(fixture_config_dir(&fixtures))
            .unwrap()
            .save_raw(ONBOARDING_NAME, br#"{"scenePending":true}"#)
            .unwrap();
        let response =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/onboarding", &fixtures.session));
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body["pending"], true);
        assert_eq!(body["scenePending"], true);
        assert_eq!(body["scenes"], json!([]));
        assert_eq!(body["done"], json!([]));
    }

    #[test]
    fn onboarding_dismiss_returns_only_pending_and_clears_state() {
        let fixtures = auth_fixtures();
        let store = Store::open(fixture_config_dir(&fixtures)).unwrap();
        store
            .save_raw(
                ONBOARDING_NAME,
                br#"{"scenePending":true,"scenes":["web"]}"#,
            )
            .unwrap();
        let response = fixtures.handler.handle(&bearer(
            "POST",
            "/api/system/onboarding/dismiss",
            &fixtures.session,
        ));
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response), json!({"pending": false}));
        assert_eq!(json_body(&response).as_object().unwrap().len(), 1);

        let view =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/onboarding", &fixtures.session));
        assert_eq!(
            json_body(&view),
            json!({"pending": false, "scenePending": false, "scenes": ["web"], "done": []})
        );
        let raw = store.load_raw(ONBOARDING_NAME).unwrap().unwrap();
        let state: OnboardingState = serde_json::from_slice(&raw).unwrap();
        assert!(!state.scene_pending);
    }

    #[test]
    fn onboarding_scenes_whitelist_and_dedup() {
        let fixtures = auth_fixtures();
        let response = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/system/onboarding/scenes",
            &fixtures.session,
            json!({"scenes": ["web", "ddns", "web"]}),
        ));
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body["scenes"], json!(["web", "ddns"]));
        assert_eq!(body["scenePending"], false);
        assert_eq!(body["pending"], true, "scenes 不会自动 dismiss");

        let rejected = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/system/onboarding/scenes",
            &fixtures.session,
            json!({"scenes": ["bogus"]}),
        ));
        assert_eq!(rejected.status, 400);

        let skipped = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/system/onboarding/scenes",
            &fixtures.session,
            json!({"scenes": []}),
        ));
        assert_eq!(json_body(&skipped)["scenes"], json!([]));
    }

    #[test]
    fn onboarding_done_regex_and_dedup() {
        let fixtures = auth_fixtures();
        let add = |item: &str| {
            fixtures.handler.handle(&bearer_json(
                "POST",
                "/api/system/onboarding/done",
                &fixtures.session,
                json!({"item": item}),
            ))
        };
        assert_eq!(add("self-check").status, 200);
        let duplicate = add("self-check");
        assert_eq!(duplicate.status, 200);
        assert_eq!(json_body(&duplicate)["done"], json!(["self-check"]));
        assert_eq!(add("a".repeat(32).as_str()).status, 200);
        for invalid in ["", "Upper", "a b", "1abc", "a".repeat(33).as_str()] {
            assert_eq!(add(invalid).status, 400, "item={invalid:?}");
        }
    }

    #[test]
    fn onboarding_done_enforces_max_32_items() {
        let fixtures = auth_fixtures();
        let mut last = None;
        for index in 0..32 {
            last = Some(fixtures.handler.handle(&bearer_json(
                "POST",
                "/api/system/onboarding/done",
                &fixtures.session,
                json!({"item": format!("item-{index:02}")}),
            )));
        }
        let last = last.unwrap();
        assert_eq!(last.status, 200);
        assert_eq!(json_body(&last)["done"].as_array().unwrap().len(), 32);
        let overflow = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/system/onboarding/done",
            &fixtures.session,
            json!({"item": "item-32"}),
        ));
        assert_eq!(overflow.status, 400);
    }

    #[test]
    fn onboarding_state_persists_and_reloads() {
        let fixtures = auth_fixtures();
        let dir = fixture_config_dir(&fixtures);
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer_json(
                    "POST",
                    "/api/system/onboarding/scenes",
                    &fixtures.session,
                    json!({"scenes": ["mesh", "files"]}),
                ))
                .status,
            200
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer_json(
                    "POST",
                    "/api/system/onboarding/done",
                    &fixtures.session,
                    json!({"item": "net-check"}),
                ))
                .status,
            200
        );
        let raw = Store::open(&dir)
            .unwrap()
            .load_raw(ONBOARDING_NAME)
            .unwrap()
            .unwrap();
        let text = String::from_utf8(raw).unwrap();
        assert!(text.contains("mesh"), "{text}");
        assert!(text.contains("net-check"), "{text}");

        let reloaded = AppHandler::load_onboarding(&App::new(Options::new(dir)).unwrap()).unwrap();
        assert_eq!(reloaded.scenes, vec!["mesh".to_owned(), "files".to_owned()]);
        assert_eq!(reloaded.done, vec!["net-check".to_owned()]);
        assert!(!reloaded.scene_pending);
    }

    #[test]
    fn onboarding_endpoints_auth_matrix() {
        let fixtures = auth_fixtures();
        let paths = [
            "/api/system/onboarding",
            "/api/system/onboarding/dismiss",
            "/api/system/onboarding/done",
            "/api/system/onboarding/scenes",
        ];
        for path in paths {
            let method = if path == "/api/system/onboarding" {
                "GET"
            } else {
                "POST"
            };
            let admin = match path {
                "/api/system/onboarding/done" => {
                    bearer_json(method, path, &fixtures.session, json!({"item": "check"}))
                }
                "/api/system/onboarding/scenes" => {
                    bearer_json(method, path, &fixtures.session, json!({"scenes": []}))
                }
                _ => bearer(method, path, &fixtures.session),
            };
            assert_eq!(
                fixtures.handler.handle(&Request::new(method, path)).status,
                401,
                "{path}"
            );
            for token in [
                &fixtures.status_token,
                &fixtures.logs_token,
                &fixtures.viewer,
            ] {
                assert_eq!(
                    fixtures.handler.handle(&bearer(method, path, token)).status,
                    403,
                    "{path}"
                );
            }
            assert_eq!(fixtures.handler.handle(&admin).status, 200, "{path}");
        }
    }

    // ---------- probe 端点测试：全部通过注入依赖完成，不发公网请求 ----------

    fn probe_deps_for(
        tcp: Result<(), ProbeFailure>,
        http: impl Fn(&str, bool) -> Result<u16, ProbeFailure> + Send + Sync + 'static,
    ) -> ProbeDeps {
        ProbeDeps {
            tcp_connect: Arc::new(move |_, _| tcp),
            http_head: Arc::new(move |scheme, _, insecure, _| http(scheme, insecure)),
        }
    }

    #[test]
    fn probe_target_parser_matches_go_forms() {
        let tcp = parse_probe_target(" 127.0.0.1:8080 ").unwrap();
        assert_eq!(
            tcp,
            ProbeTarget {
                scheme: super::ProbeScheme::Tcp,
                hostport: "127.0.0.1:8080".to_owned(),
            }
        );
        let http = parse_probe_target("http://192.168.1.10:8123/path?q=1").unwrap();
        assert_eq!(http.hostport, "192.168.1.10:8123");
        assert_eq!(http.scheme, super::ProbeScheme::Http);
        let https = parse_probe_target("HTTPS://example.com/path").unwrap();
        assert_eq!(https.hostport, "example.com:443");
        assert_eq!(https.scheme, super::ProbeScheme::Https);
        assert_eq!(
            parse_probe_target("http://[::1]:9000").unwrap().hostport,
            "[::1]:9000"
        );
        assert!(parse_probe_target("ftp://example.com").is_err());
        assert!(parse_probe_target("http://user:pass@example.com").is_err());
        assert!(parse_probe_target("127.0.0.1:0").is_err());
        assert!(parse_probe_target("127.0.0.1").is_err());
        assert!(parse_probe_target("   ").is_err());
    }

    #[test]
    fn probe_tcp_result_and_failure_reasons() {
        let deps = probe_deps_for(Ok(()), |_, _| Ok(200));
        let result = run_probe(deps, parse_probe_target("127.0.0.1:9000").unwrap());
        assert!(result.reachable);
        assert!(result.status.is_none());
        assert!(result.reason.is_none());
        assert!(result.elapsed_ms < 5_000);

        for (failure, expected) in [
            (ProbeFailure::new(ProbeReason::Refused), "refused"),
            (ProbeFailure::new(ProbeReason::Unreachable), "unreachable"),
            (ProbeFailure::new(ProbeReason::Dns), "dns"),
            (ProbeFailure::new(ProbeReason::Timeout), "timeout"),
            (ProbeFailure::new(ProbeReason::Error), "error"),
        ] {
            let deps = probe_deps_for(Err(failure), |_, _| Ok(200));
            let result = run_probe(deps, parse_probe_target("127.0.0.1:9000").unwrap());
            assert!(!result.reachable);
            assert_eq!(result.reason, Some(expected));
        }
    }

    #[test]
    fn probe_http_status_and_cert_retry() {
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&attempts);
        let deps = probe_deps_for(Ok(()), move |scheme, insecure| {
            assert_eq!(scheme, "https");
            seen.lock().unwrap().push(insecure);
            if insecure {
                Ok(204)
            } else {
                Err(ProbeFailure::cert(ProbeReason::Tls))
            }
        });
        let result = run_probe(deps, parse_probe_target("https://backend.example").unwrap());
        assert!(result.reachable);
        assert_eq!(result.status, Some(204));
        assert_eq!(result.insecure, Some(true));
        assert_eq!(*attempts.lock().unwrap(), vec![false, true]);
    }

    #[test]
    fn probe_non_cert_tls_failure_is_not_retried() {
        let attempts = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&attempts);
        let deps = probe_deps_for(Ok(()), move |_, insecure| {
            seen.lock().unwrap().push(insecure);
            Err(ProbeFailure::new(ProbeReason::Protocol))
        });
        let result = run_probe(deps, parse_probe_target("https://backend.example").unwrap());
        assert!(!result.reachable);
        assert_eq!(result.reason, Some("protocol"));
        assert_eq!(*attempts.lock().unwrap(), vec![false]);
    }

    #[test]
    fn probe_endpoint_requires_admin_session_and_valid_target() {
        let fixtures = auth_fixtures();
        fixtures
            .handler
            .set_probe_deps(probe_deps_for(Ok(()), |_, _| Ok(200)));
        let body = json!({"target": "127.0.0.1:9000"});
        assert_eq!(
            fixtures
                .handler
                .handle(&Request::new("POST", "/api/system/probe"))
                .status,
            401
        );
        for token in [
            &fixtures.status_token,
            &fixtures.logs_token,
            &fixtures.viewer,
        ] {
            let response = fixtures.handler.handle(&bearer_json(
                "POST",
                "/api/system/probe",
                token,
                body.clone(),
            ));
            assert_eq!(response.status, 403);
        }
        let ok = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/system/probe",
            &fixtures.session,
            body,
        ));
        assert_eq!(ok.status, 200);
        let value = json_body(&ok);
        assert_eq!(value["reachable"], true);
        assert!(value.get("status").is_none());
        assert!(value.get("insecure").is_none());
        assert!(value.get("reason").is_none());
        assert!(value["elapsedMs"].as_u64().is_some());

        let bad_target = fixtures.handler.handle(&bearer_json(
            "POST",
            "/api/system/probe",
            &fixtures.session,
            json!({"target": "ftp://example.com"}),
        ));
        assert_eq!(bad_target.status, 400);
        let empty =
            fixtures
                .handler
                .handle(&bearer("POST", "/api/system/probe", &fixtures.session));
        assert_eq!(empty.status, 400);
    }

    #[test]
    fn probe_endpoint_caps_concurrent_requests() {
        let fixtures = auth_fixtures();
        let entered: Arc<(Mutex<usize>, std::sync::Condvar)> =
            Arc::new((Mutex::new(0), std::sync::Condvar::new()));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release = Arc::new(Mutex::new(release_rx));
        let entered_for_deps = Arc::clone(&entered);
        let release_for_deps = Arc::clone(&release);
        fixtures.handler.set_probe_deps(ProbeDeps {
            tcp_connect: Arc::new(move |_, _| {
                let (lock, cvar) = &*entered_for_deps;
                let mut count = lock.lock().unwrap();
                *count += 1;
                cvar.notify_all();
                drop(count);
                let receiver = release_for_deps.lock().unwrap();
                let _ = receiver.recv();
                Ok(())
            }),
            http_head: Arc::new(|_, _, _, _| Ok(200)),
        });
        let handler = Arc::new(fixtures.handler);
        let session = fixtures.session.clone();
        let mut threads = Vec::new();
        for _ in 0..PROBE_MAX_INFLIGHT {
            let handler = Arc::clone(&handler);
            let token = session.clone();
            threads.push(std::thread::spawn(move || {
                handler
                    .handle(&bearer_json(
                        "POST",
                        "/api/system/probe",
                        &token,
                        json!({"target": "127.0.0.1:9000"}),
                    ))
                    .status
            }));
        }
        {
            let (lock, cvar) = &*entered;
            let mut count = lock.lock().unwrap();
            while *count < PROBE_MAX_INFLIGHT {
                count = cvar.wait(count).unwrap();
            }
        }
        let limited = handler.handle(&bearer_json(
            "POST",
            "/api/system/probe",
            &session,
            json!({"target": "127.0.0.1:9000"}),
        ));
        assert_eq!(limited.status, 429);
        for _ in 0..PROBE_MAX_INFLIGHT {
            release_tx.send(()).unwrap();
        }
        for thread in threads {
            assert_eq!(thread.join().unwrap(), 200);
        }
    }

    // ---------- /api/system/update 与 /api/system/update/state ----------

    fn update_deps_with(
        releases: Result<(u16, Vec<u8>), String>,
        advisories: Result<(u16, Vec<u8>), String>,
        calls: Arc<AtomicUsize>,
        now: Arc<Mutex<SystemTime>>,
    ) -> UpdateDeps {
        UpdateDeps {
            fetch: Arc::new(move |url, _proxy| {
                calls.fetch_add(1, Ordering::SeqCst);
                if url == RELEASES_API {
                    releases.clone()
                } else if url == ADVISORIES_API {
                    advisories.clone()
                } else {
                    Err(format!("unexpected url: {url}"))
                }
            }),
            now: Arc::new(move || *now.lock().unwrap()),
        }
    }

    fn update_releases_body() -> Vec<u8> {
        serde_json::to_vec(&json!([{
            "tag_name": "v0.6.3",
            "html_url": "https://github.com/wangwanjie/gately/releases/tag/v0.6.3",
            "published_at": "2026-01-02T03:04:05Z",
            "body": "## Security / 安全修复\n- fix",
        }]))
        .unwrap()
    }

    #[test]
    fn update_endpoints_auth_matrix_and_readonly_never_fetch() {
        let fixtures = auth_fixtures();
        let calls = Arc::new(AtomicUsize::new(0));
        let deps = update_deps_with(
            Ok((200, update_releases_body())),
            Ok((200, b"[]".to_vec())),
            Arc::clone(&calls),
            Arc::new(Mutex::new(SystemTime::now())),
        );
        fixtures.handler.set_update_deps(deps);
        assert_eq!(
            fixtures
                .handler
                .handle(&Request::new("GET", "/api/system/update"))
                .status,
            401
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/update", "invalid"))
                .status,
            401
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/update", &fixtures.logs_token))
                .status,
            403
        );
        for token in [&fixtures.status_token, &fixtures.viewer] {
            let response = fixtures
                .handler
                .handle(&bearer("GET", "/api/system/update", token));
            assert_eq!(response.status, 200);
            assert_eq!(json_body(&response)["latest"], "");
        }
        let state =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/update/state", &fixtures.viewer));
        assert_eq!(state.status, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let admin =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/update", &fixtures.session));
        assert_eq!(admin.status, 200);
        assert_eq!(json_body(&admin)["latest"], "v0.6.3");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        let state = fixtures.handler.handle(&bearer(
            "GET",
            "/api/system/update/state",
            &fixtures.status_token,
        ));
        assert_eq!(state.status, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn update_manual_check_throttles_30_seconds_and_state_is_offline() {
        let fixtures = auth_fixtures();
        let calls = Arc::new(AtomicUsize::new(0));
        let now = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(1_700_000_000)));
        let deps = update_deps_with(
            Ok((200, update_releases_body())),
            Ok((200, b"[]".to_vec())),
            Arc::clone(&calls),
            Arc::clone(&now),
        );
        fixtures.handler.set_update_deps(deps);
        let admin = || bearer("GET", "/api/system/update", &fixtures.session);
        assert_eq!(fixtures.handler.handle(&admin()).status, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        *now.lock().unwrap() += Duration::from_secs(10);
        assert_eq!(fixtures.handler.handle(&admin()).status, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        *now.lock().unwrap() += Duration::from_secs(21);
        assert_eq!(fixtures.handler.handle(&admin()).status, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        let state = fixtures.handler.handle(&bearer(
            "GET",
            "/api/system/update/state",
            &fixtures.session,
        ));
        assert_eq!(state.status, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        // 系统时间回拨视为过期，必须重新检查。
        *now.lock().unwrap() -= Duration::from_secs(3600);
        assert_eq!(fixtures.handler.handle(&admin()).status, 200);
        assert_eq!(calls.load(Ordering::SeqCst), 6);
    }

    #[test]
    fn update_failure_returns_502_and_keeps_previous_cache() {
        let fixtures = auth_fixtures();
        let calls = Arc::new(AtomicUsize::new(0));
        let now = Arc::new(Mutex::new(UNIX_EPOCH + Duration::from_secs(1_700_000_000)));
        // 0=正常，1=公告失败（忽略），2=发布列表失败。
        let mode = Arc::new(AtomicUsize::new(0));
        let mode_for_fetch = Arc::clone(&mode);
        let calls_for_fetch = Arc::clone(&calls);
        let now_for_clock = Arc::clone(&now);
        fixtures.handler.set_update_deps(UpdateDeps {
            fetch: Arc::new(move |url, _proxy| {
                calls_for_fetch.fetch_add(1, Ordering::SeqCst);
                match mode_for_fetch.load(Ordering::SeqCst) {
                    0 if url == RELEASES_API => Ok((200, update_releases_body())),
                    0 if url == ADVISORIES_API => Ok((200, b"[]".to_vec())),
                    1 if url == RELEASES_API => Ok((200, update_releases_body())),
                    1 if url == ADVISORIES_API => Err("GitHub 返回 500".to_owned()),
                    2 => Err("GitHub 返回 403".to_owned()),
                    _ => Err("unexpected url".to_owned()),
                }
            }),
            now: Arc::new(move || *now_for_clock.lock().unwrap()),
        });
        let admin = || bearer("GET", "/api/system/update", &fixtures.session);
        assert_eq!(fixtures.handler.handle(&admin()).status, 200);

        mode.store(1, Ordering::SeqCst);
        *now.lock().unwrap() += Duration::from_secs(60);
        assert_eq!(fixtures.handler.handle(&admin()).status, 200);
        let state = fixtures.handler.handle(&bearer(
            "GET",
            "/api/system/update/state",
            &fixtures.session,
        ));
        assert_eq!(
            json_body(&state)
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or(""),
            ""
        );

        mode.store(2, Ordering::SeqCst);
        *now.lock().unwrap() += Duration::from_secs(60);
        let failed = fixtures.handler.handle(&admin());
        assert_eq!(failed.status, 502);
        let body = json_body(&failed);
        assert!(body["error"].as_str().unwrap().contains("403"));

        let state = fixtures.handler.handle(&bearer(
            "GET",
            "/api/system/update/state",
            &fixtures.session,
        ));
        let body = json_body(&state);
        assert_eq!(body["latest"], "v0.6.3");
        assert!(body["notes"].as_str().unwrap().contains("安全修复"));
        assert!(body["error"].as_str().unwrap().contains("403"));
        assert!(body["failedAt"].is_string());
        assert!(body["advisories"].is_array());
        assert!(body["securityReleases"].is_array());

        // 失败结果同样有 30 秒节流，重复点击不再访问 GitHub。
        let before = calls.load(Ordering::SeqCst);
        assert_eq!(fixtures.handler.handle(&admin()).status, 502);
        assert_eq!(calls.load(Ordering::SeqCst), before);
    }

    #[test]
    fn update_release_parsing_and_security_sections() {
        let (latest, notes, security) = parse_releases(vec![
            GhRelease {
                tag_name: "v0.7.0".into(),
                draft: true,
                body: "## Security / 安全修复".into(),
                ..GhRelease::default()
            },
            GhRelease {
                tag_name: "v0.6.4-rc1".into(),
                prerelease: true,
                ..GhRelease::default()
            },
            GhRelease {
                tag_name: "nightly".into(),
                ..GhRelease::default()
            },
            GhRelease {
                tag_name: "v0.6.2.1".into(),
                html_url: "https://evil.example/x".into(),
                body: "## 中文\n### 安全入口改进\n说明".into(),
                ..GhRelease::default()
            },
            GhRelease {
                tag_name: "v0.6.3".into(),
                html_url: "https://github.com/wangwanjie/gately/releases/tag/v0.6.3".into(),
                published_at: "2026-01-02T03:04:05.123456700Z".into(),
                body: "中".repeat(64 * 1024),
                ..GhRelease::default()
            },
            GhRelease {
                tag_name: "v0.6.2".into(),
                body: "## New / 新功能\n\n## Security / 安全加固\n- x".into(),
                ..GhRelease::default()
            },
            GhRelease {
                tag_name: "v0.6.1".into(),
                body: "## Security / 安全修复\n- y".into(),
                ..GhRelease::default()
            },
            GhRelease {
                tag_name: "v0.5.5.2".into(),
                body: "intro\n## Security fix / 安全修复".into(),
                ..GhRelease::default()
            },
            GhRelease {
                tag_name: "v0.5.0".into(),
                body: "### 安全修复\n- z".into(),
                ..GhRelease::default()
            },
            GhRelease {
                tag_name: "v0.4.0".into(),
                body: "提到 security 但不是标题\n#### Securityfix".into(),
                ..GhRelease::default()
            },
        ]);
        let latest = latest.unwrap();
        assert_eq!(latest.version, "v0.6.3");
        assert_eq!(
            latest.url,
            "https://github.com/wangwanjie/gately/releases/tag/v0.6.3"
        );
        assert_eq!(latest.published_at, "2026-01-02T03:04:05.1234567Z");
        assert!(notes.ends_with('…'));
        assert!(notes.len() <= 64 * 1024 + "…".len());
        assert!(notes.starts_with('中'));
        let versions: Vec<&str> = security
            .iter()
            .map(|brief| brief.version.as_str())
            .collect();
        assert_eq!(versions, ["v0.6.2", "v0.6.1", "v0.5.5.2", "v0.5.0"]);
        assert_eq!(
            security[0].url,
            "https://github.com/wangwanjie/gately/releases/tag/v0.6.2"
        );

        let (_, _, external) = parse_releases(vec![GhRelease {
            tag_name: "v0.6.2.1".into(),
            html_url: "https://evil.example/x".into(),
            body: "## Security".into(),
            ..GhRelease::default()
        }]);
        assert_eq!(
            external[0].url,
            "https://github.com/wangwanjie/gately/releases/tag/v0.6.2.1"
        );

        for (body, want) in [
            ("## Security", true),
            ("## Security / 安全修复\r\n- x", true),
            ("### Security updates and fixes", true),
            ("## Security: CVE-2026-1", true),
            ("#### SECURITY", true),
            ("intro\n\n### 安全问题修复\n- x", true),
            ("## 安全更新", true),
            ("## Security entrance / 安全入口", false),
            ("### 安全入口改进", false),
            ("## Securityfix", false),
            ("##Security", false),
            ("##### Security", false),
            ("  text mentions ## Security inline", false),
            ("```bash\n# security settings\n```", false),
            ("~~~\n## Security\n~~~", false),
            ("```\ncode\n```\n## Security / 安全修复", true),
            ("", false),
        ] {
            assert_eq!(has_security_section(body), want, "body={body}");
        }
    }

    #[test]
    fn update_version_ranges_and_release_base() {
        for (version, range, inside) in [
            ("0.6.0.4", "<= 0.6.0.4", Some(true)),
            ("v0.6.0.3", "<= 0.6.0.4", Some(true)),
            ("0.6.1", "<= 0.6.0.4", Some(false)),
            ("0.5.9", ">= 0.5.0, < 0.6.1", Some(true)),
            ("0.6.0", "<0.6.1,>=0.5.0", Some(true)),
            ("0.6.0.2", ">= v0.6.0.1, <= v0.6.0.4", Some(true)),
            ("0.6.0", ">= 0.6.0.1, <= 0.6.0.4", Some(false)),
            ("0.6.0", "= 0.6", Some(true)),
            ("0.6.1", "0.6.1", Some(true)),
            ("0.6.0.1", "== 0.6.0", Some(false)),
            ("0.6.1-rc1", "< 0.6.1", Some(true)),
            ("0.6.1", "< 0.6.1-rc1", Some(false)),
            ("0.6.1", "", None),
            ("0.6.1", "<= latest", None),
            ("0.6.1", ">= 0.5.0, <", None),
            ("0.6.0", "!= 0.6.0", None),
            ("0.6.0", ", < 0.6.1", None),
        ] {
            let parsed = parse_version(version).unwrap();
            assert_eq!(
                version_parsed_in_range(&parsed, range),
                inside,
                "{version} in {range}"
            );
        }

        let advisory = SecurityAdvisory {
            ranges: vec![
                AdvisoryRange {
                    vulnerable: ">= 0.3.0, < 0.4.0".into(),
                    patched: "0.4.0".into(),
                },
                AdvisoryRange {
                    vulnerable: ">= 0.5.0, <= 0.6.0.4".into(),
                    patched: "0.6.1".into(),
                },
            ],
            ..SecurityAdvisory::default()
        };
        for (version, want) in [
            ("0.3.5", true),
            ("0.4.2", false),
            ("0.6.0.4", true),
            ("0.6.1", false),
            ("0.2.0", false),
        ] {
            assert_eq!(
                advisory_affects(&advisory, &parse_version(version).unwrap()),
                want,
                "{version}"
            );
        }
        let fallback = SecurityAdvisory {
            ranges: vec![AdvisoryRange {
                vulnerable: "all versions".into(),
                patched: "0.6.1, 0.5.9.3".into(),
            }],
            ..SecurityAdvisory::default()
        };
        assert!(advisory_affects(
            &fallback,
            &parse_version("0.6.0").unwrap()
        ));
        assert!(!advisory_affects(
            &SecurityAdvisory::default(),
            &parse_version("0.1.0").unwrap()
        ));

        for (input, want) in [
            (" v0.6.3-5-g3cefa6e7 ", "v0.6.3"),
            ("v0.6.3-dirty", "v0.6.3"),
            ("v0.6.3-12-g3cefa6e-dirty", "v0.6.3"),
            ("v0.6.2.1-1-gabcd", "v0.6.2.1"),
            ("v0.6.3-5-gXYZ", "v0.6.3-5-gXYZ"),
            ("v0.6.3-rc1", "v0.6.3-rc1"),
        ] {
            assert_eq!(release_base(input), want, "input={input}");
        }
        assert!(parse_version("dev").is_none());
        assert!(parse_version("v1.2.3.4.5").is_none());
        assert_eq!(parse_version("  v0.6.3-rc1+meta ").unwrap().pre, "rc1");
        assert_eq!(parse_version("  v0.6.3+meta-rc1 ").unwrap().pre, "");
    }

    #[test]
    fn update_advisory_filtering_matches_go_rules() {
        let raw = r#"[
          {"ghsa_id":"GHSA-m6h7-mm5r-r53q","cve_id":null,"html_url":"https://evil.example","summary":"  Docker read-only leak  ","severity":"medium","state":"published","published_at":"2026-01-01T00:00:00Z","vulnerabilities":[{"package":{"ecosystem":"go","name":"github.com/wangwanjie/gately"},"vulnerable_version_range":"<= 0.6.0.4","patched_versions":"0.6.1"}]},
          {"ghsa_id":"GHSA-aaaa-bbbb-cccc","cve_id":"CVE-2026-1","summary":"withdrawn","withdrawn_at":"2026-10-01T00:00:00Z","vulnerabilities":[{"package":{"name":""},"vulnerable_version_range":"< 1.0.0"}]},
          {"ghsa_id":"<script>","summary":"bad id","vulnerabilities":[{"vulnerable_version_range":"< 1.0.0"}]},
          {"ghsa_id":"GHSA-2345-6789-cfgh","summary":"other package","vulnerabilities":[{"package":{"name":"github.com/other/x"},"vulnerable_version_range":"< 1.0.0"}]},
          {"ghsa_id":"GHSA-wxwx-wxwx-wxwx","cve_id":"CVE-2026-12345","summary":"不再使用","severity":"<b>","state":"published","vulnerabilities":[{"package":{"name":"GITHUB.COM/WANGWANJIE/GATELY"},"vulnerable_version_range":"< 0.6.1","patched_versions":"0.6.1"}]}
        ]"#;
        let list: Vec<GhAdvisory> = serde_json::from_str(raw).unwrap();
        let advisories = parse_advisories(list);
        assert_eq!(advisories.len(), 2);
        let first = &advisories[0];
        assert_eq!(first.id, "GHSA-m6h7-mm5r-r53q");
        assert_eq!(first.summary, "Docker read-only leak");
        assert_eq!(first.severity, "medium");
        assert_eq!(first.cve, "");
        assert_eq!(
            first.url,
            "https://github.com/wangwanjie/gately/security/advisories/GHSA-m6h7-mm5r-r53q"
        );
        assert_eq!(first.ranges.len(), 1);
        assert_eq!(first.ranges[0].patched, "0.6.1");
        let second = &advisories[1];
        assert_eq!(second.severity, "");
        assert_eq!(second.cve, "CVE-2026-12345");
        assert_eq!(second.summary, "不再使用");
        assert_eq!(second.ranges.len(), 1);

        // 通过 JSON 复用解析器构造超长标题，验证按字符截断。
        let long_json = format!(
            r#"[{{"ghsa_id":"GHSA-wxwx-wxwx-wxwx","state":"published","summary":"{}","vulnerabilities":[{{"vulnerable_version_range":"< 0.1.0"}}]}}]"#,
            "x".repeat(400)
        );
        let parsed = parse_advisories(serde_json::from_str(&long_json).unwrap());
        assert_eq!(parsed[0].summary.chars().count(), 301);
        assert!(parsed[0].summary.ends_with('…'));
    }

    #[test]
    fn update_cache_persists_and_recovers_from_corruption() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-app-update-cache-{nanos}"));
        let store = Store::open(&dir).unwrap();
        store.write_raw(UPDATE_CHECK_NAME, b"not json").unwrap();
        let handler = AppHandler::new(App::new(Options::new(dir.clone())).unwrap());
        let response = handler.handle(&Request::new("GET", "/api/system/update/state"));
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["latest"], "");

        let cache = UpdateCache {
            checked_at: "2026-01-02T03:04:05Z".into(),
            error: "boom".into(),
            failed_at: "2026-01-02T03:04:35Z".into(),
            latest: Some(ReleaseBrief {
                version: "v0.6.3".into(),
                url: "https://github.com/wangwanjie/gately/releases/tag/v0.6.3".into(),
                published_at: "2026-01-01T00:00:00Z".into(),
            }),
            notes: "notes".into(),
            advisories: vec![SecurityAdvisory {
                id: "GHSA-m6h7-mm5r-r53q".into(),
                url: "https://github.com/wangwanjie/gately/security/advisories/GHSA-m6h7-mm5r-r53q"
                    .into(),
                ranges: vec![AdvisoryRange {
                    vulnerable: "< 1.0.0".into(),
                    patched: "1.0.0".into(),
                }],
                ..SecurityAdvisory::default()
            }],
            ..UpdateCache::default()
        };
        let bytes = serde_json::to_vec(&cache).unwrap();
        store.save_raw(UPDATE_CHECK_NAME, &bytes).unwrap();
        let handler = AppHandler::new(App::new(Options::new(dir)).unwrap());
        let response = handler.handle(&Request::new("GET", "/api/system/update/state"));
        let body = json_body(&response);
        assert_eq!(body["autoCheck"], true);
        assert_eq!(body["checkedAt"], "2026-01-02T03:04:05Z");
        assert_eq!(body["error"], "boom");
        assert_eq!(body["failedAt"], "2026-01-02T03:04:35Z");
        assert_eq!(body["latest"], "v0.6.3");
        assert_eq!(body["publishedAt"], "2026-01-01T00:00:00Z");
        assert_eq!(body["notes"], "notes");
        assert_eq!(
            body["advisories"][0]["url"],
            "https://github.com/wangwanjie/gately/security/advisories/GHSA-m6h7-mm5r-r53q"
        );
        assert!(body["selfUpgrade"].is_object());
        assert!(body["selfUpgrade"]["supported"].is_boolean());

        let saved = store.load_raw(UPDATE_CHECK_NAME).unwrap().unwrap();
        let saved: Value = serde_json::from_slice(&saved).unwrap();
        assert_eq!(saved["latest"]["publishedAt"], "2026-01-01T00:00:00Z");
        assert!(saved["notified"].is_object());
    }

    #[test]
    fn update_view_disables_auto_check_from_settings() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-app-update-autocheck-{nanos}"));
        let mut opts = Options::new(dir);
        opts.settings = Some(gately_core::Settings {
            disable_update_check: true,
            ..gately_core::Settings::default()
        });
        let handler = AppHandler::new(App::new(opts).unwrap());
        let response = handler.handle(&Request::new("GET", "/api/system/update/state"));
        assert_eq!(json_body(&response)["autoCheck"], false);
        assert_eq!(json_body(&response)["current"], env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn update_check_passes_configured_update_proxy_to_fetch() {
        let mut opts = Options::new(temp_config_dir("update-proxy"));
        opts.settings = Some(gately_core::Settings {
            update_proxy: "http://proxy.example:8080".into(),
            ..gately_core::Settings::default()
        });
        let handler = AppHandler::new(App::new(opts).unwrap());
        let seen = Arc::new(Mutex::new(String::new()));
        let seen_for_fetch = Arc::clone(&seen);
        handler.set_update_deps(UpdateDeps {
            fetch: Arc::new(move |url, proxy| {
                *seen_for_fetch.lock().unwrap() = proxy.to_owned();
                if url == RELEASES_API {
                    Ok((200, update_releases_body()))
                } else {
                    Ok((200, b"[]".to_vec()))
                }
            }),
            now: Arc::new(SystemTime::now),
        });
        let response = handler.handle(&Request::new("GET", "/api/system/update"));
        assert_eq!(response.status, 200);
        assert_eq!(*seen.lock().unwrap(), "http://proxy.example:8080");
    }

    fn zip_bytes(files: Vec<(&str, Vec<u8>)>) -> Vec<u8> {
        super::zip_build(
            files
                .into_iter()
                .map(|(name, data)| (name.to_owned(), data))
                .collect(),
        )
        .unwrap()
    }

    fn multipart_request(archive: Vec<u8>, fields: &[(&str, &str)]) -> Request {
        let boundary = "----gately-system-test";
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"backup.zip\"\r\nContent-Type: application/zip\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(&archive);
        body.extend_from_slice(b"\r\n");
        for (name, value) in fields {
            body.extend_from_slice(
                format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n")
                    .as_bytes(),
            );
            body.extend_from_slice(value.as_bytes());
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        let mut request = Request::new("POST", "/api/system/restore");
        request.headers.push((
            "content-type".into(),
            format!("multipart/form-data; boundary={boundary}"),
        ));
        request.body = body;
        request
    }

    #[test]
    fn backup_zip_contains_sorted_top_level_configs_and_download_headers() {
        let dir = temp_config_dir("backup-zip");
        std::fs::write(dir.join("zeta.json"), br#"{"zeta":true}"#).unwrap();
        std::fs::write(dir.join("gately.json"), br#"{"gately":true}"#).unwrap();
        std::fs::write(dir.join("alpha.json"), br#"{"alpha":true}"#).unwrap();
        std::fs::create_dir_all(dir.join("nested")).unwrap();
        std::fs::write(dir.join("nested").join("ignored.json"), b"{}").unwrap();
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());

        let response = handler.handle(&Request::new("GET", "/api/system/backup"));
        assert_eq!(response.status, 200);
        assert_eq!(
            response_header(&response, "content-type"),
            Some("application/zip")
        );
        assert_eq!(
            response_header(&response, "cache-control"),
            Some("no-store")
        );
        let disposition = response_header(&response, "content-disposition").unwrap();
        let name = regex::Regex::new(
            r#"^attachment; filename="gately-backup-([a-z0-9.-]+-)?\d{8}-\d{6}\.zip"$"#,
        )
        .unwrap();
        assert!(
            name.is_match(disposition),
            "unexpected header: {disposition}"
        );

        let files = super::zip_contents(&response.body).unwrap();
        let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["alpha.json", "gately.json", "zeta.json"]);
        assert_eq!(files[0].1, br#"{"alpha":true}"#);
        assert_eq!(files[1].1, br#"{"gately":true}"#);
        assert_eq!(files[2].1, br#"{"zeta":true}"#);
    }

    #[test]
    fn backup_label_normalizes_and_truncates_server_name() {
        assert_eq!(super::sanitize_backup_label(" My/服务器! "), "my");
        assert_eq!(
            super::sanitize_backup_label(&"A".repeat(80)),
            "a".repeat(48)
        );
        assert_eq!(super::sanitize_backup_label("!!!"), "");
    }

    #[test]
    fn system_backup_diagnostics_restore_reject_tokens_and_readonly_accounts() {
        let fixtures = auth_fixtures();
        let routes = [
            ("GET", "/api/system/backup"),
            ("GET", "/api/system/diagnostics"),
            ("POST", "/api/system/restore"),
        ];
        for (method, path) in routes {
            assert_eq!(
                fixtures.handler.handle(&Request::new(method, path)).status,
                401,
                "{method} {path} anonymous"
            );
            assert_eq!(
                fixtures
                    .handler
                    .handle(&bearer(method, path, "invalid"))
                    .status,
                401,
                "{method} {path} invalid token"
            );
            assert_eq!(
                fixtures
                    .handler
                    .handle(&bearer(method, path, &fixtures.status_token))
                    .status,
                403,
                "{method} {path} API token"
            );
            assert_eq!(
                fixtures
                    .handler
                    .handle(&bearer(method, path, &fixtures.viewer))
                    .status,
                403,
                "{method} {path} readonly"
            );
        }
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/backup", &fixtures.session))
                .status,
            200
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/diagnostics", &fixtures.session))
                .status,
            200
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("POST", "/api/system/restore", &fixtures.session))
                .status,
            400
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/restore", &fixtures.session))
                .status,
            404
        );
    }

    #[test]
    fn diagnostics_preview_and_zip_redact_secrets_and_honor_logs_zero() {
        let dir = temp_config_dir("diagnostics");
        let config = json!({
            "mode": "tcp",
            "password": "plain-password-123",
            "apiToken": "gtl-raw-token-123",
            "note": "mail alice@example.com from 198.51.100.7",
        });
        std::fs::write(
            dir.join("gately.json"),
            serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        for name in ["account.json", "tokens.json", "apitoken.json"] {
            std::fs::write(dir.join(name), br#"{"password":"must-not-leak"}"#).unwrap();
        }
        let mut opts = Options::new(&dir);
        opts.modules = vec![Box::new(PingModule)];
        let app = App::new(opts).unwrap();
        app.logs().push(
            "info",
            "system",
            "client 203.0.113.9 Bearer abcdefghijklmnop Cookie: session=secret-value".to_owned(),
        );
        if let Some(buffer) = app.module_logs("ping") {
            buffer.push("warn", "ping", "connect 192.0.2.44 from module".to_owned());
        }
        let handler = AppHandler::new(app);

        let preview = handler.handle(&log_request("GET", "/api/system/diagnostics", "preview=1"));
        assert_eq!(preview.status, 200);
        let value = json_body(&preview);
        let names: Vec<&str> = value["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| file["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"README.txt"));
        assert!(names.contains(&"summary.json"));
        assert!(names.contains(&"modules.json"));
        assert!(names.contains(&"config/gately.json"));
        assert!(names.contains(&"logs/system.log"));
        assert!(names.contains(&"logs/ping.log"));
        assert!(!names.iter().any(|name| name.contains("account.json")));
        assert!(!names.iter().any(|name| name.contains("tokens.json")));
        assert!(!names.iter().any(|name| name.contains("apitoken.json")));

        let body = String::from_utf8_lossy(&preview.body);
        for secret in [
            "plain-password-123",
            "gtl-raw-token-123",
            "alice@example.com",
            "198.51.100.7",
            "203.0.113.9",
            "192.0.2.44",
            "abcdefghijklmnop",
            "secret-value",
        ] {
            assert!(!body.contains(secret), "preview leaked {secret}: {body}");
        }
        assert!(!body.contains(&dir.to_string_lossy().into_owned()));
        assert!(
            body.contains("<redacted>") || body.contains("<ipv4>"),
            "preview should show redaction placeholders"
        );

        let without_logs = handler.handle(&log_request(
            "GET",
            "/api/system/diagnostics",
            "logs=0&preview=1",
        ));
        let without_logs_body = json_body(&without_logs);
        let names: Vec<&str> = without_logs_body["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| file["name"].as_str().unwrap())
            .collect();
        assert!(!names.iter().any(|name| name.starts_with("logs/")));
        let non_exact = handler.handle(&log_request(
            "GET",
            "/api/system/diagnostics",
            "logs=00&preview=1",
        ));
        let non_exact_body = json_body(&non_exact);
        let names: Vec<&str> = non_exact_body["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| file["name"].as_str().unwrap())
            .collect();
        assert!(names.iter().any(|name| name.starts_with("logs/")));

        let archive = handler.handle(&log_request("GET", "/api/system/diagnostics", ""));
        assert_eq!(archive.status, 200);
        assert_eq!(
            response_header(&archive, "content-type"),
            Some("application/zip")
        );
        assert_eq!(response_header(&archive, "cache-control"), Some("no-store"));
        let disposition = response_header(&archive, "content-disposition").unwrap();
        assert!(regex::Regex::new(
            r#"^attachment; filename="gately-diagnostics-\d{8}-\d{6}\.zip"$"#
        )
        .unwrap()
        .is_match(disposition));
        let files = super::zip_contents(&archive.body).unwrap();
        let summary = files
            .iter()
            .find(|(name, _)| name == "summary.json")
            .map(|(_, data)| String::from_utf8_lossy(data).into_owned())
            .unwrap();
        let summary: Value = serde_json::from_str(&summary).unwrap();
        for key in [
            "generatedAt",
            "version",
            "os",
            "arch",
            "uptimeSec",
            "current",
            "configDir",
        ] {
            assert!(summary.get(key).is_some(), "summary missing {key}");
        }
        assert_eq!(summary["configDir"], "<config-dir>");
        let all = files
            .iter()
            .map(|(_, data)| String::from_utf8_lossy(data).into_owned())
            .collect::<String>();
        for secret in ["plain-password-123", "alice@example.com", "203.0.113.9"] {
            assert!(!all.contains(secret), "zip leaked {secret}");
        }
    }

    #[test]
    fn restore_writes_backup_rotates_session_and_schedules_restart() {
        let dir = temp_config_dir("restore-success");
        std::fs::write(
            dir.join("gately.json"),
            br#"{"marker":"original","listen":":1234"}"#,
        )
        .unwrap();
        std::fs::write(dir.join("other.json"), br#"{"marker":"keep-me"}"#).unwrap();
        let account = json!({
            "sessionSecret": "old-session-secret",
            "sessionEpoch": 7,
            "revoked": ["abc"],
            "user": "admin",
        });
        let archive = zip_bytes(vec![
            ("account.json", serde_json::to_vec(&account).unwrap()),
            (
                "gately.json",
                br#"{"marker":"restored","listen":":5678"}"#.to_vec(),
            ),
            ("extra.json", br#"{"from":"backup"}"#.to_vec()),
        ]);
        let (tx, rx) = std::sync::mpsc::channel();
        let handler =
            AppHandler::new(App::new(Options::new(&dir)).unwrap()).with_restart(move || {
                let _ = tx.send(());
            });

        let response = handler.handle(&multipart_request(archive, &[]));
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["restored"], 3);
        let previous = std::path::PathBuf::from(json_body(&response)["previous"].as_str().unwrap());
        assert!(previous.is_dir());
        assert_eq!(
            std::fs::read(previous.join("gately.json")).unwrap(),
            br#"{"marker":"original","listen":":1234"}"#
        );
        assert_eq!(
            std::fs::read(previous.join("other.json")).unwrap(),
            br#"{"marker":"keep-me"}"#
        );
        assert_eq!(read_config(&dir, "gately")["marker"], "restored");
        assert_eq!(read_config(&dir, "extra")["from"], "backup");
        assert_eq!(read_config(&dir, "other")["marker"], "keep-me");
        let restored_account = read_config(&dir, "account");
        let secret = restored_account["sessionSecret"].as_str().unwrap();
        assert_ne!(secret, "old-session-secret");
        assert_eq!(secret.len(), 32);
        assert!(restored_account.get("sessionEpoch").is_none());
        assert!(restored_account.get("revoked").is_none());
        assert_eq!(restored_account["user"], "admin");
        assert!(rx.recv_timeout(Duration::from_secs(2)).is_ok());
    }

    #[test]
    fn restore_keep_account_preserves_admin_credentials_and_ignores_account_files() {
        let dir = temp_config_dir("restore-keep-account");
        let current_settings = json!({
            "thirdLogin": {"current": true},
            "apiToken": "current-token",
            "other": "current",
        });
        std::fs::write(
            dir.join("gately.json"),
            serde_json::to_vec(&current_settings).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join("tokens.json"), br#"{"marker":"current"}"#).unwrap();
        let backup_settings = json!({
            "thirdLogin": {"backup": true},
            "apiToken": "backup-token",
            "other": "backup",
        });
        let archive = zip_bytes(vec![
            ("gately.json", serde_json::to_vec(&backup_settings).unwrap()),
            ("tokens.json", br#"{"marker":"backup"}"#.to_vec()),
        ]);
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());
        let keep = handler.handle(&multipart_request(archive, &[("keepAccount", "1")]));
        assert_eq!(keep.status, 200);
        assert_eq!(json_body(&keep)["restored"], 1);
        let settings = read_config(&dir, "gately");
        assert_eq!(settings["thirdLogin"], current_settings["thirdLogin"]);
        assert_eq!(settings["apiToken"], "current-token");
        assert_eq!(settings["other"], "backup");
        assert_eq!(read_config(&dir, "tokens")["marker"], "current");
        assert!(!dir.join("account.json").exists());

        let archive = zip_bytes(vec![(
            "gately.json",
            br#"{"thirdLogin":{},"other":"backup"}"#.to_vec(),
        )]);
        let rejected = handler.handle(&multipart_request(archive, &[("keepAccount", "true")]));
        assert_eq!(rejected.status, 400);
    }

    #[test]
    fn restore_rejects_missing_account_illegal_entries_and_invalid_json() {
        let dir = temp_config_dir("restore-invalid");
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());

        let missing = zip_bytes(vec![("gately.json", b"{}".to_vec())]);
        assert_eq!(handler.handle(&multipart_request(missing, &[])).status, 400);

        for name in ["../evil.json", "sub/evil.json", ".hidden.json", "evil.txt"] {
            let archive = zip_bytes(vec![
                ("account.json", b"{}".to_vec()),
                (name, b"{}".to_vec()),
            ]);
            let response = handler.handle(&multipart_request(archive, &[]));
            assert_eq!(response.status, 400, "entry {name} must be rejected");
        }

        let archive = zip_bytes(vec![("account.json", b"not-json".to_vec())]);
        let response = handler.handle(&multipart_request(archive, &[]));
        assert_eq!(response.status, 400);
        assert!(json_body(&response)["error"]
            .as_str()
            .unwrap()
            .contains("JSON"));
    }

    #[test]
    fn restore_encrypted_backup_reports_fixed_simplified_errors() {
        let dir = temp_config_dir("restore-encrypted");
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());
        let archive = b"GATELYBK1salt-nonce-ciphertext".to_vec();

        let missing = handler.handle(&multipart_request(archive.clone(), &[]));
        assert_eq!(missing.status, 422);
        assert_eq!(json_body(&missing)["error"], "备份已加密，需要提供备份口令");

        let wrong = handler.handle(&multipart_request(archive, &[("password", "wrong")]));
        assert_eq!(wrong.status, 400);
        assert_eq!(json_body(&wrong)["error"], "备份口令错误或文件已损坏");
    }

    #[test]
    fn backup_archive_round_trips_into_restore() {
        let dir = temp_config_dir("backup-round-trip");
        let account = json!({"sessionSecret": "old-session-secret", "user": "admin"});
        fs::write(
            dir.join("account.json"),
            serde_json::to_vec(&account).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("gately.json"), br#"{"listen":":1234"}"#).unwrap();
        fs::write(dir.join("notes.txt"), b"skip me").unwrap();

        let bytes = gately_backup::build_archive(&dir, SystemTime::now()).unwrap();
        assert!(bytes.starts_with(b"PK\x03\x04"));
        let files = parse_backup_zip(&bytes, "").unwrap();
        assert!(files.contains_key("account.json"));
        assert!(files["account.json"].is_object());
        assert!(files.contains_key("gately.json"));
        assert!(!files.contains_key("notes.txt"));

        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());
        let response = handler.handle(&multipart_request(bytes, &[]));
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["restored"], 2);
        assert_eq!(read_config(&dir, "gately")["listen"], ":1234");
    }

    #[test]
    fn backup_password_encryption_round_trips_and_sends_only_ciphertext() {
        let dir = temp_config_dir("backup-encrypted");
        let account = json!({"sessionSecret": "old-session-secret", "user": "admin"});
        fs::write(
            dir.join("account.json"),
            serde_json::to_vec(&account).unwrap(),
        )
        .unwrap();
        let settings = gately_backup::Settings {
            password: "secret".into(),
            local_enable: true,
            ..gately_backup::Settings::default()
        };
        let target = gately_backup::Target {
            name: "mail".into(),
            enable: true,
            kind: gately_backup::KIND_MAIL.into(),
            channel: "smtp".into(),
            ..gately_backup::Target::default()
        };
        struct CapturingMail(Arc<Mutex<Vec<Vec<u8>>>>);
        impl gately_backup::MailSender for CapturingMail {
            fn send(&self, _: &str, _: &str, _: &str, _: &str, data: &[u8]) -> Result<(), String> {
                self.0.lock().unwrap().push(data.to_vec());
                Ok(())
            }
        }
        let sent = Arc::new(Mutex::new(Vec::new()));
        let status = gately_backup::run_backup(
            &dir,
            &settings,
            &[target],
            "",
            None,
            Some(&CapturingMail(Arc::clone(&sent))),
            SystemTime::now(),
        );
        assert!(status
            .results
            .iter()
            .all(|result| result.warning.is_empty()));
        let local = status
            .results
            .iter()
            .find(|result| result.file.ends_with(".zip.enc"))
            .expect("口令非空时文件名仍为 .zip.enc");
        assert!(local.ok);
        let bytes = fs::read(gately_backup::local_dir(&dir).join(&local.file)).unwrap();
        assert!(bytes.starts_with(BACKUP_MAGIC));
        assert_eq!(sent.lock().unwrap().len(), 1);
        assert_eq!(sent.lock().unwrap()[0], bytes);

        let files = parse_backup_zip(&bytes, "secret").unwrap();
        assert!(files["account.json"].is_object());
        assert_eq!(
            parse_backup_zip(&bytes, "").unwrap_err(),
            (422, "备份已加密，需要提供备份口令".to_owned())
        );
        assert_eq!(
            parse_backup_zip(&bytes, "wrong").unwrap_err(),
            (400, "备份口令错误或文件已损坏".to_owned())
        );
        let mut tampered = bytes.clone();
        *tampered.last_mut().unwrap() ^= 0xff;
        assert_eq!(
            parse_backup_zip(&tampered, "secret").unwrap_err(),
            (400, "备份口令错误或文件已损坏".to_owned())
        );

        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());
        let response = handler.handle(&multipart_request(bytes, &[("password", "secret")]));
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response)["restored"], 1);
    }

    // ---------- /api/system/nettraffic ----------

    struct TestCounterSource {
        values: Arc<Mutex<NetTrafficCounters>>,
        calls: Arc<AtomicUsize>,
    }

    impl NetTrafficSource for TestCounterSource {
        fn counters(&self) -> NetTrafficCounters {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.values
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone()
        }
    }

    struct TestClock {
        now: Arc<Mutex<i64>>,
        offset: i64,
    }

    impl NetTrafficClock for TestClock {
        fn now(&self) -> i64 {
            *self.now.lock().unwrap_or_else(|error| error.into_inner())
        }

        fn local_parts(&self, secs: i64) -> NetTrafficLocalParts {
            let (year, month, day, hour, _, _) = unix_calendar_parts(secs + self.offset);
            NetTrafficLocalParts {
                year,
                month,
                day,
                hour,
            }
        }
    }

    fn net_at(value: &str) -> i64 {
        let date = &value[..10];
        let time = &value[11..];
        let year: i32 = date[..4].parse().unwrap();
        let month: i64 = date[5..7].parse().unwrap();
        let day: i64 = date[8..10].parse().unwrap();
        let hour: i64 = time[..2].parse().unwrap();
        let minute: i64 = time[3..5].parse().unwrap();
        super::days_from_civil(year as i64, month, day) * 86_400 + hour * 3600 + minute * 60
    }

    fn net_counter(rx: u64, tx: u64) -> NetTrafficCounter {
        NetTrafficCounter { rx, tx }
    }

    fn net_counters(entries: &[(&str, u64, u64)]) -> NetTrafficCounters {
        entries
            .iter()
            .map(|(name, rx, tx)| ((*name).to_owned(), net_counter(*rx, *tx)))
            .collect()
    }

    fn net_set_values(source: &TestCounterSource, entries: &[(&str, u64, u64)]) {
        *source
            .values
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = net_counters(entries);
    }

    fn net_advance(clock: &TestClock, now: i64) {
        *clock.now.lock().unwrap_or_else(|error| error.into_inner()) = now;
    }

    fn net_recorder(
        path: std::path::PathBuf,
        days: i32,
        initial: &[(&str, u64, u64)],
        now: i64,
        offset: i64,
    ) -> (NetTrafficRecorder, Arc<TestCounterSource>, Arc<TestClock>) {
        let source = Arc::new(TestCounterSource {
            values: Arc::new(Mutex::new(net_counters(initial))),
            calls: Arc::new(AtomicUsize::new(0)),
        });
        let clock = Arc::new(TestClock {
            now: Arc::new(Mutex::new(now)),
            offset,
        });
        let recorder = NetTrafficRecorder::open(
            path,
            days,
            source.clone() as Arc<dyn NetTrafficSource>,
            clock.clone() as Arc<dyn NetTrafficClock>,
        );
        (recorder, source, clock)
    }

    fn net_sample(
        recorder: &mut NetTrafficRecorder,
        source: &TestCounterSource,
        clock: &TestClock,
        now: i64,
        values: &[(&str, u64, u64)],
    ) {
        net_advance(clock, now);
        net_set_values(source, values);
        recorder.maybe_sample(true, 0);
    }

    fn net_fixture(
        initial: &[(&str, u64, u64)],
        now: i64,
        offset: i64,
        days: i32,
    ) -> (AuthFixtures, Arc<TestCounterSource>, Arc<TestClock>) {
        let fixtures = auth_fixtures();
        let source = Arc::new(TestCounterSource {
            values: Arc::new(Mutex::new(net_counters(initial))),
            calls: Arc::new(AtomicUsize::new(0)),
        });
        let clock = Arc::new(TestClock {
            now: Arc::new(Mutex::new(now)),
            offset,
        });
        fixtures.handler.set_nettraffic_deps(
            source.clone() as Arc<dyn NetTrafficSource>,
            clock.clone() as Arc<dyn NetTrafficClock>,
            days,
        );
        (fixtures, source, clock)
    }

    #[test]
    fn nettraffic_query_validation_and_shape() {
        let now = net_at("2026-12-16 12:00");
        let (fixtures, _, _) = net_fixture(&[("eth0", 100, 50)], now, 0, 90);
        fixtures.handler.sample_net_traffic_once();

        for (query, expected) in [
            ("date=2026-02-30", "日期格式应为 YYYY-MM-DD"),
            ("date=2026-2-03", "日期格式应为 YYYY-MM-DD"),
            ("date=not-a-date", "日期格式应为 YYYY-MM-DD"),
            ("days=0", "days 应在 1~365 之间"),
            ("days=366", "days 应在 1~365 之间"),
            ("days=abc", "days 应在 1~365 之间"),
        ] {
            let response = fixtures.handler.handle(&bearer_log_request(
                "GET",
                "/api/system/nettraffic",
                query,
                &fixtures.session,
            ));
            assert_eq!(response.status, 400, "query={query}");
            assert_eq!(json_body(&response)["error"], json!(expected));
        }

        for (query, expected_days, expected_mode) in [
            ("", 30, "daily"),
            ("days=7", 7, "daily"),
            ("date=2026-12-16&days=oops", 24, "hourly"),
        ] {
            let response = fixtures.handler.handle(&bearer_log_request(
                "GET",
                "/api/system/nettraffic",
                query,
                &fixtures.session,
            ));
            assert_eq!(response.status, 200, "query={query}");
            let body = json_body(&response);
            assert_eq!(body["enabled"], json!(true));
            assert_eq!(body["supported"], json!(true));
            assert_eq!(body["days"], json!(90));
            assert_eq!(body["mode"], json!(expected_mode));
            assert_eq!(body["rx"], json!(0));
            assert_eq!(body["tx"], json!(0));
            assert_eq!(body["points"].as_array().unwrap().len(), expected_days);
            assert!(body["nics"].as_array().is_some(), "nics 不能是 null");
            assert!(body.get("since").is_none());
            if expected_mode == "hourly" {
                assert_eq!(body["date"], json!("2026-12-16"));
                assert_eq!(body["points"][0]["label"], json!("00"));
                assert_eq!(body["points"][23]["label"], json!("23"));
            } else {
                assert!(body.get("date").is_none());
                assert_eq!(
                    body["points"][expected_days - 1]["label"],
                    json!("2026-12-16")
                );
            }
        }
    }

    #[test]
    fn nettraffic_empty_source_has_empty_arrays_and_supported_false() {
        let now = net_at("2026-12-16 12:00");
        let (fixtures, _, _) = net_fixture(&[], now, 0, 90);
        fixtures.handler.sample_net_traffic_once();
        let response = fixtures.handler.handle(&bearer_log_request(
            "GET",
            "/api/system/nettraffic",
            "",
            &fixtures.session,
        ));
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body["supported"], json!(false));
        assert_eq!(body["points"].as_array().unwrap().len(), 30);
        assert!(body["nics"].as_array().unwrap().is_empty());
        assert!(body.get("since").is_none());
        assert!(body.get("error").is_none());
    }

    #[test]
    fn nettraffic_demo_synthesizes_daily_points_and_sums() {
        let now = net_at("2026-12-16 12:00");
        let body = super::demo_net_traffic_response("days=7&nic=eth9", now);
        assert_eq!(body["enabled"], json!(true));
        assert_eq!(body["supported"], json!(true));
        assert_eq!(body["days"], json!(super::NET_TRAFFIC_DEFAULT_DAYS));
        assert_eq!(body["fileBytes"], json!(0));
        assert_eq!(body["mode"], json!("daily"));
        assert_eq!(body["nic"], json!("eth9"));
        assert!(body.get("date").is_none());
        let points = body["points"].as_array().unwrap();
        assert_eq!(points.len(), 7);
        let mut rx = 0u64;
        let mut tx = 0u64;
        for point in points {
            let rx_value = point["rx"].as_u64().unwrap();
            assert_eq!(point["tx"], json!(rx_value / 4));
            assert_eq!(point["label"].as_str().unwrap().len(), 10);
            rx += rx_value;
            tx += point["tx"].as_u64().unwrap();
        }
        assert_eq!(body["rx"], json!(rx));
        assert_eq!(body["tx"], json!(tx));
        let nics = body["nics"].as_array().unwrap();
        assert_eq!(nics.len(), 1);
        assert_eq!(nics[0]["name"], json!("eth0"));
        assert_eq!(nics[0]["rx"], json!(rx));
        assert_eq!(nics[0]["tx"], json!(tx));
        assert_eq!(body["since"], json!(now - 60 * 86400));
        // 同一时刻、同一查询得到完全相同的结果。
        assert_eq!(
            body,
            super::demo_net_traffic_response("days=7&nic=eth9", now)
        );
    }

    #[test]
    fn nettraffic_demo_hourly_invalid_inputs_and_handler_branch() {
        let now = net_at("2026-12-16 12:00");
        let hourly = super::demo_net_traffic_response("date=2026-11-27", now);
        assert_eq!(hourly["mode"], json!("hourly"));
        assert_eq!(hourly["date"], json!("2026-11-27"));
        assert!(hourly.get("nic").is_none());
        let points = hourly["points"].as_array().unwrap();
        assert_eq!(points.len(), 24);
        for (hour, point) in points.iter().enumerate() {
            assert_eq!(point["label"], json!(format!("{hour:02}")));
            let rx = point["rx"].as_u64().unwrap();
            assert_eq!(point["tx"], json!(rx / 5));
        }
        // Go 语义：非法 days 退化为 30、非法 date 退化为当天，均不报错。
        assert_eq!(
            super::demo_net_traffic_response("days=oops", now)["points"]
                .as_array()
                .unwrap()
                .len(),
            super::NET_TRAFFIC_QUERY_DEFAULT_DAYS
        );
        assert_eq!(
            super::demo_net_traffic_response("date=bad-date", now)["date"],
            json!("2026-12-16")
        );
        // 演示分支通过 handler 注入 demo=true 生效，无需改环境变量。
        let (fixtures, _, _) = net_fixture(&[], now, 0, 90);
        let app = fixtures.handler.app();
        let app = app.lock().unwrap_or_else(|error| error.into_inner());
        let response = fixtures.handler.nettraffic_response(&app, "days=2", true);
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body["enabled"], json!(true));
        assert_eq!(body["supported"], json!(true));
        assert_eq!(body["points"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn nettraffic_daily_hourly_aggregate_nic_filter_and_sort() {
        let dir = temp_config_dir("nettraffic-aggregate");
        let (mut recorder, source, clock) = net_recorder(
            dir.join("nettraffic.jsonl"),
            90,
            &[],
            net_at("2026-11-27 10:00"),
            0,
        );
        net_sample(
            &mut recorder,
            &source,
            &clock,
            net_at("2026-11-27 10:00"),
            &[("eth0", 0, 0), ("wg0", 0, 0)],
        );
        net_sample(
            &mut recorder,
            &source,
            &clock,
            net_at("2026-11-27 11:00"),
            &[("eth0", 100, 10), ("wg0", 40, 4)],
        );
        net_sample(
            &mut recorder,
            &source,
            &clock,
            net_at("2026-11-29 09:00"),
            &[("eth0", 300, 30), ("wg0", 40, 4)],
        );

        let all = recorder.daily(3, "");
        assert_eq!(all.points.len(), 3);
        assert_eq!(all.points[0].label, "2026-11-27");
        assert_eq!(all.points[0].rx, 140);
        assert_eq!(all.points[1].rx, 0);
        assert_eq!(all.points[2].label, "2026-11-29");
        assert_eq!(all.points[2].rx, 200);
        assert_eq!(all.rx, 340);
        assert_eq!(all.tx, 34);
        assert_eq!(all.since, Some(net_at("2026-11-27 11:00")));
        assert_eq!(all.nics.len(), 2);
        assert_eq!(all.nics[0].name, "eth0");
        assert_eq!(all.nics[1].name, "wg0");

        let filtered = recorder.daily(3, "wg0");
        assert_eq!(filtered.rx, 40);
        assert_eq!(filtered.tx, 4);
        assert_eq!(filtered.nic.as_deref(), Some("wg0"));
        assert_eq!(filtered.nics.len(), 2, "nic 过滤不影响 nics");
        assert_eq!(filtered.points[0].rx, 40);
        assert_eq!(filtered.points[2].rx, 0);

        let hourly = recorder.hourly(&super::parse_net_traffic_date("2026-11-27").unwrap(), "");
        assert_eq!(hourly.mode, "hourly");
        assert_eq!(hourly.date.as_deref(), Some("2026-11-27"));
        assert_eq!(hourly.points.len(), 24);
        assert_eq!(hourly.points[11].rx, 140);
        assert_eq!(hourly.rx, 140);
    }

    #[test]
    fn nettraffic_counter_first_sample_reset_zero_and_reappear() {
        let dir = temp_config_dir("nettraffic-counter");
        let (mut recorder, source, clock) = net_recorder(
            dir.join("nettraffic.jsonl"),
            90,
            &[],
            net_at("2026-11-29 10:00"),
            0,
        );
        net_sample(
            &mut recorder,
            &source,
            &clock,
            net_at("2026-11-29 10:00"),
            &[("eth0", 1000, 500)],
        );
        assert_eq!(recorder.daily(1, "").rx, 0, "首次采样只建基准");

        net_sample(
            &mut recorder,
            &source,
            &clock,
            net_at("2026-11-29 10:30"),
            &[("eth0", 1600, 700)],
        );
        net_sample(
            &mut recorder,
            &source,
            &clock,
            net_at("2026-11-29 10:31"),
            &[("eth0", 1600, 700)],
        );
        assert_eq!(recorder.daily(1, "").rx, 600, "零增量不应重复计入");

        net_sample(
            &mut recorder,
            &source,
            &clock,
            net_at("2026-11-29 10:32"),
            &[("eth0", 300, 100)],
        );
        assert_eq!(recorder.daily(1, "").rx, 900, "回退后按新值整体计入");

        net_sample(
            &mut recorder,
            &source,
            &clock,
            net_at("2026-11-29 10:33"),
            &[("wlan0", 1, 1)],
        );
        net_sample(
            &mut recorder,
            &source,
            &clock,
            net_at("2026-11-29 10:34"),
            &[("eth0", 99_999, 99_999)],
        );
        let result = recorder.daily(1, "");
        assert_eq!(result.rx, 900, "消失后重现只建基准");
        assert_eq!(result.tx, 300);
        assert!(source.calls.load(Ordering::SeqCst) >= 5);
    }

    #[test]
    fn nettraffic_days_clamp_and_local_boundary() {
        let dir = temp_config_dir("nettraffic-clamp");
        let now = net_at("2026-11-29 17:00");
        let (recorder, _, _) = net_recorder(dir.join("a.jsonl"), 0, &[], now, 0);
        assert_eq!(recorder.info().days, 90);
        assert_eq!(recorder.daily(0, "").points.len(), 1);
        assert_eq!(recorder.daily(500, "").points.len(), 365);

        let (recorder, _, _) = net_recorder(dir.join("b.jsonl"), 500, &[], now, 0);
        assert_eq!(recorder.info().days, 365);

        let (mut recorder, source, clock) = net_recorder(
            dir.join("c.jsonl"),
            90,
            &[],
            net_at("2026-11-29 15:00"),
            8 * 3600,
        );
        net_sample(
            &mut recorder,
            &source,
            &clock,
            net_at("2026-11-29 15:00"),
            &[("eth0", 0, 0)],
        );
        net_sample(
            &mut recorder,
            &source,
            &clock,
            net_at("2026-11-29 16:30"),
            &[("eth0", 500, 0)],
        );
        let daily = recorder.daily(2, "");
        assert_eq!(daily.points[0].label, "2026-11-29");
        assert_eq!(daily.points[1].label, "2026-11-30");
        assert_eq!(daily.points[1].rx, 500);
        let hourly = recorder.hourly(&super::parse_net_traffic_date("2026-11-30").unwrap(), "");
        assert_eq!(hourly.points[0].rx, 500);
    }

    #[test]
    fn nettraffic_persist_merges_duplicate_hours_and_skips_bad_lines() {
        let dir = temp_config_dir("nettraffic-persist");
        let path = dir.join("nettraffic.jsonl");
        let now = net_at("2026-12-16 12:00");
        let hour1 = super::net_floor_hour(now - 48 * 3600);
        let hour2 = super::net_floor_hour(now - 24 * 3600);
        let content = format!(
            "{{\"t\":{hour1},\"n\":{{\"eth0\":[10,2]}}}}\n\
             not json\n\
             {{\"t\":0,\"n\":{{\"eth0\":[99,99]}}}}\n\
             {}\n\
             {{\"t\":{hour2},\"n\":{{\"eth0\":[7,3]}}}}\n\
             {{\"t\":{hour1},\"n\":{{\"eth0\":[5,1]}}}}\n",
            "x".repeat(NET_TRAFFIC_MAX_LINE_BYTES + 10)
        );
        std::fs::write(&path, content).unwrap();

        let (recorder, _, _) = net_recorder(path.clone(), 90, &[], now, 0);
        let result = recorder.daily(7, "");
        assert_eq!(result.rx, 22);
        assert_eq!(result.tx, 6);
        assert_eq!(result.since, Some(hour1));

        let bytes = std::fs::read(&path).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains("not json"));
        assert!(!text.contains("xxx"));
        assert_eq!(text.lines().count(), 2);
        assert!(text.contains("\"eth0\":[15,3]"));
        assert_eq!(recorder.info().file_bytes, bytes.len() as i64);
        assert!(recorder.info().error.is_none());
    }

    #[test]
    fn nettraffic_flush_tracks_file_bytes_and_delete_clears_everything() {
        let now = net_at("2026-12-16 12:00");
        let (fixtures, source, clock) = net_fixture(&[("eth0", 0, 0)], now, 0, 90);
        let get =
            || bearer_log_request("GET", "/api/system/nettraffic", "days=2", &fixtures.session);
        fixtures.handler.sample_net_traffic_once();
        assert_eq!(fixtures.handler.handle(&get()).status, 200);
        net_advance(&clock, now + 60);
        net_set_values(&source, &[("eth0", 100, 50)]);
        fixtures.handler.sample_net_traffic_once();
        let second = fixtures.handler.handle(&get());
        assert_eq!(json_body(&second)["rx"], json!(100));
        net_advance(&clock, now + 700);
        net_set_values(&source, &[("eth0", 120, 60)]);
        fixtures.handler.sample_net_traffic_once();
        let flushed = fixtures.handler.handle(&get());
        let body = json_body(&flushed);
        assert_eq!(body["rx"], json!(120));
        let path = fixture_config_dir(&fixtures).join("nettraffic.jsonl");
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(body["fileBytes"], json!(bytes.len()));
        assert!(body.get("error").is_none());

        let deleted = fixtures.handler.handle(&bearer(
            "DELETE",
            "/api/system/nettraffic",
            &fixtures.session,
        ));
        assert_eq!(deleted.status, 200);
        assert_eq!(json_body(&deleted), json!({"ok": true}));
        assert!(!path.exists());
        let after = json_body(&fixtures.handler.handle(&get()));
        assert_eq!(after["fileBytes"], json!(0));
        assert_eq!(after["rx"], json!(0));
        assert_eq!(after["nics"].as_array().unwrap().len(), 0);
        assert!(after["points"]
            .as_array()
            .unwrap()
            .iter()
            .all(|point| point["rx"] == 0));
        assert!(after.get("since").is_none());
    }

    #[test]
    fn nettraffic_auth_matrix() {
        let now = net_at("2026-12-16 12:00");
        let (fixtures, _, _) = net_fixture(&[("eth0", 10, 10)], now, 0, 90);
        for token in [&fixtures.session, &fixtures.viewer, &fixtures.status_token] {
            assert_eq!(
                fixtures
                    .handler
                    .handle(&bearer("GET", "/api/system/nettraffic", token))
                    .status,
                200
            );
        }
        assert_eq!(
            fixtures
                .handler
                .handle(&Request::new("GET", "/api/system/nettraffic"))
                .status,
            401
        );
        for token in [&fixtures.logs_token, "invalid"] {
            let expected = if token == "invalid" { 401 } else { 403 };
            assert_eq!(
                fixtures
                    .handler
                    .handle(&bearer("GET", "/api/system/nettraffic", token))
                    .status,
                expected
            );
        }
        for token in [
            &fixtures.viewer,
            &fixtures.status_token,
            &fixtures.logs_token,
        ] {
            assert_eq!(
                fixtures
                    .handler
                    .handle(&bearer("DELETE", "/api/system/nettraffic", token))
                    .status,
                403
            );
        }
        assert_eq!(
            fixtures
                .handler
                .handle(&Request::new("DELETE", "/api/system/nettraffic"))
                .status,
            401
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer(
                    "DELETE",
                    "/api/system/nettraffic",
                    &fixtures.session
                ))
                .status,
            200
        );
    }

    #[cfg(unix)]
    #[test]
    fn nettraffic_proc_dev_parser_reads_rx_and_tx() {
        let line = "  eth0: 1234 10 0 0 0 0 0 0 5678 20 0 0 0 0 0 0";
        let (name, counter) = super::parse_proc_net_dev_line(line).unwrap();
        assert_eq!(name, "eth0");
        assert_eq!(counter.rx, 1234);
        assert_eq!(counter.tx, 5678);
        assert!(super::parse_proc_net_dev_line("  eth0: 1 2").is_none());
    }

    // ---------- 网流量后台采样 ----------

    fn net_set_enabled(handler: &AppHandler, enabled: bool) {
        handler
            .app()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .settings
            .disable_net_traffic = !enabled;
    }

    fn net_sampler_fixture(
        now: i64,
        enabled: bool,
    ) -> (
        Arc<AppHandler>,
        Arc<Runtime>,
        Arc<TestCounterSource>,
        Arc<TestClock>,
    ) {
        let fixtures = auth_fixtures();
        let handler = Arc::new(fixtures.handler);
        let config_dir = handler
            .app()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .config_dir()
            .to_path_buf();
        let source = Arc::new(TestCounterSource {
            values: Arc::new(Mutex::new(net_counters(&[("eth0", 100, 25)]))),
            calls: Arc::new(AtomicUsize::new(0)),
        });
        let clock = Arc::new(TestClock {
            now: Arc::new(Mutex::new(now)),
            offset: 0,
        });
        let recorder = NetTrafficRecorder::open(
            config_dir.join("nettraffic.jsonl"),
            90,
            source.clone() as Arc<dyn NetTrafficSource>,
            clock.clone() as Arc<dyn NetTrafficClock>,
        );
        handler.set_net_traffic_recorder(recorder);
        net_set_enabled(&handler, enabled);
        (handler, Runtime::new(), source, clock)
    }

    fn net_wait_for<F>(label: &str, predicate: F)
    where
        F: Fn() -> bool,
    {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !predicate() {
            assert!(Instant::now() < deadline, "等待 {label} 超时");
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn net_sampler_totals(handler: &AppHandler) -> (u64, u64) {
        let recorder = handler
            .net_traffic
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let result = recorder.daily(2, "");
        (result.rx, result.tx)
    }

    fn net_sampler_last_sample(handler: &AppHandler) -> Option<i64> {
        handler
            .net_traffic
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .last_sample
    }

    #[test]
    fn nettraffic_background_sampler_records_samples() {
        let now = net_at("2026-12-16 12:00");
        let (handler, runtime, source, clock) = net_sampler_fixture(now, true);
        handler.start_net_traffic_sampler_with_interval(
            Arc::clone(&runtime),
            Duration::from_millis(20),
        );
        net_wait_for("首次后台采样", || {
            source.calls.load(Ordering::SeqCst) >= 1
        });
        assert_eq!(net_sampler_totals(&handler), (0, 0), "首次采样只建基准");

        // 先更新计数器再推进假时钟，避免采样恰巧落在两次更新之间。
        net_set_values(&source, &[("eth0", 220, 55)]);
        net_advance(&clock, now + 90);
        net_wait_for("后台记录增量", || {
            net_sampler_totals(&handler).0 >= 120
        });
        assert_eq!(net_sampler_totals(&handler), (120, 30));
        runtime.cancel();
    }

    #[test]
    fn nettraffic_background_sampler_stops_after_cancel() {
        let now = net_at("2026-12-16 12:00");
        let (handler, runtime, source, clock) = net_sampler_fixture(now, true);
        handler.start_net_traffic_sampler_with_interval(
            Arc::clone(&runtime),
            Duration::from_millis(10),
        );
        net_wait_for("首次后台采样", || {
            source.calls.load(Ordering::SeqCst) >= 1
        });
        runtime.cancel();
        thread::sleep(Duration::from_millis(30));
        let calls_at_cancel = source.calls.load(Ordering::SeqCst);
        // 若采样线程仍在运行，推进假时钟越过 60 秒门限会触发再次采样。
        net_advance(&clock, now + 60);
        thread::sleep(Duration::from_millis(120));
        assert_eq!(
            source.calls.load(Ordering::SeqCst),
            calls_at_cancel,
            "取消后不应继续采样"
        );
        let _ = &handler;
    }

    #[test]
    fn nettraffic_background_sampler_disabled_only_clears_baseline() {
        let now = net_at("2026-12-16 12:00");
        let (handler, runtime, source, clock) = net_sampler_fixture(now, false);
        handler.start_net_traffic_sampler_with_interval(
            Arc::clone(&runtime),
            Duration::from_millis(10),
        );
        net_wait_for("关闭态清空基准", || {
            net_sampler_last_sample(&handler) == Some(now)
        });
        net_set_values(&source, &[("eth0", 500, 500)]);
        net_advance(&clock, now + 120);
        net_wait_for("关闭态刷新采样时刻", || {
            net_sampler_last_sample(&handler) == Some(now + 120)
        });
        {
            let recorder = handler
                .net_traffic
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            assert!(recorder.prev.is_empty(), "关闭时应只清基准");
            assert_eq!(source.calls.load(Ordering::SeqCst), 0, "关闭时不应读取网卡");
        }
        assert_eq!(net_sampler_totals(&handler), (0, 0));

        net_set_enabled(&handler, true);
        net_advance(&clock, now + 180);
        net_wait_for("开启后重建基准", || {
            net_sampler_last_sample(&handler) == Some(now + 180)
        });
        assert_eq!(
            net_sampler_totals(&handler),
            (0, 0),
            "重新开启后第一次采样不应补记关闭期间的流量"
        );

        net_set_values(&source, &[("eth0", 600, 520)]);
        net_advance(&clock, now + 240);
        net_wait_for("开启后记录增量", || {
            net_sampler_totals(&handler).0 >= 100
        });
        assert_eq!(net_sampler_totals(&handler), (100, 20));
        runtime.cancel();
    }

    #[test]
    fn nettraffic_get_does_not_read_counters() {
        let now = net_at("2026-12-16 12:00");
        let (fixtures, source, _) = net_fixture(&[("eth0", 100, 50)], now, 0, 90);
        assert_eq!(source.calls.load(Ordering::SeqCst), 0);
        for query in ["", "date=2026-12-16", "days=7"] {
            let response = fixtures.handler.handle(&bearer_log_request(
                "GET",
                "/api/system/nettraffic",
                query,
                &fixtures.session,
            ));
            assert_eq!(response.status, 200, "query={query}");
        }
        assert_eq!(
            source.calls.load(Ordering::SeqCst),
            0,
            "GET 不应读取网卡计数"
        );
    }

    #[test]
    fn nettraffic_flush_net_traffic_persists_pending_before_interval() {
        let now = net_at("2026-12-16 12:00");
        let (handler, runtime, source, clock) = net_sampler_fixture(now, true);
        handler.start_net_traffic_sampler_with_interval(
            Arc::clone(&runtime),
            Duration::from_millis(20),
        );
        net_wait_for("首次后台采样", || {
            source.calls.load(Ordering::SeqCst) >= 1
        });
        net_set_values(&source, &[("eth0", 220, 55)]);
        net_advance(&clock, now + 60);
        net_wait_for("首次增量", || net_sampler_totals(&handler).0 >= 120);

        // 第二次增量距上次落盘不足 10 分钟，只留在 pending 中。
        net_set_values(&source, &[("eth0", 320, 80)]);
        net_advance(&clock, now + 120);
        net_wait_for("未落盘增量", || net_sampler_totals(&handler).0 >= 220);
        let path = handler
            .app()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .config_dir()
            .join("nettraffic.jsonl");
        let bytes_before = fs::read(&path).unwrap_or_default().len();
        assert!(bytes_before > 0, "第一次增量应已落盘");

        handler.flush_net_traffic();
        let bytes_after = fs::read(&path).unwrap_or_default().len();
        assert!(
            bytes_after > bytes_before,
            "退出前 flush 应写入未到 10 分钟阈值的 pending 增量"
        );
        assert_eq!(net_sampler_totals(&handler), (220, 55));
        runtime.cancel();
    }

    // ---------- /api/system/upgrade ----------

    struct UpgradeFixture {
        handler: AppHandler,
        session: String,
        viewer: String,
        token: String,
        exe: PathBuf,
        restarts: Arc<AtomicUsize>,
    }

    fn upgrade_fixture() -> UpgradeFixture {
        let fixtures = auth_fixtures();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("gately-upgrade-test-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("gately");
        fs::write(&exe, b"old-binary").unwrap();
        fixtures.handler.set_upgrade_support(UpgradeSupport {
            supported: true,
            executable: exe.to_string_lossy().into_owned(),
            ..UpgradeSupport::default()
        });
        fixtures.handler.allow_upgrade_with_default_password(true);
        let restarts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&restarts);
        UpgradeFixture {
            handler: fixtures.handler.with_restart(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
            session: fixtures.session,
            viewer: fixtures.viewer,
            token: fixtures.status_token,
            exe,
            restarts,
        }
    }

    fn upgrade_release_body(tag: &str, asset_name: &str, size: usize) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "tag_name": tag,
            "assets": [
                {"name": asset_name, "browser_download_url": "https://example.test/pkg", "size": size},
                {"name": "checksums.txt", "browser_download_url": "https://example.test/sums", "size": 64},
                {"name": "checksums.txt.minisig", "browser_download_url": "https://example.test/sig", "size": 32},
            ],
        }))
        .unwrap()
    }

    fn upgrade_deps_for(
        release: Vec<u8>,
        asset_name: String,
        package: Vec<u8>,
        version: &'static str,
        release_delay: Duration,
    ) -> UpgradeDeps {
        let checksum = format!("{}  {asset_name}\n", super::sha256_hex(&package)).into_bytes();
        let package = Arc::new(package);
        UpgradeDeps {
            fetch: Arc::new(move |url, _proxy| match url {
                UPGRADE_RELEASE_API => {
                    if !release_delay.is_zero() {
                        thread::sleep(release_delay);
                    }
                    Ok((200, release.clone()))
                }
                "https://example.test/sums" => Ok((200, checksum.clone())),
                "https://example.test/sig" => Ok((200, b"fake signature".to_vec())),
                "https://example.test/pkg" => Ok((200, package.as_ref().clone())),
                other => Err(format!("unexpected url: {other}")),
            }),
            probe: Arc::new(move |_path| Ok(version.to_owned())),
            verify: Arc::new(|_checksums, _signature| Ok("512082B4037581F0".to_owned())),
            install_package: Arc::new(|_manager, _data| Ok(())),
            now: Arc::new(SystemTime::now),
        }
    }

    fn wait_for_upgrade_state(handler: &AppHandler, session: &str, wanted: &[&str]) -> Value {
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let body =
                json_body(&handler.handle(&bearer("GET", "/api/system/upgrade/status", session)));
            let state = body["state"].as_str().unwrap_or("");
            if wanted.contains(&state) {
                return body;
            }
            assert!(
                Instant::now() < deadline,
                "等待升级状态 {:?} 超时，当前状态 {state}",
                wanted
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn upgrade_endpoints_reject_tokens_readonly_and_anonymous() {
        let fixture = upgrade_fixture();
        let initial = json_body(&fixture.handler.handle(&bearer(
            "GET",
            "/api/system/upgrade/status",
            &fixture.session,
        )));
        assert_eq!(initial["state"], "");
        assert_eq!(initial["downloaded"], 0);
        assert_eq!(initial["total"], 0);
        for path in [
            "/api/system/upgrade",
            "/api/system/upgrade/cancel",
            "/api/system/upgrade/upload",
        ] {
            assert_eq!(
                fixture.handler.handle(&Request::new("POST", path)).status,
                401
            );
            assert_eq!(
                fixture
                    .handler
                    .handle(&bearer("POST", path, &fixture.token))
                    .status,
                403
            );
            assert_eq!(
                fixture
                    .handler
                    .handle(&bearer("POST", path, &fixture.viewer))
                    .status,
                403
            );
        }
        assert_eq!(
            fixture
                .handler
                .handle(&Request::new("GET", "/api/system/upgrade/status"))
                .status,
            401
        );
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/system/upgrade/status", &fixture.token))
                .status,
            403
        );
        assert_eq!(
            fixture
                .handler
                .handle(&bearer(
                    "GET",
                    "/api/system/upgrade/status",
                    &fixture.viewer
                ))
                .status,
            403
        );
    }

    #[test]
    fn upgrade_post_and_default_password_guard() {
        let fixtures = auth_fixtures();
        let response =
            fixtures
                .handler
                .handle(&bearer("POST", "/api/system/upgrade", &fixtures.session));
        assert_eq!(response.status, 403);
        assert!(json_body(&response)["error"]
            .as_str()
            .unwrap_or("")
            .contains("默认密码"));
    }

    #[test]
    fn upgrade_online_downloads_verifies_installs_and_schedules_restart() {
        let fixture = upgrade_fixture();
        let package = b"new-binary".to_vec();
        let asset = format!(
            "gately_v0.2.0_{}_{}.tar.gz",
            upgrade_goos(),
            upgrade_goarch()
        );
        let release = upgrade_release_body("v0.2.0", &asset, package.len());
        fixture.handler.set_upgrade_deps(upgrade_deps_for(
            release,
            asset,
            package.clone(),
            "v0.2.0",
            Duration::ZERO,
        ));
        let accepted =
            fixture
                .handler
                .handle(&bearer("POST", "/api/system/upgrade", &fixture.session));
        assert_eq!(accepted.status, 202);
        let initial = json_body(&accepted);
        assert_eq!(initial["state"], "checking");
        assert_eq!(initial["from"], "v0.1.0");
        assert!(!initial["startedAt"].as_str().unwrap_or("").is_empty());
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("POST", "/api/system/upgrade", &fixture.session))
                .status,
            409
        );
        let final_state = wait_for_upgrade_state(
            &fixture.handler,
            &fixture.session,
            &["restarting", "failed", "canceled"],
        );
        assert_eq!(final_state["state"], "restarting");
        assert_eq!(final_state["to"], "v0.2.0");
        assert_eq!(final_state["downloaded"], package.len());
        assert_eq!(final_state["total"], package.len());
        assert_eq!(fs::read(&fixture.exe).unwrap(), package);
        assert_eq!(
            fs::read(format!("{}.old", fixture.exe.display())).unwrap(),
            b"old-binary"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while fixture.restarts.load(Ordering::SeqCst) == 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(fixture.restarts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn upgrade_cancel_marks_canceled_and_releases_lock() {
        let fixture = upgrade_fixture();
        let package = b"new-binary".to_vec();
        let asset = format!(
            "gately_v0.2.0_{}_{}.tar.gz",
            upgrade_goos(),
            upgrade_goarch()
        );
        let release = upgrade_release_body("v0.2.0", &asset, package.len());
        fixture.handler.set_upgrade_deps(upgrade_deps_for(
            release,
            asset,
            package,
            "v0.2.0",
            Duration::from_millis(400),
        ));
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("POST", "/api/system/upgrade", &fixture.session))
                .status,
            202
        );
        let canceled = fixture.handler.handle(&bearer(
            "POST",
            "/api/system/upgrade/cancel",
            &fixture.session,
        ));
        assert_eq!(canceled.status, 200);
        assert_eq!(json_body(&canceled)["ok"], true);
        let state = wait_for_upgrade_state(
            &fixture.handler,
            &fixture.session,
            &["canceled", "failed", "restarting"],
        );
        assert_eq!(state["state"], "canceled");
        assert_eq!(state["error"].as_str().unwrap_or(""), "");
        assert_eq!(
            fixture
                .handler
                .handle(&bearer(
                    "POST",
                    "/api/system/upgrade/cancel",
                    &fixture.session
                ))
                .status,
            409
        );
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("POST", "/api/system/upgrade", &fixture.session))
                .status,
            202
        );
    }

    #[test]
    fn upgrade_upload_accepts_bare_binary_and_allows_downgrade() {
        let fixture = upgrade_fixture();
        fixture.handler.set_upgrade_deps(UpgradeDeps {
            fetch: Arc::new(|_url, _proxy| Err("上传升级不应访问网络".to_owned())),
            probe: Arc::new(|_path| Ok("v0.0.9".to_owned())),
            verify: Arc::new(|_checksums, _signature| Ok("512082B4037581F0".to_owned())),
            install_package: Arc::new(|_manager, _data| Ok(())),
            now: Arc::new(SystemTime::now),
        });
        let boundary = "----gately-upgrade-test";
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"gately\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(b"new-binary");
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let mut request = bearer("POST", "/api/system/upgrade/upload", &fixture.session);
        request.headers.push((
            "content-type".into(),
            format!("multipart/form-data; boundary={boundary}"),
        ));
        request.body = body;
        let response = fixture.handler.handle(&request);
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body["from"], "v0.1.0");
        assert_eq!(body["to"], "v0.0.9");
        assert_eq!(body["executable"], fixture.exe.to_string_lossy().as_ref());
        assert_eq!(
            body["previous"],
            format!("{}.old", fixture.exe.to_string_lossy())
        );
        assert_eq!(fs::read(&fixture.exe).unwrap(), b"new-binary");
    }

    #[test]
    fn upgrade_rejects_custom_build_and_package_upload() {
        let fixture = upgrade_fixture();
        fixture.handler.set_upgrade_support(UpgradeSupport {
            supported: true,
            executable: fixture.exe.to_string_lossy().into_owned(),
            custom: true,
            ..UpgradeSupport::default()
        });
        let response =
            fixture
                .handler
                .handle(&bearer("POST", "/api/system/upgrade", &fixture.session));
        assert_eq!(response.status, 409);
        assert!(json_body(&response)["error"]
            .as_str()
            .unwrap_or("")
            .contains("build.gately.cn"));
        fixture.handler.set_upgrade_support(UpgradeSupport {
            supported: true,
            executable: fixture.exe.to_string_lossy().into_owned(),
            package: "opkg".to_owned(),
            ..UpgradeSupport::default()
        });
        let response = fixture
            .handler
            .handle(&Request::new("POST", "/api/system/upgrade/upload"));
        assert_eq!(response.status, 401);
    }

    // ---------- /api/system/access-path ----------

    fn write_access_config(handler: &AppHandler, module: &str, config: Value) {
        let app = handler.app();
        let dir = app
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .config_dir()
            .to_path_buf();
        let store = Store::open(dir).unwrap();
        store
            .save_raw(module, &serde_json::to_vec(&config).unwrap())
            .unwrap();
    }

    fn access_request_peer(
        method: &str,
        path: &str,
        token: &str,
        body: Option<Value>,
        peer: &str,
        remote: &str,
    ) -> Request {
        let mut request = bearer(method, path, token);
        request
            .headers
            .push((gately_http::REMOTE_ADDR_HEADER.into(), remote.to_owned()));
        request
            .headers
            .push(("x-forwarded-for".into(), peer.to_owned()));
        if let Some(body) = body {
            request.body = serde_json::to_vec(&body).unwrap();
        }
        request
    }

    fn access_request(method: &str, path: &str, token: &str, body: Option<Value>) -> Request {
        access_request_peer(method, path, token, body, "203.0.113.9", "127.0.0.1:34567")
    }

    fn access_check_peer(
        handler: &AppHandler,
        token: &str,
        method: &str,
        path: &str,
        body: Value,
        peer: &str,
        remote: &str,
    ) -> Vec<Value> {
        let response = handler.handle(&access_request_peer(
            "POST",
            "/api/system/access-path/check",
            token,
            Some(json!({"method": method, "path": path, "body": body})),
            peer,
            remote,
        ));
        assert_eq!(response.status, 200);
        json_body(&response)["risks"].as_array().unwrap().clone()
    }

    fn access_check(
        handler: &AppHandler,
        token: &str,
        method: &str,
        path: &str,
        body: Value,
    ) -> Vec<Value> {
        access_check_peer(
            handler,
            token,
            method,
            path,
            body,
            "203.0.113.10",
            "127.0.0.1:34568",
        )
    }

    #[test]
    fn access_path_traces_registered_hop_and_names() {
        let fixtures = auth_fixtures();
        fixtures.handler.allow_upgrade_with_default_password(true);
        write_access_config(
            &fixtures.handler,
            "portforward",
            json!({"rules": [{"key": "pf", "name": "entry", "enable": true, "listenAddress": "127.0.0.1"}]}),
        );
        let _guard = hops::track(
            Some("127.0.0.1:23456".parse().unwrap()),
            Some("127.0.0.1:34567".parse().unwrap()),
            "203.0.113.9:5000",
            hops::Hop {
                module: "portforward".into(),
                rule: "pf".into(),
                ..hops::Hop::default()
            },
        )
        .unwrap();
        let body = json_body(&fixtures.handler.handle(&access_request(
            "GET",
            "/api/system/access-path",
            &fixtures.session,
            None,
        )));
        assert_eq!(body["hops"][0]["kind"], "client");
        assert_eq!(body["hops"][0]["addr"], "203.0.113.9:5000");
        assert_eq!(body["hops"][1]["kind"], "portforward");
        assert_eq!(body["hops"][1]["rule"], "pf");
        assert_eq!(body["hops"][1]["name"], "entry");
        assert_eq!(body["hops"][2]["kind"], "admin");
        let direct =
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/access-path", &fixtures.session));
        assert!(!String::from_utf8_lossy(&direct.body).contains("portforward"));
    }

    #[test]
    fn access_path_decodes_signed_webservice_hops_and_ignores_forged_header() {
        let fixtures = auth_fixtures();
        let trace = |header: Option<String>, remote: &str| {
            let mut request = access_request_peer(
                "GET",
                "/api/system/access-path",
                &fixtures.session,
                None,
                "203.0.113.9",
                remote,
            );
            if let Some(header) = header {
                request.headers.push((hops::HEADER.into(), header));
            }
            json_body(&fixtures.handler.handle(&request))
        };
        let sign = |context: gately_webservice::HopContext| {
            let mut headers = Vec::new();
            gately_webservice::mark_admin_hop(
                &mut headers,
                gately_webservice::AdminDest::Admin,
                "http://127.0.0.1:16680",
                &context,
            );
            headers.pop().expect("应写入访问路径头").1
        };
        let context =
            |rule: &str, site: &str, peer: &str, client: &str| gately_webservice::HopContext {
                listener_key: rule.into(),
                site: site.into(),
                peer: peer.into(),
                listen: "127.0.0.1:18080".into(),
                local_port: 0,
                client: client.into(),
                client_ap: String::new(),
            };
        let local = sign(context("l", "s", "127.0.0.1:41000", "127.0.0.1:41000"));
        let body = trace(Some(local), "127.0.0.1:40000");
        let hops_view = body["hops"].as_array().unwrap();
        assert_eq!(hops_view.len(), 3);
        assert_eq!(hops_view[0]["kind"], "local");
        assert_eq!(hops_view[1]["kind"], "webservice");
        assert_eq!(hops_view[2]["kind"], "admin");

        let forwarded = sign(context("l", "s", "127.0.0.1:41000", "203.0.113.9:5000"));
        let body = trace(Some(forwarded), "127.0.0.1:40000");
        let hops_view = body["hops"].as_array().unwrap();
        assert_eq!(hops_view.len(), 4);
        assert_eq!(hops_view[0]["kind"], "client");
        assert_eq!(hops_view[0]["addr"], "203.0.113.9:5000");
        assert_eq!(hops_view[1]["kind"], "local");

        let outer = hops::Hop {
            module: "webservice".into(),
            rule: "out".into(),
            site: "so".into(),
            peer: "198.51.100.8:6000".into(),
            to_port: 43000,
            ..hops::Hop::default()
        };
        let mut headers = vec![(hops::HEADER.into(), hops::encode(&outer).unwrap())];
        let inner_context = gately_webservice::HopContext {
            listener_key: "in".into(),
            site: "si".into(),
            peer: "127.0.0.1:42000".into(),
            listen: "127.0.0.1:18080".into(),
            local_port: 43000,
            client: String::new(),
            client_ap: String::new(),
        };
        gately_webservice::mark_admin_hop(
            &mut headers,
            gately_webservice::AdminDest::Admin,
            "http://127.0.0.1:16680",
            &inner_context,
        );
        let nested = headers.pop().expect("应写入访问路径头").1;
        let body = trace(Some(nested), "127.0.0.1:40000");
        let hops_view = body["hops"].as_array().unwrap();
        assert_eq!(hops_view.len(), 4);
        assert_eq!(hops_view[0]["addr"], "198.51.100.8:6000");
        assert_eq!(hops_view[1]["rule"], "out");
        assert_eq!(hops_view[2]["rule"], "in");
        assert_eq!(hops_view[3]["kind"], "admin");

        let body = trace(Some("e30.forged".into()), "198.51.100.7:1234");
        let hops_view = body["hops"].as_array().unwrap();
        assert_eq!(hops_view.len(), 2);
        assert_eq!(hops_view[0]["addr"], "198.51.100.7:1234");
        assert_eq!(hops_view[1]["kind"], "admin");
    }

    #[test]
    fn access_path_check_reports_edit_disable_and_settings_risks() {
        let fixtures = auth_fixtures();
        fixtures.handler.allow_upgrade_with_default_password(true);
        write_access_config(
            &fixtures.handler,
            "portforward",
            json!({
                "settings": {"enable": true},
                "rules": [{"key": "pf", "name": "entry", "enable": true, "listenAddress": "127.0.0.1", "targetPorts": "2"}],
            }),
        );
        let _guard = hops::track(
            Some("127.0.0.1:23457".parse().unwrap()),
            Some("127.0.0.1:34568".parse().unwrap()),
            "203.0.113.10:5000",
            hops::Hop {
                module: "portforward".into(),
                rule: "pf".into(),
                ..hops::Hop::default()
            },
        )
        .unwrap();
        let risks = access_check(
            &fixtures.handler,
            &fixtures.session,
            "PUT",
            "/api/portforward/rules/pf",
            json!({"targetPorts": "1"}),
        );
        assert_eq!(risks[0]["kind"], "edit");
        assert_eq!(risks[0]["hop"], 1);
        assert_eq!(risks[0]["fields"][0], "targetPorts");
        let cosmetic = access_check(
            &fixtures.handler,
            &fixtures.session,
            "PUT",
            "/api/portforward/rules/pf",
            json!({"remark": "changed"}),
        );
        assert!(cosmetic.is_empty());
        let listen = access_check(
            &fixtures.handler,
            &fixtures.session,
            "PUT",
            "/api/portforward/rules/pf",
            json!({"listenAddress": "192.0.2.123"}),
        );
        assert_eq!(listen[0]["kind"], "edit");
        assert_eq!(listen[1]["kind"], "listenUnavailable");
        assert_eq!(listen[1]["addr"], "192.0.2.123");
        assert!(!listen[1]["error"].as_str().unwrap_or("").is_empty());
        let disabled = access_check(
            &fixtures.handler,
            &fixtures.session,
            "PUT",
            "/api/portforward/rules/pf/enable",
            json!({"enable": false}),
        );
        assert_eq!(disabled[0]["kind"], "disable");
        let module_off = access_check(
            &fixtures.handler,
            &fixtures.session,
            "PUT",
            "/api/portforward/settings",
            json!({"enable": false}),
        );
        assert_eq!(module_off[0]["kind"], "moduleOff");
        assert_eq!(module_off[0]["module"], "portforward");
        let settings = access_check(
            &fixtures.handler,
            &fixtures.session,
            "PUT",
            "/api/system/settings",
            json!({
                "listen": "127.0.0.1:18081",
                "disabledModules": ["portforward"],
                "lanOnly": true,
            }),
        );
        let kinds: Vec<&str> = settings
            .iter()
            .filter_map(|risk| risk["kind"].as_str())
            .collect();
        assert!(kinds.contains(&"moduleOff"));
        assert!(kinds.contains(&"lanOnly"));
    }

    #[test]
    fn access_loose_equal_matches_go_json_semantics() {
        assert!(access_loose_equal(&serde_json::Value::Null, &json!([])));
        assert!(access_loose_equal(&serde_json::Value::Null, &json!({})));
        assert!(access_loose_equal(&serde_json::Value::Null, &json!("")));
        assert!(!access_loose_equal(&serde_json::Value::Null, &json!(false)));
        assert!(!access_loose_equal(&serde_json::Value::Null, &json!(0)));
        assert!(access_loose_equal(&json!("********"), &json!("secret")));
        assert!(!access_loose_equal(&json!("secret"), &json!("********")));
        assert!(!access_loose_equal(&json!("a"), &json!("b")));
        assert!(access_loose_equal(
            &json!([{"name": "x", "port": 1.0}]),
            &json!([{"name": "y", "port": 1.0}])
        ));
        assert!(!access_loose_equal(
            &json!([{"port": 2.0}]),
            &json!([{"port": 1.0}])
        ));
        assert!(!access_loose_equal(
            &json!({"secret": "********"}),
            &json!({"secret": "real"})
        ));
        assert!(access_loose_equal(&json!(["********"]), &json!(["real"])));
        assert!(access_loose_equal(
            &json!({"secret": "********"}),
            &json!({"secret": "********"})
        ));
        assert!(access_loose_equal(&json!(1), &json!(1.0)));
        assert!(access_loose_equal(
            &json!(9007199254740993i64),
            &json!(9007199254740992i64)
        ));
        assert!(access_loose_equal(
            &json!({"port": 1, "extra": 2}),
            &json!({"port": 1})
        ));
        assert!(!access_loose_equal(
            &json!({"port": 2}),
            &json!({"port": 1})
        ));
        assert_eq!(
            access_changed_fields(
                json!({"z": 2, "a": 2, "name": "x"}).as_object().unwrap(),
                json!({"z": 1, "a": 1, "name": "y"}).as_object().unwrap(),
                &[],
                "",
            ),
            vec!["a".to_owned(), "z".to_owned()]
        );
    }

    #[test]
    fn access_path_webservice_fields_keep_go_append_order() {
        let fixtures = auth_fixtures();
        write_access_config(
            &fixtures.handler,
            "webservice",
            json!({
                "listeners": [{
                    "key": "ls",
                    "enable": true,
                    "upstreamProxy": "old",
                    "sites": [{
                        "key": "site",
                        "enable": true,
                        "domains": ["a.example.com"],
                        "targets": ["http://127.0.0.1:9001"]
                    }]
                }]
            }),
        );
        let app = fixtures.handler.app();
        let app = app.lock().unwrap_or_else(|error| error.into_inner());
        let hop = AccessPathHop {
            kind: "webservice".into(),
            rule: "ls".into(),
            site: "site".into(),
            ..AccessPathHop::default()
        };
        let body = json!({
            "upstreamProxy": "new",
            "sites": [{
                "key": "site",
                "enable": true,
                "domains": ["b.example.com"],
                "targets": ["http://127.0.0.1:9001"]
            }]
        });
        let risks = access_item_risks(&app, "webservice", &hop, 0, &body);
        assert_eq!(risks.len(), 1);
        assert_eq!(risks[0].kind, "edit");
        assert_eq!(
            risks[0].fields,
            vec!["upstreamProxy".to_owned(), "site.domains".to_owned()]
        );
    }

    #[test]
    fn access_path_auth_matrix_and_default_password_guard() {
        let fixtures = auth_fixtures();
        assert_eq!(
            fixtures
                .handler
                .handle(&Request::new("GET", "/api/system/access-path"))
                .status,
            401
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer(
                    "GET",
                    "/api/system/access-path",
                    &fixtures.status_token
                ))
                .status,
            403
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/access-path", &fixtures.viewer))
                .status,
            403
        );
        assert_eq!(
            fixtures
                .handler
                .handle(&bearer("GET", "/api/system/access-path", &fixtures.session))
                .status,
            200
        );
        let response = fixtures.handler.handle(&access_request(
            "POST",
            "/api/system/access-path/check",
            &fixtures.session,
            Some(json!({"method": "PUT", "path": "/api/system/settings", "body": {}})),
        ));
        assert_eq!(response.status, 403);
        assert!(json_body(&response)["error"]
            .as_str()
            .unwrap_or("")
            .contains("默认密码"));
    }

    struct DomainModule {
        id: &'static str,
        title: &'static str,
    }

    impl Module for DomainModule {
        fn id(&self) -> &'static str {
            self.id
        }

        fn title(&self) -> &'static str {
            self.title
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
            Some(Response::text(200, "ok"))
        }
    }

    struct TokenFixture {
        handler: AppHandler,
        admin: String,
    }

    fn token_fixture() -> TokenFixture {
        let dir = temp_config_dir("token-endpoints");
        let mut opts = Options::new(&dir);
        opts.modules = vec![
            Box::new(DomainModule {
                id: "ddns",
                title: "动态域名",
            }),
            Box::new(DomainModule {
                id: "storage",
                title: "存储",
            }),
            Box::new(DomainModule {
                id: "plain",
                title: "普通模块",
            }),
        ];
        opts.absent.insert("not-compiled".into());
        opts.settings = Some(gately_core::Settings {
            disabled_modules: vec!["ddns".into()],
            ..gately_core::Settings::default()
        });
        let app = App::new(opts).unwrap();
        let handler = AppHandler::with_auth(app, &dir).unwrap();
        let mut login = Request::new("POST", "/api/login");
        login.body = serde_json::to_vec(&json!({
            "username": "admin",
            "password": DEFAULT_PASSWORD,
        }))
        .unwrap();
        let response = handler.handle(&login);
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );
        TokenFixture {
            admin: cookie_token(&response),
            handler,
        }
    }

    fn token_json(method: &str, path: &str, session: &str, value: Value) -> Request {
        let mut request = bearer(method, path, session);
        request.body = serde_json::to_vec(&value).unwrap();
        request
    }

    #[test]
    fn token_endpoints_crud_with_concrete_scopes() {
        let fixture = token_fixture();
        let created = fixture.handler.handle(&token_json(
            "POST",
            "/api/tokens",
            &fixture.admin,
            json!({"name": "ci", "scopes": ["status:read"]}),
        ));
        assert_eq!(
            created.status,
            200,
            "{}",
            String::from_utf8_lossy(&created.body)
        );
        let created = json_body(&created);
        assert_eq!(created["token"]["scopes"], json!(["status:read"]));
        assert!(created["secret"].as_str().unwrap().starts_with("gtl_"));
        assert!(created["token"].get("hash").is_none());
        let id = created["token"]["id"].as_str().unwrap().to_owned();
        let old_secret = created["secret"].as_str().unwrap().to_owned();

        // 被禁用的编译模块仍是合法权限域。
        let second = fixture.handler.handle(&token_json(
            "POST",
            "/api/tokens",
            &fixture.admin,
            json!({"name": "ops", "scopes": ["ddns:write"]}),
        ));
        assert_eq!(
            second.status,
            200,
            "{}",
            String::from_utf8_lossy(&second.body)
        );
        let second_id = json_body(&second)["token"]["id"]
            .as_str()
            .unwrap()
            .to_owned();

        let list = fixture
            .handler
            .handle(&bearer("GET", "/api/tokens", &fixture.admin));
        assert_eq!(list.status, 200);
        let items = json_body(&list).as_array().unwrap().clone();
        assert_eq!(items.len(), 2);
        assert!(items
            .iter()
            .all(|item| item.get("hash").is_none() && item.get("secret").is_none()));

        let updated = fixture.handler.handle(&token_json(
            "PUT",
            &format!("/api/tokens/{id}"),
            &fixture.admin,
            json!({
                "name": "ci-2",
                "scopes": ["status:read", "logs:read"],
                "expiresAt": null,
                "disabled": false,
            }),
        ));
        assert_eq!(
            updated.status,
            200,
            "{}",
            String::from_utf8_lossy(&updated.body)
        );
        assert_eq!(json_body(&updated)["name"], json!("ci-2"));
        assert_eq!(
            json_body(&updated)["scopes"],
            json!(["logs:read", "status:read"])
        );

        let ordered = fixture.handler.handle(&token_json(
            "PUT",
            "/api/tokens/order",
            &fixture.admin,
            json!({"keys": [&second_id, &id]}),
        ));
        assert_eq!(ordered.status, 200);
        assert_eq!(json_body(&ordered), json!({"ok": true}));
        let list = fixture
            .handler
            .handle(&bearer("GET", "/api/tokens", &fixture.admin));
        let body = json_body(&list);
        let names: Vec<&str> = body
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["ops", "ci-2"]);

        let grouped = fixture.handler.handle(&token_json(
            "PUT",
            "/api/tokens/group",
            &fixture.admin,
            json!({"keys": [&id], "group": "team"}),
        ));
        assert_eq!(grouped.status, 200);
        let list = fixture
            .handler
            .handle(&bearer("GET", "/api/tokens", &fixture.admin));
        let body = json_body(&list);
        let grouped = body
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"].as_str() == Some(&id))
            .unwrap();
        assert_eq!(grouped["group"], json!("team"));

        let regenerated = fixture.handler.handle(&bearer(
            "POST",
            &format!("/api/tokens/{id}/regenerate"),
            &fixture.admin,
        ));
        assert_eq!(
            regenerated.status,
            200,
            "{}",
            String::from_utf8_lossy(&regenerated.body)
        );
        let regenerated = json_body(&regenerated);
        let new_secret = regenerated["secret"].as_str().unwrap().to_owned();
        assert_ne!(new_secret, old_secret);
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/status", &old_secret))
                .status,
            401
        );
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/status", &new_secret))
                .status,
            200
        );

        let deleted = fixture.handler.handle(&bearer(
            "DELETE",
            &format!("/api/tokens/{id}"),
            &fixture.admin,
        ));
        assert_eq!(deleted.status, 200);
        assert_eq!(json_body(&deleted), json!({"ok": true}));
        let list = fixture
            .handler
            .handle(&bearer("GET", "/api/tokens", &fixture.admin));
        assert_eq!(json_body(&list).as_array().unwrap().len(), 1);
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/status", &new_secret))
                .status,
            401
        );

        let messages: Vec<String> = {
            let app_handle = fixture.handler.app();
            let app = app_handle.lock().unwrap_or_else(|error| error.into_inner());
            app.logs()
                .lines(usize::MAX)
                .into_iter()
                .map(|entry| entry.message)
                .collect()
        };
        assert!(messages
            .iter()
            .any(|message| message.contains("已创建 API 令牌“ci”，权限: status:read")));
        assert!(
            messages
                .iter()
                .any(|message| message
                    .contains("已修改 API 令牌“ci-2”，权限: logs:read, status:read"))
        );
        assert!(messages
            .iter()
            .any(|message| message.contains("已重新生成 API 令牌“ci-2”，旧值立即失效")));
        assert!(messages
            .iter()
            .any(|message| message.contains("已删除 API 令牌“ci-2”")));
    }

    #[test]
    fn token_scopes_endpoint_matches_go_shape() {
        let fixture = token_fixture();
        let scopes = fixture
            .handler
            .handle(&bearer("GET", "/api/tokens/scopes", &fixture.admin));
        assert_eq!(scopes.status, 200);
        let scopes = json_body(&scopes).as_array().unwrap().clone();
        assert_eq!(scopes.len(), 8);
        let domain = |id: &str| {
            scopes
                .iter()
                .find(|item| item["id"].as_str() == Some(id))
                .unwrap()
                .clone()
        };
        assert_eq!(
            domain("ddns"),
            json!({"id": "ddns", "title": "动态域名", "builtin": false, "canExec": true})
        );
        assert_eq!(
            domain("storage"),
            json!({"id": "storage", "title": "存储", "builtin": false, "canFiles": true})
        );
        assert_eq!(
            domain("plain"),
            json!({"id": "plain", "title": "普通模块", "builtin": false})
        );
        assert_eq!(
            domain("status"),
            json!({"id": "status", "title": "系统状态", "builtin": true, "readOnly": true})
        );
        assert_eq!(
            domain("logs"),
            json!({"id": "logs", "title": "系统日志", "builtin": true, "readOnly": true})
        );
        assert_eq!(
            domain("metrics"),
            json!({"id": "metrics", "title": "监控指标（Prometheus）", "builtin": true, "readOnly": true})
        );
        assert_eq!(
            domain("import"),
            json!({"id": "import", "title": "Lucky 配置导入", "builtin": true, "writeOnly": true})
        );
        assert_eq!(
            domain("fileusers"),
            json!({"id": "fileusers", "title": "文件服务共享用户", "builtin": true, "canFiles": true})
        );

        // 未编译进来的模块仍是合法权限域。
        let created = fixture.handler.handle(&token_json(
            "POST",
            "/api/tokens",
            &fixture.admin,
            json!({"name": "legacy", "scopes": ["not-compiled:read"]}),
        ));
        assert_eq!(
            created.status,
            200,
            "{}",
            String::from_utf8_lossy(&created.body)
        );
    }

    #[test]
    fn token_endpoints_auth_matrix_and_error_mapping() {
        let fixture = token_fixture();
        assert_eq!(
            fixture
                .handler
                .handle(&Request::new("GET", "/api/tokens"))
                .status,
            401
        );
        assert_eq!(
            fixture
                .handler
                .handle(&Request::new("POST", "/api/tokens"))
                .status,
            401
        );

        let created = fixture.handler.handle(&token_json(
            "POST",
            "/api/tokens",
            &fixture.admin,
            json!({"name": "status", "scopes": ["status:read"]}),
        ));
        assert_eq!(created.status, 200);
        let status_secret = json_body(&created)["secret"].as_str().unwrap().to_owned();
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/tokens", &status_secret))
                .status,
            403
        );
        assert_eq!(
            fixture
                .handler
                .handle(&token_json(
                    "POST",
                    "/api/tokens",
                    &status_secret,
                    json!({"name": "x", "scopes": ["status:read"]}),
                ))
                .status,
            403
        );

        let wildcard = fixture.handler.handle(&token_json(
            "POST",
            "/api/tokens",
            &fixture.admin,
            json!({"name": "all", "scopes": ["*:write"]}),
        ));
        assert_eq!(wildcard.status, 200);
        let wildcard_secret = json_body(&wildcard)["secret"].as_str().unwrap().to_owned();
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/tokens", &wildcard_secret))
                .status,
            403
        );

        let user = fixture.handler.handle(&token_json(
            "POST",
            "/api/account/users",
            &fixture.admin,
            json!({"username": "viewer", "password": "RiverBlue42!"}),
        ));
        assert_eq!(user.status, 200, "{}", String::from_utf8_lossy(&user.body));
        let mut login = Request::new("POST", "/api/login");
        login.body = serde_json::to_vec(&json!({
            "username": "viewer",
            "password": "RiverBlue42!",
        }))
        .unwrap();
        let response = fixture.handler.handle(&login);
        assert_eq!(response.status, 200);
        let viewer = cookie_token(&response);
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/tokens", &viewer))
                .status,
            403
        );
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/tokens/scopes", &viewer))
                .status,
            403
        );
        assert_eq!(
            fixture
                .handler
                .handle(&token_json(
                    "POST",
                    "/api/tokens",
                    &viewer,
                    json!({"name": "x", "scopes": ["status:read"]}),
                ))
                .status,
            403
        );
        assert_eq!(
            fixture
                .handler
                .handle(&token_json(
                    "PUT",
                    "/api/tokens/order",
                    &viewer,
                    json!({"keys": []}),
                ))
                .status,
            403
        );
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("DELETE", "/api/tokens/missing", &viewer))
                .status,
            403
        );
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/tokens", &fixture.admin))
                .status,
            200
        );

        assert_eq!(
            fixture
                .handler
                .handle(&token_json(
                    "PUT",
                    "/api/tokens/missing",
                    &fixture.admin,
                    json!({"name": "x", "scopes": ["status:read"]}),
                ))
                .status,
            404
        );
        assert_eq!(
            fixture
                .handler
                .handle(&bearer(
                    "POST",
                    "/api/tokens/missing/regenerate",
                    &fixture.admin,
                ))
                .status,
            404
        );
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("DELETE", "/api/tokens/missing", &fixture.admin))
                .status,
            404
        );
        assert_eq!(
            fixture
                .handler
                .handle(&token_json(
                    "POST",
                    "/api/tokens",
                    &fixture.admin,
                    json!({"name": "bad", "scopes": ["nope:read"]}),
                ))
                .status,
            400
        );
        assert_eq!(
            fixture
                .handler
                .handle(&token_json(
                    "POST",
                    "/api/tokens",
                    &fixture.admin,
                    json!({"name": "", "scopes": ["status:read"]}),
                ))
                .status,
            400
        );
        assert_eq!(
            fixture
                .handler
                .handle(&token_json(
                    "PUT",
                    "/api/tokens/order",
                    &fixture.admin,
                    json!({"keys": ["missing"]}),
                ))
                .status,
            400
        );
        assert_eq!(
            fixture
                .handler
                .handle(&token_json(
                    "PUT",
                    "/api/tokens/group",
                    &fixture.admin,
                    json!({"keys": [], "group": "team"}),
                ))
                .status,
            400
        );
    }

    // ---------- 批 H3：geoip/lookup、metrics、system/storage ----------

    struct H3Fixture {
        handler: AppHandler,
        admin: String,
        viewer: String,
        wildcard: String,
        metrics: String,
        status: String,
    }

    fn h3_fixture(name: &str) -> H3Fixture {
        let dir = temp_config_dir(name);
        let store = Store::open(dir.clone()).unwrap();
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
        let mut tokens =
            TokenManager::open(store, &["metrics".to_owned(), "status".to_owned()]).unwrap();
        let wildcard = tokens
            .create(Input::new("wildcard", vec!["*".into()]))
            .unwrap()
            .1;
        let metrics = tokens
            .create(Input::new("metrics", vec!["metrics:read".into()]))
            .unwrap()
            .1;
        let status = tokens
            .create(Input::new("status", vec!["status:read".into()]))
            .unwrap()
            .1;
        let app = App::new(Options::new(dir)).unwrap();
        H3Fixture {
            handler: AppHandler::with_managers(app, accounts, tokens),
            admin,
            viewer,
            wildcard,
            metrics,
            status,
        }
    }

    fn h3_request(method: &str, path: &str, query: &str, token: &str) -> Request {
        let mut request = bearer(method, path, token);
        request.query = query.to_owned();
        request
    }

    #[test]
    fn geo_lookup_query_parsing_and_address_forms() {
        assert_eq!(
            query_values("ip=1.2.3.4&ip=5.6.7.8&lang=en", "ip"),
            vec!["1.2.3.4", "5.6.7.8"]
        );
        let parsed = "203.0.113.0".parse().unwrap();
        assert_eq!(parse_lookup_addr("203.0.113.0/24"), Some(parsed));
        assert_eq!(
            parse_lookup_addr("127.0.0.1:8080"),
            Some("127.0.0.1".parse().unwrap())
        );
        assert_eq!(parse_lookup_addr("[::1]:443"), Some("::1".parse().unwrap()));
        assert_eq!(
            parse_lookup_addr("[fe80::1%eth0]:443"),
            Some("fe80::1".parse().unwrap())
        );
        assert_eq!(parse_lookup_addr("bad"), None);
    }

    #[test]
    fn geo_lookup_returns_only_local_addresses_without_city() {
        let fixture = h3_fixture("geoip-lookup");
        let response = fixture.handler.handle(&h3_request(
            "GET",
            "/api/geoip/lookup",
            "ip=203.0.113.0/24&ip=[::1]:443&ip=10.0.0.1&ip=bad&lang=zh-CN",
            &fixture.admin,
        ));
        assert_eq!(response.status, 200);
        assert_eq!(
            response_header(&response, "cache-control"),
            Some("no-store")
        );
        let body = json_body(&response);
        assert_eq!(body["loaded"], false);
        assert!(body.get("city").is_none());
        let items = body["items"].as_object().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items["[::1]:443"]["country"], "LAN");
        assert!(items["[::1]:443"].get("city").is_none());
        assert_eq!(items["10.0.0.1"]["country"], "LAN");
        assert!(items.get("203.0.113.0/24").is_none());
        assert!(items.get("bad").is_none());

        let many = (0..200)
            .map(|_| "ip=127.0.0.1")
            .collect::<Vec<_>>()
            .join("&");
        assert_eq!(
            fixture
                .handler
                .handle(&h3_request(
                    "GET",
                    "/api/geoip/lookup",
                    &many,
                    &fixture.admin,
                ))
                .status,
            200
        );
        let too_many = (0..201)
            .map(|_| "ip=127.0.0.1")
            .collect::<Vec<_>>()
            .join("&");
        let rejected = fixture.handler.handle(&h3_request(
            "GET",
            "/api/geoip/lookup",
            &too_many,
            &fixture.admin,
        ));
        assert_eq!(rejected.status, 400);
        assert_eq!(json_body(&rejected)["error"], "一次最多查询 200 个地址");

        let mixed = fixture.handler.handle(&h3_request(
            "GET",
            "/api/geoip/lookup",
            "ip=127.0.0.1,%2010.0.0.1&ip=127.0.0.1",
            &fixture.admin,
        ));
        assert_eq!(json_body(&mixed)["items"].as_object().unwrap().len(), 2);

        let lan = fixture.handler.handle(&h3_request(
            "GET",
            "/api/geoip/lookup",
            "ip=100.64.0.1&ip=169.254.1.1&ip=::1&ip=8.8.8.8",
            &fixture.admin,
        ));
        let lan_items = json_body(&lan)["items"].as_object().unwrap().clone();
        assert_eq!(lan_items.len(), 3);
        for key in ["100.64.0.1", "169.254.1.1", "::1"] {
            assert_eq!(lan_items[key]["country"], "LAN");
        }
        assert!(!lan_items.contains_key("8.8.8.8"));
    }

    #[test]
    fn geo_lookup_auth_matrix() {
        let fixture = h3_fixture("geoip-auth");
        let query = "ip=127.0.0.1";
        let mut anonymous = Request::new("GET", "/api/geoip/lookup");
        anonymous.query = query.to_owned();
        assert_eq!(fixture.handler.handle(&anonymous).status, 401);
        for token in [
            &fixture.admin,
            &fixture.viewer,
            &fixture.wildcard,
            &fixture.metrics,
            &fixture.status,
        ] {
            assert_eq!(
                fixture
                    .handler
                    .handle(&h3_request("GET", "/api/geoip/lookup", query, token,))
                    .status,
                200
            );
        }
    }

    #[test]
    fn metrics_text_format_groups_samples_and_escapes_labels() {
        let mut out = String::new();
        write_samples(
            &mut out,
            &[
                Sample::new("z_family").help("grouped help").value(1.0),
                Sample {
                    family: "z_family".into(),
                    ..Sample::new("z_child").value(2.5)
                },
                Sample::new("labeled")
                    .label("b", "line\nquote\"back\\slash")
                    .label("a", "x")
                    .value(3.0),
            ],
        );
        assert_eq!(
            out,
            concat!(
                "# HELP z_family grouped help\n",
                "# TYPE z_family gauge\n",
                "z_family 1\n",
                "z_child 2.5\n",
                "# TYPE labeled gauge\n",
                "labeled{a=\"x\",b=\"line\\nquote\\\"back\\\\slash\"} 3\n",
            )
        );

        let mut floats = String::new();
        write_samples(
            &mut floats,
            &[
                Sample::new("fixed_hundred").value(100.0),
                Sample::new("scientific").value(1_000_000.0),
                Sample::new("tiny").value(0.00001),
            ],
        );
        assert!(floats.contains("fixed_hundred 100\n"));
        assert!(floats.contains("scientific 1e+06\n"));
        assert!(floats.contains("tiny 1e-05\n"));
    }

    #[test]
    fn metrics_endpoint_uses_prometheus_content_type_and_builtins() {
        let fixture = h3_fixture("metrics-endpoint");
        let response =
            fixture
                .handler
                .handle(&h3_request("GET", "/api/metrics", "", &fixture.metrics));
        assert_eq!(response.status, 200);
        assert_eq!(
            response_header(&response, "content-type"),
            Some("text/plain; version=0.0.4; charset=utf-8")
        );
        assert_eq!(
            response_header(&response, "cache-control"),
            Some("no-store")
        );
        let body = String::from_utf8(response.body).unwrap();
        for name in [
            "gately_build_info",
            "gately_uptime_seconds",
            "gately_goroutines",
            "gately_memory_alloc_bytes",
        ] {
            assert_eq!(body.matches(&format!("# TYPE {name} gauge")).count(), 1);
        }
        assert_eq!(
            body.matches("# HELP gately_build_info Build information; the value is always 1")
                .count(),
            1
        );
        assert!(body.contains("gately_build_info{commit=\"\",goversion=\"\",version=\""));
        assert!(body.contains("} 1\n"), "数值不应带尾随 .0");
        assert!(!body.contains("{}"));
        assert!(!body.contains(" 1.0\n"));
        assert!(body
            .lines()
            .any(|line| line.starts_with("gately_uptime_seconds ")));
        assert!(body
            .lines()
            .any(|line| line.starts_with("gately_goroutines ") && line.ends_with(" 0")));
        assert!(body
            .lines()
            .any(|line| line.starts_with("gately_memory_alloc_bytes ") && line.ends_with(" 0")));
    }

    #[test]
    fn metrics_auth_matrix() {
        let fixture = h3_fixture("metrics-auth");
        let mut anonymous = Request::new("GET", "/api/metrics");
        anonymous.query = String::new();
        assert_eq!(fixture.handler.handle(&anonymous).status, 401);
        assert_eq!(
            fixture
                .handler
                .handle(&h3_request("GET", "/api/metrics", "", &fixture.viewer))
                .status,
            200
        );
        assert_eq!(
            fixture
                .handler
                .handle(&h3_request("GET", "/api/metrics", "", &fixture.metrics))
                .status,
            200
        );
        assert_eq!(
            fixture
                .handler
                .handle(&h3_request("GET", "/api/metrics", "", &fixture.wildcard))
                .status,
            200
        );
        assert_eq!(
            fixture
                .handler
                .handle(&h3_request("GET", "/api/metrics", "", &fixture.status))
                .status,
            403
        );
    }

    #[test]
    fn storage_usage_fields_totals_and_category_order() {
        let dir = temp_config_dir("storage-basic");
        fs::write(dir.join("gately.json"), b"12345").unwrap();
        fs::write(dir.join("audit.log.1"), b"1234").unwrap();
        fs::write(dir.join("backup-old"), b"123").unwrap();
        fs::create_dir_all(dir.join("logs")).unwrap();
        fs::write(dir.join("logs/access.log"), b"1234567890").unwrap();
        fs::create_dir_all(dir.join("frp")).unwrap();
        fs::write(dir.join("frp/frpc"), b"12").unwrap();
        fs::create_dir_all(dir.join("mystery")).unwrap();
        fs::write(dir.join("mystery/blob"), b"xyz").unwrap();

        let log_dir = dir.join("logs");
        let value = storage_usage(&dir, &log_dir, None, false);
        assert_eq!(value["configDir"], dir.to_string_lossy().as_ref());
        assert!(value["disk"].is_null());
        assert_eq!(value["total"], 5 + 4 + 3 + 10 + 2 + 3);
        assert_eq!(value["files"], 6);
        assert_eq!(value["truncated"], false);
        assert!(value["time"].as_str().unwrap().ends_with('Z'));
        let items = value["items"].as_array().unwrap();
        let keys: Vec<&str> = items
            .iter()
            .map(|item| item["key"].as_str().unwrap())
            .collect();
        assert_eq!(
            keys,
            vec!["logs", "audit", "backups", "network", "config", "other"]
        );
        assert_eq!(keys.last(), Some(&"other"));
        for item in items {
            assert!(item["paths"].as_array().is_some());
            assert!(item["files"].as_u64().is_some());
            assert!(item["bytes"].as_u64().is_some());
        }
        let sum: u64 = items
            .iter()
            .map(|item| item["bytes"].as_u64().unwrap())
            .sum();
        assert_eq!(value["total"].as_u64().unwrap(), sum);

        let with_disk = storage_usage(
            &dir,
            &log_dir,
            Some(DiskUsage {
                total: 4096,
                used: 1500,
                free: 2596,
            }),
            false,
        );
        assert_eq!(with_disk["disk"]["path"], dir.to_string_lossy().as_ref());
        assert_eq!(with_disk["disk"]["total"], 4096);
        assert_eq!(with_disk["disk"]["used"], 1500);
        assert_eq!(with_disk["disk"]["free"], 2596);
    }

    #[cfg(unix)]
    #[test]
    fn storage_usage_does_not_follow_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = temp_config_dir("storage-symlink");
        fs::write(dir.join("gately.json"), b"12345").unwrap();
        symlink(dir.join("gately.json"), dir.join("gately-link.json")).unwrap();
        let link_len = fs::symlink_metadata(dir.join("gately-link.json"))
            .unwrap()
            .len();
        let value = storage_usage(&dir, &dir.join("logs"), None, false);
        let config = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["key"] == "config")
            .unwrap();
        assert_eq!(config["bytes"], 5 + link_len);
        assert_eq!(config["files"], 2);
    }

    #[test]
    fn storage_usage_outside_logs_and_demo_masking() {
        let dir = temp_config_dir("storage-main");
        fs::write(dir.join("gately.json"), b"12345").unwrap();
        let outside = temp_config_dir("storage-outside-logs");
        fs::write(outside.join("huge.log"), vec![b'x'; 1000]).unwrap();

        let value = storage_usage(&dir, &outside, None, false);
        let logs = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["key"] == "logs")
            .unwrap();
        assert_eq!(logs["paths"][0], outside.to_string_lossy().as_ref());
        assert_eq!(logs["files"], 0);
        assert_eq!(value["total"], 5);
        assert_eq!(value["files"], 1);

        let demo = storage_usage(
            &dir,
            &outside,
            Some(DiskUsage {
                total: 4096,
                used: 1500,
                free: 2596,
            }),
            true,
        );
        assert_eq!(demo["configDir"], "/data");
        assert_eq!(demo["disk"]["path"], "/data");
        let name = outside.file_name().unwrap().to_string_lossy();
        let masked = format!("/data/{name}");
        assert!(demo["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["key"] == "logs")
            .any(|item| item["paths"]
                .as_array()
                .unwrap()
                .iter()
                .any(|path| path == &masked)));
    }

    #[test]
    fn storage_usage_marks_truncated_when_file_limit_reached() {
        let dir = temp_config_dir("storage-truncate-files");
        for index in 0..3 {
            fs::write(dir.join(format!("f{index}.json")), b"x").unwrap();
        }
        let value = storage_usage_with_limits(
            &dir,
            &dir.join("logs"),
            None,
            false,
            StorageLimits {
                max_files: 2,
                timeout: Duration::from_secs(10),
            },
        );
        assert_eq!(value["truncated"], true);
        assert_eq!(value["files"], 2);
        assert_eq!(value["total"], 2);
        let sum: u64 = value["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["bytes"].as_u64().unwrap())
            .sum();
        assert_eq!(sum, 2);
    }

    #[test]
    fn storage_usage_marks_truncated_on_timeout() {
        let dir = temp_config_dir("storage-truncate-timeout");
        fs::write(dir.join("gately.json"), b"12345").unwrap();
        let value = storage_usage_with_limits(
            &dir,
            &dir.join("logs"),
            None,
            false,
            StorageLimits {
                max_files: 500_000,
                timeout: Duration::ZERO,
            },
        );
        assert_eq!(value["truncated"], true);
        assert_eq!(value["files"], 0);
        assert_eq!(value["total"], 0);
    }

    #[cfg(unix)]
    #[test]
    fn disk_usage_reports_statvfs_fields() {
        use super::disk_usage;
        let dir = temp_config_dir("storage-disk-usage");
        let usage = disk_usage(&dir).expect("statvfs should succeed for a temp dir");
        assert!(usage.total > 0);
        assert!(usage.used <= usage.total);
        assert!(usage.free <= usage.total);
    }

    #[test]
    fn storage_endpoint_auth_matrix_and_shape() {
        let fixture = h3_fixture("storage-auth");
        let response = fixture.handler.handle(&h3_request(
            "GET",
            "/api/system/storage",
            "",
            &fixture.wildcard,
        ));
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        for key in [
            "configDir",
            "disk",
            "total",
            "files",
            "items",
            "truncated",
            "time",
        ] {
            assert!(body.get(key).is_some(), "缺少字段 {key}");
        }
        assert_eq!(body["truncated"], false);
        assert!(body["items"].as_array().is_some());

        let mut anonymous = Request::new("GET", "/api/system/storage");
        anonymous.query = String::new();
        assert_eq!(fixture.handler.handle(&anonymous).status, 401);
        assert_eq!(
            fixture
                .handler
                .handle(&h3_request(
                    "GET",
                    "/api/system/storage",
                    "",
                    &fixture.viewer,
                ))
                .status,
            200
        );
        assert_eq!(
            fixture
                .handler
                .handle(&h3_request(
                    "GET",
                    "/api/system/storage",
                    "",
                    &fixture.status,
                ))
                .status,
            403
        );
    }

    // ---------- 批 H4：GET /api/audit ----------

    struct AuditFixture {
        handler: AppHandler,
        admin: String,
        viewer: String,
        wildcard: String,
        metrics: String,
        status: String,
    }

    fn audit_fixture(name: &str) -> AuditFixture {
        let dir = temp_config_dir(name);
        let store = Store::open(dir.clone()).unwrap();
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
        let mut tokens =
            TokenManager::open(store, &["metrics".to_owned(), "status".to_owned()]).unwrap();
        let wildcard = tokens
            .create(Input::new("wildcard", vec!["*".into()]))
            .unwrap()
            .1;
        let metrics = tokens
            .create(Input::new("metrics", vec!["metrics:read".into()]))
            .unwrap()
            .1;
        let status = tokens
            .create(Input::new("status", vec!["status:read".into()]))
            .unwrap()
            .1;
        let app = App::new(Options::new(dir)).unwrap();
        AuditFixture {
            handler: AppHandler::with_managers(app, accounts, tokens),
            admin,
            viewer,
            wildcard,
            metrics,
            status,
        }
    }

    fn audit_request(query: &str) -> Request {
        let mut request = Request::new("GET", "/api/audit");
        request.query = query.to_owned();
        request
    }

    fn audit_bearer_request(query: &str, token: &str) -> Request {
        let mut request = bearer("GET", "/api/audit", token);
        request.query = query.to_owned();
        request
    }

    #[test]
    fn audit_auth_matrix() {
        let fixture = audit_fixture("audit-auth");
        assert_eq!(fixture.handler.handle(&audit_request("")).status, 401);
        for token in [&fixture.wildcard, &fixture.metrics, &fixture.status] {
            let response = fixture.handler.handle(&audit_bearer_request("", token));
            assert_eq!(response.status, 403);
            assert_eq!(
                json_body(&response)["error"],
                "该接口不允许使用 API 令牌访问，请使用登录会话"
            );
        }
        assert_eq!(
            fixture
                .handler
                .handle(&audit_bearer_request("", &fixture.viewer))
                .status,
            403
        );
        assert_eq!(
            fixture
                .handler
                .handle(&audit_bearer_request("", &fixture.admin))
                .status,
            200
        );
    }

    #[test]
    fn audit_filters_pagination_sort_and_omitempty() {
        let dir = temp_config_dir("audit-filters");
        let entry =
            |time: &str, category: &str, actor: &str, ip: &str, extra: serde_json::Value| {
                let mut value =
                    json!({"time": time, "category": category, "actor": actor, "ip": ip});
                if let (Some(map), Some(extra)) = (value.as_object_mut(), extra.as_object()) {
                    for (key, item) in extra {
                        map.insert(key.clone(), item.clone());
                    }
                }
                value
            };
        let lines = [
            // 时间故意不按字典序排列：.1Z 的字符串大于 .12Z，但数值更小。
            entry(
                "2026-01-01T10:00:00Z",
                "login",
                "alice",
                "10.0.0.1",
                json!({"path": "/api/login", "method": "POST", "status": 200, "detail": "ok"}),
            ),
            entry(
                "2026-01-01T11:00:00.12Z",
                "access",
                "carol",
                "10.0.0.3",
                json!({
                    "module": "backup", "via": "proxy", "path": "/api/system/backup",
                    "method": "GET", "status": 200, "detail": "download"
                }),
            ),
            entry(
                "2026-01-01T11:00:00.1Z",
                "change",
                "bob",
                "10.0.0.2",
                json!({
                    "module": "system", "path": "/api/system/settings",
                    "method": "PUT", "status": 200
                }),
            ),
            entry(
                "2026-01-01T12:00:00Z",
                "change",
                "alice",
                "10.0.0.4",
                json!({
                    "module": "nettools", "path": "/api/nettools/probe",
                    "method": "POST", "status": 500, "detail": "failed"
                }),
            ),
            entry(
                "2026-01-01T13:00:00Z",
                "login",
                "dave",
                "10.0.0.5",
                json!({"path": "/api/login", "method": "POST", "status": 401, "detail": "bad-pass"}),
            ),
            // 只有必填字段：其余字段应被 omitempty 省略。
            entry(
                "2026-01-01T09:00:00Z",
                "login",
                "eve",
                "10.0.0.6",
                json!({}),
            ),
            // 坏行：应跳过。
            json!("not json"),
        ];
        let body = lines
            .iter()
            .map(|line| serde_json::to_string(line).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(dir.join("audit.log"), body).unwrap();
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());

        // 默认：全部命中按时间数值降序（13:00、12:00、.12Z、.1Z、10:00、09:00）。
        let response = handler.handle(&audit_request(""));
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body["total"], 6);
        let entries = body["entries"].as_array().unwrap();
        let times: Vec<&str> = entries
            .iter()
            .map(|item| item["time"].as_str().unwrap())
            .collect();
        assert_eq!(
            times,
            vec![
                "2026-01-01T13:00:00Z",
                "2026-01-01T12:00:00Z",
                "2026-01-01T11:00:00.12Z",
                "2026-01-01T11:00:00.1Z",
                "2026-01-01T10:00:00Z",
                "2026-01-01T09:00:00Z",
            ]
        );

        // omitempty：最后一条只有 time/actor/ip/category。
        let minimal = &entries[5];
        for key in ["via", "module", "method", "path", "status", "detail"] {
            assert!(minimal.get(key).is_none(), "{key} 应被省略");
        }
        for key in ["time", "actor", "ip", "category"] {
            assert!(minimal.get(key).is_some(), "{key} 应始终存在");
        }
        assert_eq!(entries[0]["status"], 401);

        // category / module / actor 精确过滤。
        let body = json_body(&handler.handle(&audit_request("category=login")));
        assert_eq!(body["total"], 3);
        for item in body["entries"].as_array().unwrap() {
            assert_eq!(item["category"], "login");
        }
        let body = json_body(&handler.handle(&audit_request("module=system")));
        assert_eq!(body["total"], 1);
        assert_eq!(body["entries"][0]["actor"], "bob");
        let body = json_body(&handler.handle(&audit_request("actor=alice")));
        assert_eq!(body["total"], 2);
        assert_eq!(body["entries"][0]["time"], "2026-01-01T12:00:00Z");

        // q：大小写不敏感子串，覆盖 path/actor/ip/via/detail/method。
        for query in [
            "q=BOB",
            "q=proxy",
            "q=DOWNLOAD",
            "q=failed",
            "q=10.0.0.4",
            "q=PUT",
        ] {
            assert_eq!(
                json_body(&handler.handle(&audit_request(query)))["total"],
                1,
                "{query} 应命中一条"
            );
        }
        assert_eq!(
            json_body(&handler.handle(&audit_request("q=not-present")))["total"],
            0
        );

        // limit 与 offset：total 不受分页影响，offset 跳过最新的命中项。
        let body = json_body(&handler.handle(&audit_request("limit=2")));
        assert_eq!(body["total"], 6);
        assert_eq!(body["entries"].as_array().unwrap().len(), 2);
        assert_eq!(body["entries"][0]["time"], "2026-01-01T13:00:00Z");

        let body = json_body(&handler.handle(&audit_request("limit=2&offset=1")));
        assert_eq!(body["total"], 6);
        assert_eq!(body["entries"].as_array().unwrap().len(), 2);
        assert_eq!(body["entries"][0]["time"], "2026-01-01T12:00:00Z");
        assert_eq!(body["entries"][1]["time"], "2026-01-01T11:00:00.12Z");

        // 非法 limit/offset 按 0 处理（limit→默认 100），不返回 400。
        let body = json_body(&handler.handle(&audit_request("limit=abc&offset=xyz")));
        assert_eq!(body["total"], 6);
        assert_eq!(body["entries"].as_array().unwrap().len(), 6);
    }

    #[test]
    fn audit_limit_cap_rotated_files_and_empty_results() {
        let dir = temp_config_dir("audit-cap");
        let handler = AppHandler::new(App::new(Options::new(&dir)).unwrap());

        // 文件不存在：entries=[] 且 total=0。
        let response = handler.handle(&audit_request(""));
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response), json!({"entries": [], "total": 0}));

        // 空文件同样返回空结果。
        std::fs::write(dir.join("audit.log"), "").unwrap();
        assert_eq!(
            json_body(&handler.handle(&audit_request(""))),
            json!({"entries": [], "total": 0})
        );

        // 轮转文件参与搜索；坏行与不合法时间跳过。
        let make = |time: &str, actor: &str| {
            json!({"time": time, "actor": actor, "ip": "1.2.3.4", "category": "login"}).to_string()
        };
        let lines = [
            make("2026-02-01T00:00:00Z", "main"),
            "garbage line".to_owned(),
            json!({"time": "bad-time", "actor": "x", "ip": "1.1.1.1", "category": "login"})
                .to_string(),
        ];
        std::fs::write(dir.join("audit.log"), lines.join("\n")).unwrap();
        for (suffix, time, actor) in [
            (".1", "2026-01-31T00:00:00Z", "rot1"),
            (".2", "2026-01-30T00:00:00Z", "rot2"),
            (".3", "2026-01-29T00:00:00Z", "rot3"),
        ] {
            std::fs::write(dir.join(format!("audit.log{suffix}")), make(time, actor)).unwrap();
        }
        let body = json_body(&handler.handle(&audit_request("")));
        assert_eq!(body["total"], 4);
        let actors: Vec<&str> = body["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item["actor"].as_str().unwrap())
            .collect();
        assert_eq!(actors, vec!["main", "rot1", "rot2", "rot3"]);

        let body = json_body(&handler.handle(&audit_request("actor=rot2")));
        assert_eq!(body["total"], 1);
        assert_eq!(body["entries"][0]["actor"], "rot2");

        // limit > 1000 截断到 1000：写 1005 条，全部命中但只返回 1000 条。
        let many: Vec<String> = (0..1005)
            .map(|i| {
                json!({
                    "time": format!("2026-03-01T00:{:02}:{:02}Z", i / 60, i % 60),
                    "actor": format!("user{i}"),
                    "ip": "1.2.3.4",
                    "category": "login",
                })
                .to_string()
            })
            .collect();
        let cap_dir = temp_config_dir("audit-cap-1000");
        std::fs::write(cap_dir.join("audit.log"), many.join("\n")).unwrap();
        let cap_handler = AppHandler::new(App::new(Options::new(&cap_dir)).unwrap());
        let body = json_body(&cap_handler.handle(&audit_request("limit=2000")));
        assert_eq!(body["total"], 1005);
        assert_eq!(body["entries"].as_array().unwrap().len(), 1000);
    }

    // ---------- 批 H7：审计日志写入 ----------

    use crate::audit_api::{
        module_of, search as audit_search, sensitive_read, skipped, AuditEntry, AuditLog,
        AuditQuery,
    };

    fn audit_change_entry(actor: &str) -> AuditEntry {
        AuditEntry {
            time: String::new(),
            actor: actor.to_owned(),
            ip: "1.2.3.4".to_owned(),
            via: String::new(),
            category: "change".to_owned(),
            module: String::new(),
            method: "POST".to_owned(),
            path: "/api/tokens".to_owned(),
            status: 200,
            detail: String::new(),
        }
    }

    #[test]
    fn audit_writer_classification_matches_go() {
        for path in [
            "/api/system/backup",
            "/api/system/diagnostics",
            "/api/backup/local/file.zip",
            "/api/ws/terminal",
            "/api/webterminal/exec/1",
            "/api/fileusers/x/download",
            "/api/system/export",
            "/api/system/settings/secrets",
        ] {
            assert!(sensitive_read(path), "{path} 应判为敏感读取");
        }
        for path in [
            "/api/status",
            "/api/audit",
            "/api/backup/local",
            "/api/websocket",
        ] {
            assert!(!sensitive_read(path), "{path} 不应判为敏感读取");
        }

        assert!(skipped("PUT", "/api/account/ui-language"));
        assert!(skipped("PUT", "/api/account/ui-theme"));
        assert!(!skipped("POST", "/api/account/ui-language"));
        for path in [
            "/api/system/selfcheck",
            "/api/system/public-ip",
            "/api/account/passkeys/begin",
            "/api/webservice/panels/preview",
            "/api/webservice/panels/sunpanel",
            "/api/system/access-path/check",
            "/api/system/changeset/check",
            "/api/nettools/probe",
        ] {
            assert!(skipped("POST", path), "{path} 应被跳过");
        }
        assert!(!skipped("POST", "/api/tokens"));
        assert!(!skipped("GET", "/api/nettools/probe"));

        assert_eq!(module_of("/api/fileusers"), "fileusers");
        assert_eq!(module_of("/api/nettools/probe"), "nettools");
        // Go moduleOf 把 tokens 等系统级路径视为空模块。
        assert_eq!(module_of("/api/tokens"), "");
        assert_eq!(module_of("/api/system/settings"), "");
        assert_eq!(module_of("/api"), "");
    }

    #[test]
    fn audit_writer_records_change_and_filters() {
        let fixture = audit_fixture("audit-write-change");
        let mut request = bearer("POST", "/api/tokens", &fixture.admin);
        request.body =
            serde_json::to_vec(&json!({"name": "ci", "scopes": ["status:read"]})).unwrap();
        let response = fixture.handler.handle(&request);
        assert_eq!(response.status, 200);

        let body = json_body(
            &fixture
                .handler
                .handle(&audit_bearer_request("limit=10", &fixture.admin)),
        );
        assert_eq!(body["total"], 1);
        let entry = &body["entries"][0];
        assert_eq!(entry["category"], "change");
        assert_eq!(entry["actor"], "admin");
        assert_eq!(entry["status"], 200);
        assert_eq!(entry["path"], "/api/tokens");
        assert_eq!(entry["method"], "POST");
        assert!(entry["time"].as_str().unwrap().ends_with('Z'));
        // Go moduleOf 把 tokens 归为系统级，omitempty 后不输出 module。
        assert!(entry.get("module").is_none());

        for query in ["category=change", "actor=admin", "q=tokens", "q=ADMIN"] {
            let response = fixture
                .handler
                .handle(&audit_bearer_request(query, &fixture.admin));
            assert_eq!(json_body(&response)["total"], 1, "{query} 应命中一条");
        }
        assert_eq!(
            json_body(
                &fixture
                    .handler
                    .handle(&audit_bearer_request("category=login", &fixture.admin))
            )["total"],
            0
        );

        // 审计写入不能污染鉴权响应。
        assert_eq!(fixture.handler.handle(&audit_request("")).status, 401);
        assert_eq!(
            fixture
                .handler
                .handle(&audit_bearer_request("", &fixture.viewer))
                .status,
            403
        );
    }

    #[test]
    fn audit_writer_records_password_login_and_clips_actor() {
        let fixture = audit_fixture("audit-write-login");
        let login = |username: &str, password: &str, ip: &str| {
            let mut request = Request::new("POST", "/api/login");
            request.body =
                serde_json::to_vec(&json!({"username": username, "password": password})).unwrap();
            request
                .headers
                .push(("x-forwarded-for".to_owned(), ip.to_owned()));
            fixture.handler.handle(&request)
        };
        assert_eq!(login("admin", DEFAULT_PASSWORD, "10.1.1.1").status, 200);
        assert_eq!(login("admin", "wrong-password", "10.1.1.2").status, 401);
        let long_name = "x".repeat(80);
        assert_eq!(login(&long_name, "wrong-password", "10.1.1.3").status, 401);

        // 公开路由与非 API 请求不产生中心链记录，登录只有上面显式写入的 3 条。
        assert_eq!(
            fixture.handler.handle(&Request::new("GET", "/")).status,
            200
        );
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/status", &fixture.admin))
                .status,
            200
        );

        let body = json_body(&fixture.handler.handle(&audit_bearer_request(
            "category=login&limit=10",
            &fixture.admin,
        )));
        assert_eq!(body["total"], 3);
        let entries = body["entries"].as_array().unwrap();
        let success = entries
            .iter()
            .find(|entry| entry["status"].as_i64() == Some(200))
            .unwrap();
        assert_eq!(success["actor"], "admin");
        assert_eq!(success["detail"], "密码登录");
        assert_eq!(success["path"], "/api/login");
        assert_eq!(success["method"], "POST");
        let failures: Vec<&Value> = entries
            .iter()
            .filter(|entry| entry["status"].as_i64() == Some(401))
            .collect();
        assert_eq!(failures.len(), 2);
        assert!(failures.iter().any(|entry| entry["actor"] == "admin"));
        let clipped = format!("{}…", "x".repeat(64));
        assert!(failures.iter().any(|entry| entry["actor"] == clipped));
        for entry in failures {
            assert!(!entry["detail"].as_str().unwrap().is_empty());
        }
    }

    #[test]
    fn audit_writer_records_logout_after_verify() {
        let dir = temp_config_dir("audit-write-logout");
        let store = Store::open(dir.clone()).unwrap();
        let mut accounts = AccountManager::open(store.clone()).unwrap();
        accounts.set_password_cost(4);
        accounts.ensure_initialized(None).unwrap();
        let query_session = accounts
            .login("1.2.3.4", "admin", DEFAULT_PASSWORD)
            .unwrap()
            .token;
        let logout_session = accounts
            .login("1.2.3.4", "admin", DEFAULT_PASSWORD)
            .unwrap()
            .token;
        let tokens = TokenManager::open(store, &[]).unwrap();
        let handler =
            AppHandler::with_managers(App::new(Options::new(dir)).unwrap(), accounts, tokens);

        // 未验证的登出不记；验证成功的登出记一条。
        assert_eq!(
            handler.handle(&Request::new("POST", "/api/logout")).status,
            200
        );
        let mut logout = bearer("POST", "/api/logout", &logout_session);
        logout
            .headers
            .push(("x-forwarded-for".to_owned(), "1.2.3.4".to_owned()));
        assert_eq!(handler.handle(&logout).status, 200);
        let body = json_body(&handler.handle(&audit_bearer_request(
            "category=login&limit=10",
            &query_session,
        )));
        assert_eq!(body["total"], 1);
        let entry = &body["entries"][0];
        assert_eq!(entry["actor"], "admin");
        assert_eq!(entry["ip"], "1.2.3.4");
        assert_eq!(entry["detail"], "退出登录");
        assert_eq!(entry["path"], "/api/logout");
        assert_eq!(entry["status"], 200);
    }

    #[test]
    fn audit_writer_records_sensitive_read_and_skips_noise() {
        let fixture = audit_fixture("audit-write-read");
        let total = |query: &str| {
            json_body(
                &fixture
                    .handler
                    .handle(&audit_bearer_request(query, &fixture.admin)),
            )["total"]
                .as_u64()
                .unwrap()
        };
        assert_eq!(total("limit=10"), 0);

        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/system/backup", &fixture.admin))
                .status,
            200
        );
        // 普通 GET 与 skipped 清单里的 POST 都不记。
        assert_eq!(
            fixture
                .handler
                .handle(&bearer("GET", "/api/status", &fixture.admin))
                .status,
            200
        );
        let check = bearer("POST", "/api/system/changeset/check", &fixture.admin);
        let response = fixture.handler.handle(&check);
        assert_eq!(
            response.status,
            200,
            "{}",
            String::from_utf8_lossy(&response.body)
        );

        let body = json_body(
            &fixture
                .handler
                .handle(&audit_bearer_request("limit=10", &fixture.admin)),
        );
        assert_eq!(body["total"], 1);
        let entry = &body["entries"][0];
        assert_eq!(entry["category"], "access");
        assert_eq!(entry["path"], "/api/system/backup");
        assert_eq!(entry["method"], "GET");
        assert_eq!(entry["status"], 200);
        assert_eq!(total("category=access"), 1);
        assert_eq!(total("category=change"), 0);
    }

    #[test]
    fn audit_writer_rotates_files_and_reader_sees_latest() {
        let dir = temp_config_dir("audit-write-rotate");
        let log = AuditLog::with_limits(&dir, 200, 3);
        for index in 0..20 {
            log.record(audit_change_entry(&format!("user{index}")));
        }
        for suffix in [".1", ".2", ".3"] {
            assert!(
                dir.join(format!("audit.log{suffix}")).exists(),
                "{suffix} 应存在"
            );
        }
        assert!(!dir.join("audit.log.4").exists(), "不应保留第 4 份历史");
        let result = audit_search(&dir, &AuditQuery::default());
        assert!(result.total > 0);
        assert!(result.entries.iter().any(|entry| entry.actor == "user19"));
    }

    #[test]
    fn audit_writer_concurrent_records_are_complete_lines() {
        let dir = temp_config_dir("audit-write-concurrent");
        let log = Arc::new(AuditLog::new(&dir));
        let mut handles = Vec::new();
        for thread_index in 0..4 {
            let log = Arc::clone(&log);
            handles.push(thread::spawn(move || {
                for index in 0..25 {
                    log.record(audit_change_entry(&format!("t{thread_index}-{index}")));
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let bytes = fs::read(dir.join("audit.log")).unwrap();
        let content = String::from_utf8(bytes).unwrap();
        let lines: Vec<&str> = content.lines().filter(|line| !line.is_empty()).collect();
        assert_eq!(lines.len(), 100);
        for line in &lines {
            let entry: AuditEntry = serde_json::from_str(line).unwrap();
            assert!(entry.time.ends_with('Z'));
        }
        let result = audit_search(&dir, &AuditQuery::default());
        assert_eq!(result.total, 100);
    }

    fn audit_notice_for_actor(
        receiver: &std::sync::mpsc::Receiver<gately_events::Notice>,
        actor: &str,
    ) -> Option<gately_events::Notice> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            match receiver.recv_timeout(remaining) {
                Ok(notice) if notice.fields.get("actor").map(String::as_str) == Some(actor) => {
                    return Some(notice)
                }
                Ok(_) => continue,
                Err(_) => return None,
            }
        }
    }

    #[test]
    fn audit_writer_publishes_change_and_access_notices_but_not_login() {
        let dir = temp_config_dir("audit-write-notices");
        let log = AuditLog::new(&dir);
        let receiver = gately_events::subscribe_notices();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let stamp = "2026-12-16T01:02:03Z";

        let change_actor = format!("notice-change-{nanos}");
        log.record(AuditEntry {
            time: stamp.to_owned(),
            actor: change_actor.clone(),
            ip: "1.2.3.4".to_owned(),
            via: String::new(),
            category: "change".to_owned(),
            module: String::new(),
            method: "POST".to_owned(),
            path: "/api/tokens".to_owned(),
            status: 200,
            detail: String::new(),
        });
        let change = audit_notice_for_actor(&receiver, &change_actor).unwrap();
        assert_eq!(change.typ, "audit.change");
        assert_eq!(change.level, "info");
        assert_eq!(change.title, "管理后台配置变更");
        assert_eq!(change.source, "管理后台");
        assert_eq!(change.time, stamp);
        assert_eq!(
            change.message,
            format!("{change_actor} 从 1.2.3.4 执行 POST /api/tokens（状态 200）")
        );
        assert_eq!(change.fields["actor"], change_actor);
        assert_eq!(change.fields["ip"], "1.2.3.4");
        assert_eq!(change.fields["method"], "POST");
        assert_eq!(change.fields["path"], "/api/tokens");

        let access_actor = format!("notice-access-{nanos}");
        log.record(AuditEntry {
            time: stamp.to_owned(),
            actor: access_actor.clone(),
            ip: "5.6.7.8".to_owned(),
            via: String::new(),
            category: "access".to_owned(),
            module: String::new(),
            method: "GET".to_owned(),
            path: "/api/system/backup".to_owned(),
            status: 200,
            detail: String::new(),
        });
        let access = audit_notice_for_actor(&receiver, &access_actor).unwrap();
        assert_eq!(access.typ, "audit.access");
        assert_eq!(access.level, "warn");
        assert_eq!(access.title, "管理后台访问敏感内容");
        assert_eq!(access.fields["path"], "/api/system/backup");

        let login_actor = format!("notice-login-{nanos}");
        log.record(AuditEntry {
            time: stamp.to_owned(),
            actor: login_actor.clone(),
            ip: "9.10.11.12".to_owned(),
            via: String::new(),
            category: "login".to_owned(),
            module: String::new(),
            method: "POST".to_owned(),
            path: "/api/login".to_owned(),
            status: 200,
            detail: "密码登录".to_owned(),
        });
        assert!(audit_notice_for_actor(&receiver, &login_actor).is_none());
    }

    struct AuditWebSocketModule;

    impl Module for AuditWebSocketModule {
        fn id(&self) -> &'static str {
            "wsprobe"
        }

        fn title(&self) -> &'static str {
            "wsprobe"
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
            vec![Route::new("GET", "ws")]
        }

        fn websocket(&self, _: &Request) -> Option<Arc<dyn gately_module::WebSocketConnection>> {
            Some(gately_http::one_shot_websocket("probe"))
        }
    }

    #[test]
    fn audit_writer_records_successful_websocket_upgrade_only() {
        let dir = temp_config_dir("audit-write-websocket");
        let store = Store::open(dir.clone()).unwrap();
        let mut accounts = AccountManager::open(store.clone()).unwrap();
        accounts.set_password_cost(4);
        accounts.ensure_initialized(None).unwrap();
        let admin = accounts
            .login("1.2.3.4", "admin", DEFAULT_PASSWORD)
            .unwrap()
            .token;
        let tokens = TokenManager::open(store, &[]).unwrap();
        let mut options = Options::new(dir);
        options.modules = vec![Box::new(AuditWebSocketModule)];
        let handler = AppHandler::with_managers(App::new(options).unwrap(), accounts, tokens);

        let mut request = bearer("GET", "/api/wsprobe/ws", &admin);
        request
            .headers
            .push(("x-forwarded-for".to_owned(), "5.6.7.8".to_owned()));
        assert!(handler.websocket(&request).is_some());
        assert!(handler
            .websocket(&bearer("GET", "/api/wsprobe/missing", &admin))
            .is_none());
        assert!(handler
            .websocket(&Request::new("GET", "/api/wsprobe/ws"))
            .is_none());

        let body = json_body(&handler.handle(&audit_bearer_request("limit=10", &admin)));
        assert_eq!(body["total"], 1);
        let entry = &body["entries"][0];
        assert_eq!(entry["category"], "access");
        assert_eq!(entry["actor"], "admin");
        assert_eq!(entry["ip"], "5.6.7.8");
        assert_eq!(entry["module"], "wsprobe");
        assert_eq!(entry["method"], "GET");
        assert_eq!(entry["path"], "/api/wsprobe/ws");
        assert_eq!(entry["status"], 101);
    }

    // ---------- 批 H5：POST /api/import/lucky ----------

    struct LuckyFixture {
        handler: AppHandler,
        admin: String,
        viewer: String,
        importer: String,
        no_scope: String,
        dir: std::path::PathBuf,
    }

    fn lucky_fixture(name: &str) -> LuckyFixture {
        let dir = temp_config_dir(name);
        let store = Store::open(dir.clone()).unwrap();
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
        let mut tokens = TokenManager::open(store, &["import".into(), "status".into()]).unwrap();
        let importer = tokens
            .create(Input::new("importer", vec!["import:write".into()]))
            .unwrap()
            .1;
        let no_scope = tokens
            .create(Input::new("nos", vec!["status:read".into()]))
            .unwrap()
            .1;
        let app = App::new(Options::new(&dir)).unwrap();
        LuckyFixture {
            handler: AppHandler::with_managers(app, accounts, tokens),
            admin,
            viewer,
            importer,
            no_scope,
            dir,
        }
    }

    const LUCKY_BOUNDARY: &str = "gately-lucky-test-boundary";

    fn lucky_multipart(files: &[(&str, &str, &[u8])]) -> Vec<u8> {
        let mut body = Vec::new();
        for (field, filename, data) in files {
            body.extend_from_slice(
                format!(
                    "--{LUCKY_BOUNDARY}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
            );
            body.extend_from_slice(data);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{LUCKY_BOUNDARY}--\r\n").as_bytes());
        body
    }

    fn lucky_request(
        path: &str,
        query: &str,
        token: Option<&str>,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Request {
        let mut request = Request::new("POST", path);
        request.query = query.to_owned();
        request.body = body;
        if let Some(value) = content_type {
            request
                .headers
                .push(("content-type".into(), value.to_owned()));
        }
        if let Some(token) = token {
            request
                .headers
                .push(("authorization".into(), format!("Bearer {token}")));
        }
        request
    }

    fn lucky_warnings(report: &Value) -> String {
        report["warnings"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default()
    }

    fn lucky_doc() -> Value {
        json!({
            "PortForwardsRuleList": [{
                "Name": "ssh",
                "Enable": true,
                "ForwardTypes": ["tcp", "udp"],
                "ListenAddress": "0.0.0.0",
                "ListenPorts": "2222",
                "TargetAddressList": ["127.0.0.1"],
                "TargetPorts": "22",
                "Options": { "UDPSessionTimeout": 30000, "SingleProxyMaxTCPConnections": 256 }
            }]
        })
    }

    #[test]
    fn lucky_import_auth_matrix_and_demo() {
        let fixture = lucky_fixture("lucky-auth");
        let ct = format!("multipart/form-data; boundary={LUCKY_BOUNDARY}");
        let empty = lucky_multipart(&[]);
        let anonymous = lucky_request("/api/import/lucky", "", None, Some(&ct), empty.clone());
        assert_eq!(fixture.handler.handle(&anonymous).status, 401);
        for token in [&fixture.viewer, &fixture.no_scope] {
            let request = lucky_request(
                "/api/import/lucky",
                "",
                Some(token),
                Some(&ct),
                empty.clone(),
            );
            assert_eq!(fixture.handler.handle(&request).status, 403);
        }
        for token in [&fixture.admin, &fixture.importer] {
            let request = lucky_request(
                "/api/import/lucky",
                "",
                Some(token),
                Some(&ct),
                empty.clone(),
            );
            let response = fixture.handler.handle(&request);
            assert_eq!(response.status, 200);
            assert_eq!(json_body(&response), json!([]));
        }

        // 直接向处理器注入 demo=true，避免改动进程级 GATELY_DEMO 引发并行测试竞态。
        let request = lucky_request(
            "/api/import/lucky",
            "",
            Some(&fixture.admin),
            Some(&ct),
            empty,
        );
        let app_handle = fixture.handler.app();
        let mut app = app_handle.lock().unwrap_or_else(|error| error.into_inner());
        let response =
            crate::import_api::handle_with_demo(&fixture.handler, &mut app, &request, true);
        assert_eq!(response.status, 403);
    }

    #[test]
    fn lucky_import_rejects_bad_multipart_and_limits() {
        let fixture = lucky_fixture("lucky-limits");
        let request = lucky_request(
            "/api/import/lucky",
            "",
            Some(&fixture.admin),
            Some("application/json"),
            Vec::new(),
        );
        assert_eq!(fixture.handler.handle(&request).status, 400);

        let no_files = lucky_multipart(&[("other", "x.json", b"{}")]);
        let request = lucky_request(
            "/api/import/lucky",
            "",
            Some(&fixture.admin),
            Some(&format!("multipart/form-data; boundary={LUCKY_BOUNDARY}")),
            no_files,
        );
        let response = fixture.handler.handle(&request);
        assert_eq!(response.status, 200);
        assert_eq!(json_body(&response), json!([]));

        let files: Vec<(&str, &str, &[u8])> = (0..65)
            .map(|_| ("files", "x.json", b"{}" as &[u8]))
            .collect();
        let request = lucky_request(
            "/api/import/lucky",
            "",
            Some(&fixture.admin),
            Some(&format!("multipart/form-data; boundary={LUCKY_BOUNDARY}")),
            lucky_multipart(&files),
        );
        assert_eq!(fixture.handler.handle(&request).status, 400);

        let oversized = vec![b'x'; super::MAX_UPLOAD_BODY + 1];
        let request = lucky_request(
            "/api/import/lucky",
            "",
            Some(&fixture.admin),
            Some(&format!("multipart/form-data; boundary={LUCKY_BOUNDARY}")),
            lucky_multipart(&[("files", "big.json", &oversized)]),
        );
        assert_eq!(fixture.handler.handle(&request).status, 400);
    }

    #[test]
    fn lucky_import_archive_errors_and_traversal() {
        let fixture = lucky_fixture("lucky-archive");
        let ct = format!("multipart/form-data; boundary={LUCKY_BOUNDARY}");
        let send = |name: &str, data: Vec<u8>| {
            let request = lucky_request(
                "/api/import/lucky",
                "",
                Some(&fixture.admin),
                Some(&ct),
                lucky_multipart(&[("files", name, &data)]),
            );
            let response = fixture.handler.handle(&request);
            assert_eq!(response.status, 200);
            json_body(&response)
        };
        let bad = send("bad.zip", b"not a zip".to_vec());
        assert!(!bad[0]["error"].as_str().unwrap_or("").is_empty());
        let empty_zip = super::zip_build(Vec::new()).unwrap();
        let empty = send("empty.zip", empty_zip);
        assert!(empty[0]["error"]
            .as_str()
            .unwrap_or("")
            .contains("没有找到"));

        let doc = lucky_doc().to_string().into_bytes();
        let archive = super::zip_build(vec![
            ("../evil.lkcf".into(), doc.clone()),
            ("/abs.lkcf".into(), doc.clone()),
            ("..\\x.lkcf".into(), doc.clone()),
            ("ok.lkcf".into(), doc),
        ])
        .unwrap();
        let result = send("bundle.zip", archive);
        assert_eq!(result[0]["file"], "bundle.zip/ok.lkcf");
        assert!(result[0]["error"].is_null());
        let warnings = lucky_warnings(&result[0]["reports"][0]);
        assert!(warnings.contains("不安全"));
        assert!(warnings.contains("../evil.lkcf"));
        assert!(warnings.contains("/abs.lkcf"));
        assert!(warnings.contains("..\\x.lkcf"));
    }

    #[test]
    fn lucky_import_dry_run_and_enable_semantics() {
        let fixture = lucky_fixture("lucky-enable");
        let ct = format!("multipart/form-data; boundary={LUCKY_BOUNDARY}");
        let doc = serde_json::to_vec(&lucky_doc()).unwrap();
        let send = |query: &str, token: &str| {
            let request = lucky_request(
                "/api/import/lucky",
                query,
                Some(token),
                Some(&ct),
                lucky_multipart(&[("files", "lucky.json", &doc)]),
            );
            let response = fixture.handler.handle(&request);
            assert_eq!(response.status, 200);
            json_body(&response)
        };

        let cfg = Store::open(&fixture.dir).unwrap();
        assert_eq!(
            cfg.load_raw("portforward").unwrap(),
            None,
            "dryRun 前不应存在端口转发配置"
        );
        let preview = send("dryRun=1", &fixture.admin);
        assert_eq!(preview[0]["reports"][0]["module"], "portforward");
        assert_eq!(preview[0]["reports"][0]["found"], 1);
        assert_eq!(preview[0]["reports"][0]["imported"], 1);
        assert!(cfg.load_raw("portforward").unwrap().is_none());

        send("", &fixture.admin);
        let raw = Store::open(&fixture.dir)
            .unwrap()
            .load_raw("portforward")
            .unwrap()
            .expect("非 dryRun 应写入端口转发配置");
        let saved: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(saved["rules"][0]["name"], "ssh");
        assert_eq!(saved["rules"][0]["enable"], false);

        // 同名规则会跳过，先清空配置再验证 enable=1 的保留语义。
        Store::open(&fixture.dir)
            .unwrap()
            .remove("portforward")
            .unwrap();
        send("enable=1", &fixture.admin);
        let raw = Store::open(&fixture.dir)
            .unwrap()
            .load_raw("portforward")
            .unwrap()
            .unwrap();
        let saved: Value = serde_json::from_slice(&raw).unwrap();
        let enabled: Vec<&Value> = saved["rules"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|rule| rule["name"] == "ssh" && rule["enable"] == true)
            .collect();
        assert_eq!(enabled.len(), 1);

        // API 令牌即使带 enable=1 也必须强制停用。
        Store::open(&fixture.dir)
            .unwrap()
            .remove("portforward")
            .unwrap();
        send("enable=1", &fixture.importer);
        let raw = Store::open(&fixture.dir)
            .unwrap()
            .load_raw("portforward")
            .unwrap()
            .unwrap();
        let saved: Value = serde_json::from_slice(&raw).unwrap();
        assert!(saved["rules"]
            .as_array()
            .unwrap()
            .iter()
            .all(|rule| rule["name"] != "ssh" || rule["enable"] == false));
    }

    #[test]
    fn lucky_import_dispatches_webdav_webservice_and_encrypted_files() {
        let fixture = lucky_fixture("lucky-modules");
        let doc = json!({
            "WebDavConf": {
                "Enable": true,
                "ListenIP": "0.0.0.0",
                "ListenPort": 8081,
                "Users": [{
                    "Username": "alice",
                    "Password": "secret",
                    "MountList": [{
                        "Type": "local",
                        "Param": "/tmp/alice",
                        "DisplayName": "alice",
                        "Writable": true
                    }]
                }]
            },
            "ReverseProxyRuleList": [{
                "RuleName": "web",
                "Enable": true,
                "ListenIP": "0.0.0.0",
                "ListenPort": 8443,
                "EnableTLS": true,
                "ProxyList": [{
                    "Remark": "app",
                    "Enable": true,
                    "Domains": "app.example.com",
                    "Locations": ["http://127.0.0.1:8080"],
                    "WebServiceType": "reverseproxy"
                }]
            }]
        });
        let body = lucky_multipart(&[("files", "site.lkcf", doc.to_string().as_bytes())]);
        let request = lucky_request(
            "/api/import/lucky",
            "",
            Some(&fixture.admin),
            Some(&format!("multipart/form-data; boundary={LUCKY_BOUNDARY}")),
            body,
        );
        let response = fixture.handler.handle(&request);
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        let modules: Vec<&str> = body[0]["reports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|report| report["module"].as_str().unwrap())
            .collect();
        assert!(modules.contains(&"webdav"));
        assert!(modules.contains(&"webservice"));

        let store = Store::open(&fixture.dir).unwrap();
        let webdav: Value = serde_json::from_slice(
            &store
                .load_raw("webdav")
                .unwrap()
                .expect("WebDAV 配置未写入"),
        )
        .unwrap();
        assert_eq!(webdav["users"][0]["name"], "alice");
        let webservice: Value = serde_json::from_slice(
            &store
                .load_raw("webservice")
                .unwrap()
                .expect("Web 服务配置未写入"),
        )
        .unwrap();
        assert_eq!(webservice["listeners"][0]["name"], "web");

        // 非 `{` 开头按 Lucky V1/V2 加密格式解析，损坏内容返回对齐 Go 的错误。
        let body = lucky_multipart(&[("files", "encrypted.lkcf", b"LKCF\x02encrypted")]);
        let request = lucky_request(
            "/api/import/lucky",
            "",
            Some(&fixture.admin),
            Some(&format!("multipart/form-data; boundary={LUCKY_BOUNDARY}")),
            body,
        );
        let response = fixture.handler.handle(&request);
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(
            body[0]["error"].as_str().unwrap(),
            "文件太短，不是有效的 lkcf"
        );
    }

    #[test]
    fn lucky_import_bad_archive_result_and_overlong_file() {
        let fixture = lucky_fixture("lucky-file-errors");
        let ct = format!("multipart/form-data; boundary={LUCKY_BOUNDARY}");
        let huge = vec![b'{'; super::MAX_UPLOAD_FILE + 1];
        let request = lucky_request(
            "/api/import/lucky",
            "",
            Some(&fixture.admin),
            Some(&ct),
            lucky_multipart(&[("files", "huge.json", &huge)]),
        );
        let response = fixture.handler.handle(&request);
        assert_eq!(response.status, 200);
        let body = json_body(&response);
        assert_eq!(body[0]["file"], "huge.json");
        assert!(body[0]["error"].as_str().unwrap().contains("32MiB"));
    }

    #[test]
    fn lucky_import_global_settings_and_token_guard() {
        let fixture = lucky_fixture("lucky-settings");
        let ct = format!("multipart/form-data; boundary={LUCKY_BOUNDARY}");
        let doc = json!({
            "AdminWebListenPort": 16680,
            "MaxConsecutiveLoginFailures": 500,
            "TimeZone": "Asia/Shanghai",
            "CustomDNSList": "doh3@1.1.1.1/dns-query,default,bad dns",
            "GCPercent": 120,
            "SetGCPercent": true,
            "EnableOpenToken": true
        })
        .to_string();
        let send = |token: &str, query: &str| {
            let request = lucky_request(
                "/api/import/lucky",
                query,
                Some(token),
                Some(&ct),
                lucky_multipart(&[("files", "base.lkcf", doc.as_bytes())]),
            );
            let response = fixture.handler.handle(&request);
            assert_eq!(response.status, 200);
            json_body(&response)
        };

        let preview = send(&fixture.admin, "dryRun=1");
        let report = &preview[0]["reports"][0];
        assert_eq!(report["module"], "settings");
        assert_eq!(report["imported"], 1);
        assert!(Store::open(&fixture.dir)
            .unwrap()
            .load_raw("gately")
            .unwrap()
            .is_none());

        let token_result = send(&fixture.importer, "");
        let warnings = lucky_warnings(&token_result[0]["reports"][0]);
        assert!(warnings.contains("API 令牌不能导入全局设置"));
        assert!(Store::open(&fixture.dir)
            .unwrap()
            .load_raw("gately")
            .unwrap()
            .is_none());

        let result = send(&fixture.admin, "");
        let warnings = lucky_warnings(&result[0]["reports"][0]);
        assert!(warnings.contains("手动配置"));
        assert!(warnings.contains("OpenToken"));
        assert!(warnings.contains("格式不支持"));
        let raw = Store::open(&fixture.dir)
            .unwrap()
            .load_raw("gately")
            .unwrap()
            .expect("全局设置未写入");
        let saved: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(saved["maxLoginFailures"], 100);
        assert_eq!(saved["timeZone"], "Asia/Shanghai");
        assert_eq!(saved["dnsServers"], json!(["doh@1.1.1.1/dns-query"]));
        assert_eq!(saved["gcPercent"], 120);
    }
}
