//! Go 版 `internal/module` 的 Rust 契约。
//!
//! 阶段 2 只固定模块边界与生命周期，不绑定具体 HTTP 框架；路由用描述性结构表示，
//! 后续由 HTTP crate 映射为真实处理器与 OpenAPI 文档。

pub mod hops;

use gately_logbuf::LogBuffer;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// 模块初始化环境，对应 Go 的 `module.Env`。
#[derive(Debug, Clone)]
pub struct Env {
    pub config_dir: PathBuf,
    pub logs: Arc<LogBuffer>,
}

impl Env {
    pub fn new(config_dir: impl Into<PathBuf>, logs: Arc<LogBuffer>) -> Self {
        Self {
            config_dir: config_dir.into(),
            logs,
        }
    }
}

/// 模块运行期上下文；取消标志对应 Go 的 `context.Context`。
#[derive(Debug, Default)]
pub struct Runtime {
    cancelled: AtomicBool,
}

impl Runtime {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
}

/// 一条相对 `/api/<module-id>/` 的路由描述。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    pub method: &'static str,
    pub path: String,
    /// OpenAPI `x-required-scope` 对应的权限域。
    pub scope: Option<&'static str>,
}

impl Route {
    pub fn new(method: &'static str, path: impl Into<String>) -> Self {
        Self {
            method,
            path: path.into(),
            scope: None,
        }
    }

    pub fn scoped(mut self, scope: &'static str) -> Self {
        self.scope = Some(scope);
        self
    }
}

/// 认证中间件写入的当前请求身份；API 令牌认证时角色为空、scope 列表非空。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub user: String,
    pub role: String,
    /// 当前身份拥有的 scope；管理员使用 `"*"`，只读账号为空。
    pub scopes: Vec<String>,
}

/// 与 HTTP 框架无关的普通请求，供模块处理函数与传输层共用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// 去掉查询串与安全入口前缀后的路径。
    pub path: String,
    pub query: String,
    pub version: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// 路由匹配得到的路径参数，键为花括号内的名称。
    pub params: Vec<(String, String)>,
    /// 认证中间件注入的身份；未认证请求为 `None`。
    pub identity: Option<Identity>,
}

impl Request {
    pub fn new(method: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            path: path.into(),
            query: String::new(),
            version: "HTTP/1.1".into(),
            headers: Vec::new(),
            body: Vec::new(),
            params: Vec::new(),
            identity: None,
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn with_identity(mut self, identity: Identity) -> Self {
        self.identity = Some(identity);
        self
    }
}

/// 模块处理函数的输出；具体协议编码由传输层负责。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    pub fn text(status: u16, body: impl Into<String>) -> Self {
        let mut response = Self::new(status, body.into().into_bytes());
        response
            .headers
            .push(("content-type".into(), "text/plain; charset=utf-8".into()));
        response
    }

    pub fn json(status: u16, body: impl Into<String>) -> Self {
        let mut response = Self::new(status, body.into().into_bytes());
        response.headers.push((
            "content-type".into(),
            "application/json; charset=utf-8".into(),
        ));
        response
    }

    pub fn empty(status: u16) -> Self {
        Self::new(status, Vec::new())
    }

    pub fn not_found() -> Self {
        Self::text(404, "404 Not Found")
    }

    pub fn forbidden() -> Self {
        Self::text(403, "403 Forbidden")
    }
}

#[derive(Debug, Clone)]
pub struct ModuleError(pub String);

impl fmt::Display for ModuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ModuleError {}

/// 服务端发往浏览器的 WebSocket 帧；文本帧用于 JSON 控制消息，二进制帧用于终端输出。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebSocketFrame {
    Text(Vec<u8>),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close { code: u16, reason: String },
}

/// 浏览器发来的数据帧；控制帧由传输层直接处理。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebSocketMessage {
    Text(Vec<u8>),
    Binary(Vec<u8>),
}

/// 长连接写入口；由传输层实现，模块可在后台线程异步推送帧。
pub trait WebSocketSink: Send + Sync {
    fn send(&self, frame: WebSocketFrame) -> io::Result<()>;
    fn is_closed(&self) -> bool;
}

/// 模块接管的长连接；`start` 返回的帧在握手完成后立即写出。
pub trait WebSocketConnection: Send + Sync {
    fn start(&self, sink: Arc<dyn WebSocketSink>) -> Vec<WebSocketFrame>;
    fn on_message(&self, message: WebSocketMessage) -> Vec<WebSocketFrame>;
    fn on_close(&self) -> Vec<WebSocketFrame>;
}

/// 自检结果状态，取值与 Go 版 `module.Check*` 常量一致。
pub const CHECK_OK: &str = "ok";
pub const CHECK_INFO: &str = "info";
pub const CHECK_WARN: &str = "warn";
pub const CHECK_FAIL: &str = "fail";

/// 一项自检结果。字段名与前端 `CheckResult` 的 camelCase 键完全一致
/// （`id` / `status` / `params` 都是单词，无需重命名），HTTP 层按这些名字序列化。
/// ID 与 Params 由前端翻译成可读说明，后端不拼接面向人的文案。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckResult {
    id: String,
    status: String,
    params: Option<HashMap<String, String>>,
}

impl CheckResult {
    pub fn new(id: impl Into<String>, status: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            status: status.into(),
            params: None,
        }
    }

    /// 带完整参数表的构造器。
    pub fn with_params(
        id: impl Into<String>,
        status: impl Into<String>,
        params: HashMap<String, String>,
    ) -> Self {
        Self {
            id: id.into(),
            status: status.into(),
            params: Some(params),
        }
    }

    /// 只带一个参数的便捷构造器。
    pub fn with_param(
        id: impl Into<String>,
        status: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Self {
        let mut params = HashMap::new();
        params.insert(key.into(), value.into());
        Self::with_params(id, status, params)
    }

    pub fn ok(id: impl Into<String>) -> Self {
        Self::new(id, CHECK_OK)
    }

    pub fn info(id: impl Into<String>) -> Self {
        Self::new(id, CHECK_INFO)
    }

    pub fn warn(id: impl Into<String>) -> Self {
        Self::new(id, CHECK_WARN)
    }

    pub fn fail(id: impl Into<String>) -> Self {
        Self::new(id, CHECK_FAIL)
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn params(&self) -> Option<&HashMap<String, String>> {
        self.params.as_ref()
    }
}

/// 自检时由框架提供的公共信息，对应 Go 的 `module.CheckEnv`。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckEnv {
    public_ipv4: String,
    public_ipv6: String,
}

impl CheckEnv {
    pub fn new(public_ipv4: impl Into<String>, public_ipv6: impl Into<String>) -> Self {
        Self {
            public_ipv4: public_ipv4.into(),
            public_ipv6: public_ipv6.into(),
        }
    }

    pub fn public_ipv4(&self) -> &str {
        &self.public_ipv4
    }

    pub fn public_ipv6(&self) -> &str {
        &self.public_ipv6
    }
}

/// 能够检查自身配置与外部环境的模块实现此接口。
pub trait SelfChecker: Module {
    fn self_check(&self, env: &CheckEnv) -> Vec<CheckResult>;
}

/// Go 版可选能力接口 `interface{ HasInstance(string) bool }` 的 Rust 对应物。
/// 用于模块装配时提供只读的跨模块引用存在性查询。
pub trait HasInstance: fmt::Debug + Send + Sync {
    fn has_instance(&self, key: &str) -> bool;
}

/// Go 版 `module.Module` 的 Rust 等价契约。
pub trait Module: Send + Sync {
    fn id(&self) -> &'static str;
    fn title(&self) -> &'static str;
    fn init(&mut self, env: &Env) -> Result<(), ModuleError>;
    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError>;
    fn stop(&mut self) -> Result<(), ModuleError>;
    fn routes(&self) -> Vec<Route> {
        Vec::new()
    }

    /// 处理一条已通过路由匹配与状态检查的请求；未实现时返回 `None`。
    fn handle(&self, _request: &Request) -> Option<Response> {
        None
    }

    /// 接管 WebSocket 升级请求；未实现时返回 `None`，由传输层按普通响应处理。
    fn websocket(&self, _request: &Request) -> Option<Arc<dyn WebSocketConnection>> {
        None
    }

    /// 可选接口：模块当前配置中尚未写过日志的来源标签。
    fn as_log_sourcer(&self) -> Option<&dyn LogSourcer> {
        None
    }

    /// 可选接口：免登录路由（Go 的 `module.PublicRouter`）。
    fn as_public_router(&self) -> Option<&dyn PublicRouter> {
        None
    }

    /// 可选接口：模块专项自检（Go 的 `module.SelfChecker`）。
    fn as_self_checker(&self) -> Option<&dyn SelfChecker> {
        None
    }

    /// 可选接口：模块摘要（Go 的 `module.Summarizer`）。Rust 的 `summary()` 返回
    /// 一个字符串，自检只能从字符串中提取简单的问题提示。
    fn as_summarizer(&self) -> Option<&dyn Summarizer> {
        None
    }

    /// 访问日志模块：日志按天归档压缩，并应用独立的保留策略。
    fn is_access_logger(&self) -> bool {
        false
    }
}

/// 免登录路由（Go 的 `PublicRouter`）。
pub trait PublicRouter: Module {
    fn public_routes(&self) -> Vec<Route>;
}

/// 配置迁移（Go 的 `Migrator`）。
pub trait Migrator: Module {
    fn migrate(&mut self, env: &Env) -> Result<(), ModuleError>;
}

/// 独立日志源（Go 的 `LogSourcer`）：返回模块配置中的全部来源标签，空串由调用方忽略。
pub trait LogSourcer: Module {
    fn log_sources(&self) -> Vec<String>;
}

/// 摘要输出（Go 的 `Summarizer`）。
pub trait Summarizer: Module {
    fn summary(&self) -> String;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Info {
    pub id: &'static str,
    pub title: &'static str,
}

impl Info {
    pub fn new(id: &'static str, title: &'static str) -> Self {
        Self { id, title }
    }
}

#[cfg(test)]
mod tests {
    use super::{CheckEnv, CheckResult, Route, Runtime, CHECK_FAIL, CHECK_OK, CHECK_WARN};

    #[test]
    fn route_describes_scope() {
        let route = Route::new("GET", "logs").scoped("webservice");
        assert_eq!(route.scope, Some("webservice"));
    }

    #[test]
    fn runtime_cancel_is_observable() {
        let runtime = Runtime::new();
        assert!(!runtime.is_cancelled());
        runtime.cancel();
        assert!(runtime.is_cancelled());
    }

    #[test]
    fn check_result_constructors_carry_status_and_params() {
        assert_eq!(CheckResult::ok("a").status(), CHECK_OK);
        assert_eq!(CheckResult::warn("b").status(), CHECK_WARN);
        assert_eq!(CheckResult::fail("c").status(), CHECK_FAIL);
        let result = CheckResult::with_param("port.80", "info", "state", "inuse");
        assert_eq!(result.id(), "port.80");
        assert_eq!(result.params().unwrap()["state"], "inuse");
        assert!(CheckResult::new("x", "y").params().is_none());
    }

    #[test]
    fn check_env_exposes_both_families() {
        let env = CheckEnv::new("203.0.113.1", "2001:db8::1");
        assert_eq!(env.public_ipv4(), "203.0.113.1");
        assert_eq!(env.public_ipv6(), "2001:db8::1");
        assert_eq!(CheckEnv::default().public_ipv4(), "");
    }
}
