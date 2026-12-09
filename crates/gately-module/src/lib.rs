//! Go 版 `internal/module` 的 Rust 契约。
//!
//! 阶段 2 只固定模块边界与生命周期，不绑定具体 HTTP 框架；路由用描述性结构表示，
//! 后续由 HTTP crate 映射为真实处理器与 OpenAPI 文档。

use gately_logbuf::LogBuffer;
use std::fmt;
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

#[derive(Debug, Clone)]
pub struct ModuleError(pub String);

impl fmt::Display for ModuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ModuleError {}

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
}

/// 免登录路由（Go 的 `PublicRouter`）。
pub trait PublicRouter: Module {
    fn public_routes(&self) -> Vec<Route>;
}

/// 配置迁移（Go 的 `Migrator`）。
pub trait Migrator: Module {
    fn migrate(&mut self, env: &Env) -> Result<(), ModuleError>;
}

/// 独立日志源（Go 的 `LogSourcer`）。
pub trait LogSourcer: Module {
    fn log_source(&self) -> &'static str;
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
    use super::{Route, Runtime};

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
}
