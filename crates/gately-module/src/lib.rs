use std::fmt;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct Env {
    pub config_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct ModuleError(pub String);

impl fmt::Display for ModuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ModuleError {}

/// Go 版 module.Module 的 Rust 等价契约。
pub trait Module: Send + Sync {
    fn id(&self) -> &'static str;
    fn title(&self) -> &'static str;
    fn init(&mut self, env: &Env) -> Result<(), ModuleError>;
    fn start(&mut self) -> Result<(), ModuleError>;
    fn stop(&mut self) -> Result<(), ModuleError>;
}

#[derive(Debug, Clone, Copy)]
pub struct Info {
    pub id: &'static str,
    pub title: &'static str,
}
