use gately_core::Settings;
pub use gately_i18n::Lang;
pub use gately_module::Info;

/// 输出边界翻译入口，后续接 i18n 中间件。
pub fn translate(lang: Lang, source: &str) -> String {
    gately_i18n::tr(lang, source)
}

pub fn module_info(id: &'static str, title: &'static str) -> Info {
    Info { id, title }
}

/// 外部到内部的中间件顺序；与 Go 版 app.Handler() 保持一致。
pub const MIDDLEWARE_ORDER: &[&str] = &[
    "limit_body_read",
    "security_headers",
    "http_compress",
    "i18n",
    "access_control",
    "same_origin",
    "api_security_headers",
    "auth",
    "demo_guard",
    "role_guard",
    "default_password_guard",
    "redact_read_only",
    "audit",
    "demo_overlay",
    "confirm_guard",
];

pub struct Server {
    settings: Settings,
}

impl Server {
    pub fn new(settings: Settings) -> Self {
        Self { settings }
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }
}
