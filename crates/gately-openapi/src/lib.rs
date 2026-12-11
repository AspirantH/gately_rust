//! Go 版 `internal/app` OpenAPI 产物的 Rust 契约镜像。
//!
//! 冻结的 `contracts/openapi.json` 与 `contracts/docs/api/` 是 Go 版生成器输出，
//! Rust 运行时端点与 `-api-docs` 导出直接消费这些字节，避免手抄说明目录产生偏差；
//! 同时把其中的 operation 解析为可校验的路由登记表。

use serde_json::Value;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Go 版多语言导出的语言目录；根语言不在此列表中。
pub const LANGUAGES: &[&str] = &["en", "zh-TW", "ja", "ko", "es", "fr", "de", "ru", "pt-BR"];

/// Go 版根语言 OpenAPI 产物，逐字节冻结。
pub const ROOT_OPENAPI_JSON: &str = include_str!("../../../contracts/openapi.json");
const ROOT_API_MD: &str = include_str!("../../../contracts/docs/api/API.md");

const HTTP_METHODS: &[&str] = &["get", "post", "put", "delete", "patch"];

/// 从冻结契约解析出的文档路由。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DocumentedRoute {
    pub path: String,
    pub method: String,
    pub scope: String,
    pub token_allowed: bool,
}

/// 返回运行时 `/api/openapi.json` 应写入的字节串。
pub fn openapi_json() -> &'static str {
    ROOT_OPENAPI_JSON
}

/// 返回某语言的 OpenAPI 产物；根语言使用 [`openapi_json`]。
pub fn localized_openapi_json(lang: &str) -> Option<&'static str> {
    localized_json(lang)
}

/// 返回某语言的 API.md 产物；根语言使用 [`root_api_markdown`]。
pub fn localized_api_markdown(lang: &str) -> Option<&'static str> {
    localized_markdown(lang)
}

/// 返回根语言 API.md 产物。
pub fn root_api_markdown() -> &'static str {
    ROOT_API_MD
}

/// 解析契约中的全部 operation，作为 Rust 侧文档路由登记表。
pub fn documented_routes() -> Vec<DocumentedRoute> {
    let document: Value = serde_json::from_str(ROOT_OPENAPI_JSON)
        .expect("frozen OpenAPI contract must be valid JSON");
    let mut routes = Vec::new();
    let Some(paths) = document.get("paths").and_then(Value::as_object) else {
        return routes;
    };
    for (path, item) in paths {
        let Some(operations) = item.as_object() else {
            continue;
        };
        for (method, operation) in operations {
            if !HTTP_METHODS.contains(&method.as_str()) {
                continue;
            }
            let scope = operation
                .get("x-required-scope")
                .and_then(Value::as_str)
                .unwrap_or(gately_apitoken::ANY)
                .to_owned();
            let token_allowed = operation
                .get("x-token-allowed")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            routes.push(DocumentedRoute {
                path: path.clone(),
                method: method.to_ascii_uppercase(),
                scope,
                token_allowed,
            });
        }
    }
    routes.sort();
    routes
}

/// 过滤某个模块前缀下的登记路由；前缀形如 `cron` 或 `/api/cron`。
pub fn routes_for_prefix(prefix: &str) -> Vec<DocumentedRoute> {
    let normalized = prefix.trim_start_matches('/');
    let exact = format!("/api/{normalized}");
    let child_prefix = format!("{exact}/");
    documented_routes()
        .into_iter()
        .filter(|route| route.path == exact || route.path.starts_with(&child_prefix))
        .collect()
}

/// 把契约文档写入目标目录：根语言位于目录根部，其他语言位于 `<lang>/` 子目录。
/// 返回写入的文件数（正常为 20：根语言 2 个，加 9 个语言各 2 个）。
pub fn export_api_docs(dir: impl AsRef<Path>) -> io::Result<usize> {
    let root = dir.as_ref();
    write_file(&root.join("openapi.json"), openapi_json())?;
    write_file(&root.join("API.md"), root_api_markdown())?;
    let mut written = 2;
    for &lang in LANGUAGES {
        let json = localized_openapi_json(lang).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("missing {lang} OpenAPI"))
        })?;
        let markdown = localized_api_markdown(lang).ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("missing {lang} API.md"))
        })?;
        let lang_dir: PathBuf = root.join(lang);
        write_file(&lang_dir.join("openapi.json"), json)?;
        write_file(&lang_dir.join("API.md"), markdown)?;
        written += 2;
    }
    Ok(written)
}

fn write_file(path: &Path, body: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, body)
}

macro_rules! localized_doc {
    ($json_name:ident, $markdown_name:ident, $filename:literal, $($lang:literal),+ $(,)?) => {
        fn $json_name(lang: &str) -> Option<&'static str> {
            match lang {
                $($lang => Some(include_str!(concat!(
                    "../../../contracts/docs/api/",
                    $lang,
                    "/",
                    $filename
                ))),)+
                _ => None,
            }
        }

        fn $markdown_name(lang: &str) -> Option<&'static str> {
            match lang {
                $($lang => Some(include_str!(concat!(
                    "../../../contracts/docs/api/",
                    $lang,
                    "/API.md"
                ))),)+
                _ => None,
            }
        }
    };
}

localized_doc!(
    localized_json,
    localized_markdown,
    "openapi.json",
    "en",
    "zh-TW",
    "ja",
    "ko",
    "es",
    "fr",
    "de",
    "ru",
    "pt-BR",
);

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn embedded_document_is_the_frozen_contract() {
        assert_eq!(
            openapi_json(),
            include_str!("../../../contracts/openapi.json")
        );
        assert_eq!(
            root_api_markdown(),
            include_str!("../../../contracts/docs/api/API.md")
        );
    }

    #[test]
    fn registry_documents_all_operations() {
        let routes = documented_routes();
        assert_eq!(routes.len(), 859);
        assert!(routes
            .iter()
            .any(|route| { route.method == "GET" && route.path == "/api/openapi.json" }));
    }

    #[test]
    fn openapi_endpoint_uses_any_scope() {
        let route = documented_routes()
            .into_iter()
            .find(|route| route.method == "GET" && route.path == "/api/openapi.json")
            .expect("openapi endpoint must be documented");
        assert_eq!(route.scope, gately_apitoken::ANY);
        assert!(route.token_allowed);
    }

    #[test]
    fn module_routes_can_be_filtered_by_prefix() {
        let routes = routes_for_prefix("cron");
        assert!(!routes.is_empty());
        assert!(routes
            .iter()
            .all(|route| route.path.starts_with("/api/cron")));
    }

    #[test]
    fn export_is_byte_identical_to_contract_docs() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "gately-openapi-export-{}-{unique}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let written = export_api_docs(&dir).expect("export must succeed");
        assert_eq!(written, 20);
        assert_eq!(
            fs::read_to_string(dir.join("openapi.json")).expect("root openapi"),
            openapi_json()
        );
        assert_eq!(
            fs::read_to_string(dir.join("API.md")).expect("root API.md"),
            root_api_markdown()
        );
        for &lang in LANGUAGES {
            let lang_dir = dir.join(lang);
            assert_eq!(
                fs::read_to_string(lang_dir.join("openapi.json"))
                    .unwrap_or_else(|error| panic!("{lang} openapi: {error}")),
                localized_openapi_json(lang).expect("language must exist")
            );
            assert_eq!(
                fs::read_to_string(lang_dir.join("API.md"))
                    .unwrap_or_else(|error| panic!("{lang} API.md: {error}")),
                localized_api_markdown(lang).expect("language must exist")
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
