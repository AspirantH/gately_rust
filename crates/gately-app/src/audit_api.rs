//! `GET /api/audit` 的操作审计日志查询。
//!
//! 对应 Go `internal/audit/audit.go` 的 `Search` 与 `internal/app/audit.go` 的 `handleAudit`。
//! 读取配置目录下的 `audit.log` 及轮转文件 `audit.log.1` / `.2` / `.3`，按 Go 的
//! JSON Lines 格式解析；文件不存在、为空或某行损坏时按空结果/跳过处理。
//!
//! 写入侧对应 Go `audit.Log.Record`：按 JSON Lines 追加到 `audit.log`，超过 5 MiB 轮转；
//! 写入失败一律静默丢弃，绝不影响业务请求。分类与过滤规则与 Go 的 Middleware 一致。
//!
//! 写盘后按 Go `publishAudit` 把 change/access 记录发布到 gately-events；login 类不发通知。
//! 本版剩余缺口：third / fnOS / gateway / cli 的显式登录记录尚无对应认证入口。

use super::{query_param, update_format_rfc3339, update_parse_rfc3339, App, AppHandler, Response};
use gately_events::Notice;
use gately_module::Request;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

fn is_zero(value: &i64) -> bool {
    *value == 0
}

/// 一条审计记录。字段顺序与 Go `audit.Entry` 一致；`skip_serializing_if` 复刻 `omitempty`。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct AuditEntry {
    #[serde(default)]
    pub(crate) time: String,
    #[serde(default)]
    pub(crate) actor: String,
    #[serde(default)]
    pub(crate) ip: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) via: String,
    #[serde(default)]
    pub(crate) category: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) module: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) method: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) path: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub(crate) status: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) detail: String,
}

pub(crate) const CATEGORY_LOGIN: &str = "login";
pub(crate) const CATEGORY_CHANGE: &str = "change";
pub(crate) const CATEGORY_ACCESS: &str = "access";

/// 对应 Go `internal/app/audit.go` 的 `publishAudit`：只通知 change/access，login 不发布。
fn publish_audit(entry: &AuditEntry) {
    let (typ, level, title) = match entry.category.as_str() {
        CATEGORY_CHANGE => ("audit.change", "info", "管理后台配置变更"),
        CATEGORY_ACCESS => ("audit.access", "warn", "管理后台访问敏感内容"),
        _ => return,
    };
    let message = if entry.method.is_empty() && !entry.detail.is_empty() {
        entry.detail.clone()
    } else {
        format!(
            "{} 从 {} 执行 {} {}（状态 {}）",
            entry.actor, entry.ip, entry.method, entry.path, entry.status
        )
    };
    let mut fields = HashMap::with_capacity(4);
    fields.insert("actor".to_owned(), entry.actor.clone());
    fields.insert("ip".to_owned(), entry.ip.clone());
    fields.insert("method".to_owned(), entry.method.clone());
    fields.insert("path".to_owned(), entry.path.clone());
    gately_events::publish_notice(Notice {
        typ: typ.to_owned(),
        source: "管理后台".to_owned(),
        level: level.to_owned(),
        title: title.to_owned(),
        message,
        fields,
        time: entry.time.clone(),
    });
}

/// 审计日志写入句柄，对应 Go `audit.Log`。只用自己的 Mutex，不持有 App 全局锁。
pub(crate) struct AuditLog {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    mu: Mutex<()>,
}

impl AuditLog {
    /// 对应 Go `audit.New`：配置目录下的 `audit.log`，单文件 5 MiB，保留 3 份历史。
    pub(crate) fn new(config_dir: &Path) -> Self {
        Self::with_limits(config_dir, 5 << 20, 3)
    }

    pub(crate) fn with_limits(config_dir: &Path, max_bytes: u64, keep: usize) -> Self {
        Self {
            path: config_dir.join("audit.log"),
            max_bytes,
            keep,
            mu: Mutex::new(()),
        }
    }

    /// 追加一条记录；序列化与写入失败一律吞掉，不影响业务请求、不 panic。
    pub(crate) fn record(&self, mut entry: AuditEntry) {
        if entry.time.is_empty() {
            entry.time = update_format_rfc3339(SystemTime::now());
        }
        let Ok(mut line) = serde_json::to_string(&entry) else {
            return;
        };
        line.push('\n');

        {
            let _guard = self.mu.lock().unwrap_or_else(|error| error.into_inner());
            self.rotate_locked();
            let mut options = fs::OpenOptions::new();
            options.append(true).create(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            if let Ok(mut file) = options.open(&self.path) {
                let _ = file.write_all(line.as_bytes());
            }
        }
        publish_audit(&entry);
    }

    /// 与主文件超限后依次后移：audit.log -> audit.log.1 -> .2 -> .3（保留 keep 份）。
    fn rotate_locked(&self) {
        let Ok(metadata) = fs::metadata(&self.path) else {
            return;
        };
        if metadata.len() < self.max_bytes {
            return;
        }
        let _ = fs::remove_file(rotated_path(&self.path, self.keep));
        for index in (1..self.keep).rev() {
            let _ = fs::rename(
                rotated_path(&self.path, index),
                rotated_path(&self.path, index + 1),
            );
        }
        let _ = fs::rename(&self.path, rotated_path(&self.path, 1));
    }
}

fn rotated_path(path: &Path, index: usize) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{index}"));
    PathBuf::from(name)
}

/// 会读取敏感内容或建立交互通道的 GET 路径（Go `sensitiveRead`）。
pub(crate) fn sensitive_read(path: &str) -> bool {
    if path == "/api/system/backup" || path == "/api/system/diagnostics" {
        return true;
    }
    if path.starts_with("/api/backup/local/") {
        return true;
    }
    path.split('/')
        .any(|segment| matches!(segment, "ws" | "exec" | "download" | "export" | "secrets"))
}

/// 只读性质或高频接口不写审计（Go `skipped`）。
pub(crate) fn skipped(method: &str, path: &str) -> bool {
    if method == "PUT" && (path == "/api/account/ui-language" || path == "/api/account/ui-theme") {
        return true;
    }
    if method != "POST" {
        return false;
    }
    if matches!(
        path,
        "/api/system/selfcheck"
            | "/api/system/public-ip"
            | "/api/account/passkeys/begin"
            | "/api/webservice/panels/preview"
            | "/api/webservice/panels/sunpanel"
            | "/api/system/access-path/check"
            | "/api/system/changeset/check"
    ) {
        return true;
    }
    path.starts_with("/api/nettools/")
}

/// 模块 ID：去掉 `/api/` 后取第一段；系统级模块返回空串（Go `moduleOf`）。
pub(crate) fn module_of(path: &str) -> String {
    let rest = path.strip_prefix("/api/").unwrap_or(path);
    let first = rest.split('/').next().unwrap_or("");
    if matches!(
        first,
        "" | "account"
            | "system"
            | "tokens"
            | "import"
            | "logs"
            | "session"
            | "status"
            | "login"
            | "logout"
    ) {
        String::new()
    } else {
        first.to_owned()
    }
}

/// 查询条件；空字段不参与过滤。`limit`/`offset` 为 `strconv.Atoi` 解析后的值，解析失败为 0。
#[derive(Debug, Default)]
pub(crate) struct AuditQuery {
    pub(crate) category: String,
    pub(crate) module: String,
    pub(crate) actor: String,
    pub(crate) text: String,
    pub(crate) limit: i64,
    pub(crate) offset: i64,
}

/// 一页查询结果。`entries` 恒为数组（空结果输出 `[]`），`total` 为全部命中数。
#[derive(Debug, Serialize)]
pub(crate) struct AuditResult {
    pub(crate) entries: Vec<AuditEntry>,
    pub(crate) total: usize,
}

fn matches(entry: &AuditEntry, query: &AuditQuery, text: &str) -> bool {
    if !query.category.is_empty() && entry.category != query.category {
        return false;
    }
    if !query.module.is_empty() && entry.module != query.module {
        return false;
    }
    if !query.actor.is_empty() && entry.actor != query.actor {
        return false;
    }
    if !text.is_empty() {
        let hay = format!(
            "{} {} {} {} {} {}",
            entry.path, entry.actor, entry.ip, entry.via, entry.detail, entry.method
        )
        .to_lowercase();
        if !hay.contains(text) {
            return false;
        }
    }
    true
}

/// 按条件搜索审计日志，返回按 time 数值降序排列的一页结果与总命中数。
pub(crate) fn search(config_dir: &Path, query: &AuditQuery) -> AuditResult {
    let mut limit = query.limit;
    if limit <= 0 {
        limit = 100;
    }
    if limit > 1000 {
        limit = 1000;
    }
    let offset = query.offset.max(0) as usize;
    let text = query.text.to_lowercase();

    // 先读主文件，再读轮转文件（后缀为 Go 的 audit.log.N）。
    let mut matched: Vec<(SystemTime, AuditEntry)> = Vec::new();
    for suffix in ["", ".1", ".2", ".3"] {
        let path = config_dir.join(format!("audit.log{suffix}"));
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let content = String::from_utf8_lossy(&bytes);
        let lines: Vec<&str> = content.lines().collect();
        // Go 逐文件从最后一行（最新）往前读；先按该顺序收集，再稳定地按时间数值降序排序。
        // 不能按 RFC3339 字符串字典序排序：Nano 会省略末尾的 0（如 .1Z 与 .12Z）。
        for line in lines.iter().rev() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Ok(entry) = serde_json::from_str::<AuditEntry>(line) else {
                continue;
            };
            let Some(time) = update_parse_rfc3339(&entry.time) else {
                continue;
            };
            if !matches(&entry, query, &text) {
                continue;
            }
            matched.push((time, entry));
        }
    }

    let total = matched.len();
    matched.sort_by_key(|(time, _)| Reverse(*time));
    let entries = matched
        .into_iter()
        .skip(offset)
        .take(limit as usize)
        .map(|(_, entry)| entry)
        .collect();
    AuditResult { entries, total }
}

impl AppHandler {
    /// `GET /api/audit`：解析 query 参数并返回审计日志查询结果。鉴权由中心 authenticate 完成。
    pub(crate) fn handle_audit(&self, app: &App, request: &Request) -> Response {
        let query = AuditQuery {
            category: query_param(&request.query, "category").unwrap_or_default(),
            module: query_param(&request.query, "module").unwrap_or_default(),
            actor: query_param(&request.query, "actor").unwrap_or_default(),
            text: query_param(&request.query, "q").unwrap_or_default(),
            limit: query_param(&request.query, "limit")
                .and_then(|value| value.parse::<i64>().ok())
                .unwrap_or(0),
            offset: query_param(&request.query, "offset")
                .and_then(|value| value.parse::<i64>().ok())
                .unwrap_or(0),
        };
        let result = search(app.config_dir(), &query);
        Response::json(
            200,
            serde_json::to_string(&result)
                .unwrap_or_else(|_| r#"{"entries":[],"total":0}"#.to_owned()),
        )
    }
}
