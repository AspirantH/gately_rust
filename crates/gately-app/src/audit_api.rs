//! `GET /api/audit` 的操作审计日志查询。
//!
//! 对应 Go `internal/audit/audit.go` 的 `Search` 与 `internal/app/audit.go` 的 `handleAudit`。
//! 读取配置目录下的 `audit.log` 及轮转文件 `audit.log.1` / `.2` / `.3`，按 Go 的
//! JSON Lines 格式解析；文件不存在、为空或某行损坏时按空结果/跳过处理。
//!
//! 注意：审计写入（Record/Middleware）为后续缺口——Rust 侧目前没有任何审计 writer 或
//! middleware，因此本端点通常返回空列表。这里只实现 reader，便于读取从 Go 迁移过来的
//! audit.log* 文件。契约对 200 无响应 schema，空列表是合法降级。

use super::{query_param, update_parse_rfc3339, App, AppHandler, Response};
use gately_module::Request;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::fs;
use std::path::Path;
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
