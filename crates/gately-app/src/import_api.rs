//! `POST /api/import/lucky`：Lucky 配置文件导入（批 H5）。
//!
//! 对应 Go `internal/app/app.go` 的 `handleLuckyImport`：multipart 字段名 `files`，
//! `?dryRun=1` 只预览，`?enable=1` 保留 Lucky 中的启用状态；zip 包先展开为
//! `.lkcf` / `.json` 条目，再交给各模块的纯转换器分派。鉴权由中心 `authenticate`
//! 完成（需要 `import:write`），本模块只负责解析、分派与持久化。
//!
//! 当前缺口：frp / cloudflared 的 Rust 导入入口是模块实例方法（需要写各自运行中
//! 的 state），没有与其余四个纯转换器同形的「doc → 完整配置」返回值，因此本版
//! 未接入；其余模块的字段迁移与写回均已实现。

use super::{
    demo_enabled, disposition_param, find_bytes, json_error, json_response, multipart_boundary,
    query_param, zip_extract_entry, zip_read_entries, App, AppHandler, Response, MAX_RESTORE_TOTAL,
    MAX_UPLOAD_BODY, MAX_UPLOAD_FILE,
};
use gately_config::Store;
use gately_module::Request;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_IMPORT_FILES: usize = 64;
const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
/// 空 zip 没有本地文件头，只有 EOCD；同样按归档处理以便给出明确错误。
const EMPTY_ZIP_MAGIC: &[u8] = b"PK\x05\x06";
static KEY_COUNTER: AtomicU64 = AtomicU64::new(0);

struct UploadEntry {
    name: String,
    data: Vec<u8>,
}

/// 解析 multipart/form-data，收集所有 `name="files"` 的 part，保留原始文件名。
fn parse_upload_files(body: &[u8], boundary: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let delimiter = format!("--{boundary}").into_bytes();
    let mut cursor = 0usize;
    let mut files = Vec::new();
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
        let disposition = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-disposition")
                    .then_some(value.trim())
            })
            .unwrap_or("");
        if disposition_param(disposition, "name").as_deref() == Some("files") {
            let filename = disposition_param(disposition, "filename").unwrap_or_default();
            files.push((filename, part[header_end + separator_len..].to_vec()));
        }
        cursor = next;
        if cursor >= body.len() {
            break;
        }
    }
    Ok(files)
}

/// 拒绝可能逃逸配置目录的归档条目；这里只解析数据、不真正落盘，但仍与 restore
/// 的 Traversal 防护保持一致。
fn safe_archive_name(name: &str) -> bool {
    if name.is_empty() || name.contains("..") || name.contains('\\') || name.starts_with('/') {
        return false;
    }
    let bytes = name.as_bytes();
    !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// 展开 Lucky 整站备份 zip；返回配置条目与需要写入结果 warnings 的提示。
fn expand_archive(name: &str, data: &[u8]) -> Result<(Vec<UploadEntry>, Vec<String>), String> {
    let entries = zip_read_entries(data)?;
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    let mut total = 0usize;
    for entry in entries {
        if entry.name.ends_with('/') || entry.name.ends_with('\\') {
            continue;
        }
        if !safe_archive_name(&entry.name) {
            warnings.push(format!("跳过不安全的压缩包路径: {}", entry.name));
            continue;
        }
        let base = entry.name.rsplit('/').next().unwrap_or(&entry.name);
        if entry.name.starts_with("__MACOSX/") || base.starts_with("._") {
            continue;
        }
        let ext = base
            .rsplit_once('.')
            .map(|(_, ext)| ext)
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext != "lkcf" && ext != "json" {
            continue;
        }
        if entry.uncompressed_size > MAX_UPLOAD_FILE {
            return Err(format!("{}: 文件过大", entry.name));
        }
        let bytes = zip_extract_entry(data, &entry)?;
        if bytes.len() > MAX_UPLOAD_FILE {
            return Err(format!("{}: 文件过大", entry.name));
        }
        total = total
            .checked_add(bytes.len())
            .ok_or_else(|| "压缩包解压后过大".to_owned())?;
        if total > MAX_RESTORE_TOTAL {
            return Err("压缩包解压后过大".to_owned());
        }
        out.push(UploadEntry {
            name: format!("{name}/{}", entry.name),
            data: bytes,
        });
    }
    if out.is_empty() {
        return Err("压缩包中没有找到 Lucky 配置文件（.lkcf）".to_owned());
    }
    Ok((out, warnings))
}

/// 明文 JSON（以 `{` 开头）直接解析；其余内容视为 Lucky V1/V2 加密配置。
fn parse_document(data: &[u8]) -> Result<Value, String> {
    let start = data
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(data.len());
    let trimmed = &data[start..];
    if trimmed.first() != Some(&b'{') {
        return Err("暂不支持加密的 Lucky 配置文件".to_owned());
    }
    serde_json::from_slice(trimmed).map_err(|error| format!("解析 Lucky 配置失败: {error}"))
}

fn report_value(
    module: &str,
    title: &str,
    found: usize,
    imported: usize,
    warnings: &[String],
) -> Value {
    let mut report = Map::new();
    report.insert("module".into(), Value::String(module.to_owned()));
    report.insert("title".into(), Value::String(title.to_owned()));
    report.insert("found".into(), json!(found));
    report.insert("imported".into(), json!(imported));
    if !warnings.is_empty() {
        report.insert("warnings".into(), json!(warnings));
    }
    Value::Object(report)
}

fn load_config<T: DeserializeOwned + Default>(store: &Store, name: &str) -> T {
    match store.load_or_empty(name) {
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        Err(_) => T::default(),
    }
}

fn save_config<T: Serialize>(store: &Store, name: &str, config: &T) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(config).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    store.save_raw(name, &bytes).map_err(|error| error.0)
}

fn fresh_key(prefix: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let counter = KEY_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}{nanos:x}{counter:x}")
}

fn dispatch_portforward(
    doc: &Value,
    keep_enabled: bool,
    dry_run: bool,
    store: &Store,
    reports: &mut Vec<Value>,
) -> Result<(), String> {
    let options = gately_portforward::LuckyOptions {
        keep_enabled,
        dry_run,
    };
    let (report, rules) = gately_portforward::convert_lucky_document(doc, options);
    if report.found == 0 {
        return Ok(());
    }
    let mut warnings = report.warnings;
    let mut imported = report.imported;
    if !dry_run && !rules.is_empty() {
        let mut config: gately_portforward::FileConfig = load_config(store, "portforward");
        let existing: HashSet<String> = config.rules.iter().map(|rule| rule.name.clone()).collect();
        let mut fresh = Vec::new();
        for rule in rules {
            if existing.contains(&rule.name) {
                warnings.push(format!("跳过同名规则 {}", rule.name));
                continue;
            }
            fresh.push(rule);
        }
        imported = fresh.len();
        config.rules.extend(fresh);
        save_config(store, "portforward", &config)?;
    }
    reports.push(report_value(
        report.module,
        report.title,
        report.found,
        imported,
        &warnings,
    ));
    Ok(())
}

fn dispatch_webservice(
    doc: &Value,
    keep_enabled: bool,
    dry_run: bool,
    store: &Store,
    reports: &mut Vec<Value>,
) -> Result<(), String> {
    let options = gately_webservice::LuckyOptions {
        keep_enabled,
        dry_run,
    };
    let (report, listeners) = gately_webservice::convert_lucky_document(doc, options);
    if report.found == 0 {
        return Ok(());
    }
    let mut warnings = report.warnings;
    let mut imported = report.imported;
    if !dry_run {
        let mut config: gately_webservice::FileConfig = load_config(store, "webservice");
        if !report.trusted_proxies.is_empty() {
            config.settings.trusted_proxies = report.trusted_proxies.clone();
        }
        let existing: HashSet<String> = config
            .listeners
            .iter()
            .map(|listener| listener.name.clone())
            .collect();
        let mut fresh = Vec::new();
        for mut listener in listeners {
            if existing.contains(&listener.name) {
                warnings.push(format!("跳过同名监听器 {}", listener.name));
                continue;
            }
            listener.key = fresh_key("lucky");
            fresh.push(listener);
        }
        imported = fresh.len();
        config.listeners.extend(fresh);
        save_config(store, "webservice", &config)?;
    }
    reports.push(report_value(
        report.module,
        report.title,
        report.found,
        imported,
        &warnings,
    ));
    Ok(())
}

fn dispatch_webdav(
    doc: &Value,
    keep_enabled: bool,
    dry_run: bool,
    store: &Store,
    reports: &mut Vec<Value>,
) -> Result<(), String> {
    let options = gately_webdav::LuckyOptions {
        keep_enabled,
        dry_run,
    };
    let current: gately_webdav::Settings = load_config(store, "webdav");
    let (report, settings) = gately_webdav::convert_lucky_document(doc, options, &current.users);
    if report.found == 0 {
        return Ok(());
    }
    if !dry_run {
        if let Some(settings) = settings {
            save_config(store, "webdav", &settings)?;
        }
    }
    reports.push(report_value(
        report.module,
        report.title,
        report.found,
        report.imported,
        &report.warnings,
    ));
    Ok(())
}

fn dispatch_ftp(
    doc: &Value,
    keep_enabled: bool,
    dry_run: bool,
    store: &Store,
    reports: &mut Vec<Value>,
) -> Result<(), String> {
    let options = gately_ftp::LuckyOptions {
        keep_enabled,
        dry_run,
    };
    let current: gately_ftp::Settings = load_config(store, "ftp");
    let (report, settings) = gately_ftp::convert_lucky_document(doc, options, &current);
    if report.found == 0 {
        return Ok(());
    }
    if !dry_run {
        if let Some(settings) = settings {
            save_config(store, "ftp", &settings)?;
        }
    }
    reports.push(report_value(
        report.module,
        report.title,
        report.found,
        report.imported,
        &report.warnings,
    ));
    Ok(())
}

fn int_field(doc: &Value, key: &str) -> Option<i64> {
    doc.get(key).and_then(Value::as_i64)
}

/// Lucky 的基础设置：只迁移不影响登录入口的字段；管理端口、安全入口、管理员账号、
/// 两步验证与 OpenToken 不迁移，API 令牌只给出警告。写回沿用 App 既有的
/// `update_settings`（它负责持久化 gately.json 并应用运行时设置）。
fn import_global_settings(
    app: &mut App,
    doc: &Value,
    via_token: bool,
    dry_run: bool,
) -> Option<Value> {
    doc.get("AdminWebListenPort")?;
    if via_token {
        return Some(report_value(
            "settings",
            "全局设置",
            1,
            0,
            &["API 令牌不能导入全局设置，请登录管理界面后导入这个文件".to_owned()],
        ));
    }
    let mut warnings = Vec::new();
    let mut next = app.settings().clone();
    if let Some(value) = int_field(doc, "MaxConsecutiveLoginFailures").filter(|value| *value > 0) {
        next.max_login_failures = value.clamp(1, 100) as i32;
    }
    if let Some(value) = doc
        .get("TimeZone")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        next.time_zone = value.to_owned();
    }
    let mut dns = Vec::new();
    for key in ["CustomDNSList", "CustomDNSA", "CustomDNSB"] {
        let raw = doc.get(key).and_then(Value::as_str).unwrap_or("");
        dns.extend(raw.split([',', '\n', ' ', ';', '\r']).map(str::trim));
    }
    let mut seen = HashSet::new();
    let mut good = Vec::new();
    let mut bad = Vec::new();
    for value in dns {
        if value.is_empty() || value.eq_ignore_ascii_case("default") {
            continue;
        }
        let value = match value.get(..5) {
            Some(prefix) if prefix.eq_ignore_ascii_case("doh3@") => {
                format!("doh@{}", &value[5..])
            }
            _ => value.to_owned(),
        };
        if !seen.insert(value.clone()) {
            continue;
        }
        if valid_dns_server(&value) {
            good.push(value);
        } else {
            bad.push(value);
        }
    }
    if !bad.is_empty() {
        warnings.push(format!(
            "以下 DNS 服务器格式不支持，已忽略：{}",
            bad.join("、")
        ));
    }
    if !good.is_empty() {
        next.dns_servers = good;
    }
    if doc
        .get("SetGCPercent")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        if let Some(value) = int_field(doc, "GCPercent").filter(|value| *value > 0) {
            next.gc_percent = value.clamp(1, 1000) as i32;
        }
    }
    let mut imported = 1;
    if !dry_run {
        if let Err(error) = app.update_settings(next) {
            imported = 0;
            warnings.push(format!("保存失败: {}", error.0));
        }
    }
    warnings.push(
        "以下设置需在 Gately 中手动配置：管理端口、安全入口、管理员账号、两步验证".to_owned(),
    );
    if doc
        .get("EnableOpenToken")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        warnings.push("Lucky 的 OpenToken 未迁移，如需脚本调用请在设置中生成 API 令牌".to_owned());
    }
    Some(report_value("settings", "全局设置", 1, imported, &warnings))
}

/// 与 `gately_core::Settings` 的 DNS 校验保持一致：IP、IP:端口、doh@ 与 https://。
fn valid_dns_server(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() {
        return false;
    }
    if value.starts_with("https://") {
        return value.len() > "https://".len();
    }
    if let Some(host) = value.strip_prefix("doh@") {
        return !host.is_empty();
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    match value.rsplit_once(':') {
        Some((host, port)) => {
            host.parse::<std::net::IpAddr>().is_ok()
                && port.parse::<u16>().is_ok_and(|port| port > 0)
        }
        None => false,
    }
}

/// `demo` 显式传入，使演示闸门可在不改动进程级环境变量的情况下测试。
pub(crate) fn handle_with_demo(
    _handler: &AppHandler,
    app: &mut App,
    request: &Request,
    demo: bool,
) -> Response {
    if demo {
        return json_error(403, "演示模式下不可用");
    }
    if request.body.len() > MAX_UPLOAD_BODY {
        return json_error(400, "读取上传文件失败: 请求体超过 64MiB");
    }
    let boundary = match request.header("content-type").and_then(multipart_boundary) {
        Some(boundary) => boundary,
        None => return json_error(400, "读取上传文件失败: multipart boundary 无效"),
    };
    let files = match parse_upload_files(&request.body, &boundary) {
        Ok(files) => files,
        Err(error) => return json_error(400, &format!("读取上传文件失败: {error}")),
    };
    if files.len() > MAX_IMPORT_FILES {
        return json_error(400, "一次最多导入 64 个文件");
    }
    let dry_run = query_param(&request.query, "dryRun").as_deref() == Some("1");
    let mut keep_enabled = query_param(&request.query, "enable").as_deref() == Some("1");
    let via_token = request
        .identity
        .as_ref()
        .is_some_and(|identity| identity.user.starts_with("api-token:"));
    if via_token {
        keep_enabled = false;
    }

    let store = match Store::open(app.config_dir()) {
        Ok(store) => store,
        Err(error) => return json_error(500, &format!("打开配置目录失败: {}", error.0)),
    };

    let mut entries = Vec::new();
    let mut archive_warnings: HashMap<String, Vec<String>> = HashMap::new();
    let mut results: Vec<Value> = Vec::new();
    for (filename, data) in files {
        if data.len() > MAX_UPLOAD_FILE {
            results.push(json!({
                "file": filename,
                "error": "文件超过 32MiB",
                "reports": [],
            }));
            continue;
        }
        if data.starts_with(ZIP_MAGIC) || data.starts_with(EMPTY_ZIP_MAGIC) {
            match expand_archive(&filename, &data) {
                Ok((sub, warnings)) => {
                    for entry in &sub {
                        if !warnings.is_empty() {
                            archive_warnings.insert(entry.name.clone(), warnings.clone());
                        }
                    }
                    entries.extend(sub);
                    continue;
                }
                Err(error) => {
                    results.push(json!({
                        "file": filename,
                        "error": error,
                        "reports": [],
                    }));
                    continue;
                }
            }
        }
        entries.push(UploadEntry {
            name: filename,
            data,
        });
    }

    for entry in entries {
        let mut reports = Vec::new();
        if let Some(warnings) = archive_warnings.remove(&entry.name) {
            reports.push(report_value("import", "文件导入", 0, 0, &warnings));
        }
        let doc = match parse_document(&entry.data) {
            Ok(doc) => doc,
            Err(error) => {
                results.push(json!({
                    "file": entry.name,
                    "error": error,
                    "reports": reports,
                }));
                continue;
            }
        };
        let mut error = None;
        macro_rules! dispatch {
            ($call:expr) => {
                if error.is_none() {
                    if let Err(failure) = $call {
                        error = Some(failure);
                    }
                }
            };
        }
        dispatch!(dispatch_portforward(
            &doc,
            keep_enabled,
            dry_run,
            &store,
            &mut reports
        ));
        dispatch!(dispatch_webdav(
            &doc,
            keep_enabled,
            dry_run,
            &store,
            &mut reports
        ));
        dispatch!(dispatch_ftp(
            &doc,
            keep_enabled,
            dry_run,
            &store,
            &mut reports
        ));
        dispatch!(dispatch_webservice(
            &doc,
            keep_enabled,
            dry_run,
            &store,
            &mut reports
        ));
        if error.is_none() {
            if let Some(report) = import_global_settings(app, &doc, via_token, dry_run) {
                reports.push(report);
            }
        }
        let mut result = json!({
            "file": entry.name,
            "reports": reports,
        });
        if let Some(error) = error {
            result["error"] = json!(error);
        }
        results.push(result);
    }
    json_response(json!(results))
}

pub(crate) fn handle(handler: &AppHandler, app: &mut App, request: &Request) -> Response {
    handle_with_demo(handler, app, request, demo_enabled())
}
