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
use aes::Aes256;
use aes_gcm::aead::{Aead, Nonce};
use aes_gcm::{Aes256Gcm, KeyInit};
use cbc::Decryptor;
use cipher::generic_array::GenericArray;
use cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
use flate2::read::GzDecoder;
use gately_config::Store;
use gately_module::Request;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::io::Read;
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

/// Lucky 2.x 的 `.lkcf`：1 字节版本 + 32 字节 AES 密钥 + 16 字节 IV + CBC 密文。
const LKCF_V1: u8 = 0x01;
const LKCF_V1_KEY_LEN: usize = 32;
const LKCF_V1_IV_LEN: usize = 16;
const LKCF_V1_HEADER_LEN: usize = 1 + LKCF_V1_KEY_LEN + LKCF_V1_IV_LEN;
const LKCF_BLOCK: usize = 16;
/// 解压后的明文上限，防止压缩炸弹（与 Go `maxPlainSize` 一致）。
const LKCF_MAX_PLAIN: usize = 64 << 20;
/// Lucky 3.x 的 `.lkcf`：24 字节头 + 密钥/nonce/GCM 载荷。
const LKCF_V2_MAGIC: &[u8] = b"LKCF";
const LKCF_V2_VERSION: u8 = 0x02;
const LKCF_V2_HEADER_LEN: usize = 24;
const LKCF_V2_KEY_LEN: usize = 32;
const LKCF_V2_NONCE_LEN: usize = 12;
const LKCF_V2_TAG_LEN: usize = 16;
const LKCF_V2_MIN_LEN: usize =
    LKCF_V2_HEADER_LEN + LKCF_V2_KEY_LEN + LKCF_V2_NONCE_LEN + LKCF_V2_TAG_LEN;
const LKCF_V2_FLAG_ZSTD: u8 = 0x01;

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |index| index + 1);
    &bytes[start..end]
}

fn pkcs7_unpad(mut data: &[u8]) -> Result<&[u8], String> {
    if data.is_empty() {
        return Err("明文为空".to_owned());
    }
    let n = *data.last().unwrap() as usize;
    if n == 0 || n > LKCF_BLOCK || n > data.len() {
        return Err("PKCS#7 填充无效".to_owned());
    }
    if data[data.len() - n..]
        .iter()
        .any(|byte| *byte as usize != n)
    {
        return Err("PKCS#7 填充无效".to_owned());
    }
    data = &data[..data.len() - n];
    Ok(data)
}

/// CRC16-CCITT（多项式 0x1021，初值 0），用于 Lucky V2 头校验。
fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &byte in data {
        crc ^= (byte as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn decrypt_lucky_v1(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < LKCF_V1_HEADER_LEN + LKCF_BLOCK {
        return Err("文件太短，不是有效的 lkcf".to_owned());
    }
    if data[0] != LKCF_V1 {
        return Err(format!("不支持的 lkcf 版本 {}", data[0]));
    }
    let key = &data[1..1 + LKCF_V1_KEY_LEN];
    let iv = &data[1 + LKCF_V1_KEY_LEN..LKCF_V1_HEADER_LEN];
    let sealed = &data[LKCF_V1_HEADER_LEN..];
    if !sealed.len().is_multiple_of(LKCF_BLOCK) {
        return Err("密文长度不是分组大小的整数倍".to_owned());
    }
    let cipher =
        Decryptor::<Aes256>::new(GenericArray::from_slice(key), GenericArray::from_slice(iv));
    let mut plain = sealed.to_vec();
    cipher
        .decrypt_padded_mut::<NoPadding>(&mut plain)
        .map_err(|error| error.to_string())?;
    let plain = pkcs7_unpad(&plain)?;
    let plain = if plain.len() >= 2 && plain[0] == 0x1f && plain[1] == 0x8b {
        let mut out = Vec::new();
        GzDecoder::new(plain)
            .take(LKCF_MAX_PLAIN as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|error| error.to_string())?;
        if out.len() > LKCF_MAX_PLAIN {
            return Err("解压结果过大".to_owned());
        }
        out
    } else {
        plain.to_vec()
    };
    if serde_json::from_slice::<Value>(&plain).is_err() {
        return Err("解密结果不是 JSON，文件可能已损坏".to_owned());
    }
    Ok(plain)
}

fn decrypt_lucky_v2(data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < LKCF_V2_MIN_LEN {
        return Err("文件太短，不是有效的 lkcf".to_owned());
    }
    let head_crc = u16::from_be_bytes([data[16], data[17]]);
    if crc16_ccitt(&data[..16]) != head_crc {
        return Err("lkcf 头部校验失败，文件可能已损坏".to_owned());
    }
    if data[4] != LKCF_V2_VERSION {
        return Err(format!("不支持的 lkcf 版本 {}", data[4]));
    }
    let payload_len = u32::from_be_bytes(data[8..12].try_into().unwrap()) as usize;
    let min_payload = LKCF_V2_KEY_LEN + LKCF_V2_NONCE_LEN + LKCF_V2_TAG_LEN;
    if payload_len < min_payload || payload_len > data.len() - LKCF_V2_HEADER_LEN {
        return Err("lkcf 载荷长度无效".to_owned());
    }
    let payload = &data[LKCF_V2_HEADER_LEN..LKCF_V2_HEADER_LEN + payload_len];
    let payload_crc = u32::from_be_bytes(data[18..22].try_into().unwrap());
    if super::crc32(payload) != payload_crc {
        return Err("lkcf 载荷校验失败，文件可能已损坏".to_owned());
    }
    let key = &payload[..LKCF_V2_KEY_LEN];
    let nonce = &payload[LKCF_V2_KEY_LEN..LKCF_V2_KEY_LEN + LKCF_V2_NONCE_LEN];
    let sealed = &payload[LKCF_V2_KEY_LEN + LKCF_V2_NONCE_LEN..];
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|error| error.to_string())?;
    let mut plain = cipher
        .decrypt(Nonce::<Aes256Gcm>::from_slice(nonce), sealed)
        .map_err(|error| format!("lkcf 解密失败: {error}"))?;
    if data[6] & LKCF_V2_FLAG_ZSTD != 0 {
        // 纯 Rust 解码器：zstd crate 依赖 C 编译器，目标环境不一定具备。
        let decoder = ruzstd::decoding::StreamingDecoder::new(std::io::Cursor::new(plain))
            .map_err(|error| format!("lkcf 解压失败: {error}"))?;
        let mut out = Vec::new();
        decoder
            .take(LKCF_MAX_PLAIN as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|error| format!("lkcf 解压失败: {error}"))?;
        if out.len() > LKCF_MAX_PLAIN {
            return Err("解压结果过大".to_owned());
        }
        plain = out;
    }
    let plain = trim_ascii(&plain).to_vec();
    if serde_json::from_slice::<Value>(&plain).is_err() {
        return Err("解密结果不是 JSON，文件可能已损坏".to_owned());
    }
    Ok(plain)
}

/// 解密 Lucky 配置：明文 JSON 原样返回，V1/V2 加密内容按各自格式解密。
fn decrypt_lucky_document(data: &[u8]) -> Result<Vec<u8>, String> {
    let trimmed = trim_ascii(data);
    if trimmed.first() == Some(&b'{') {
        return Ok(trimmed.to_vec());
    }
    if data.starts_with(LKCF_V2_MAGIC) {
        decrypt_lucky_v2(data)
    } else {
        decrypt_lucky_v1(data)
    }
}

fn parse_document(data: &[u8]) -> Result<Value, String> {
    let plain = decrypt_lucky_document(data)?;
    serde_json::from_slice(&plain).map_err(|error| format!("解析 Lucky 配置失败: {error}"))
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

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::Payload;
    use cbc::Encryptor;
    use cipher::BlockEncryptMut;
    use std::io::Write;

    const PLAIN: &[u8] = br#"{"WOLDeviceList":[{"DeviceName":"pc"}]}"#;

    fn gzip(data: &[u8]) -> Vec<u8> {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    fn encrypt_v1(plain: &[u8], compressed: bool) -> Vec<u8> {
        let body = if compressed {
            gzip(plain)
        } else {
            plain.to_vec()
        };
        let key = [0x11u8; LKCF_V1_KEY_LEN];
        let iv = [0x22u8; LKCF_V1_IV_LEN];
        let padding = LKCF_BLOCK - body.len() % LKCF_BLOCK;
        let mut padded = body;
        padded.resize(padded.len() + padding, padding as u8);
        let cipher = Encryptor::<Aes256>::new(
            GenericArray::from_slice(&key),
            GenericArray::from_slice(&iv),
        );
        let padded_len = padded.len();
        let sealed = cipher
            .encrypt_padded_mut::<NoPadding>(&mut padded, padded_len)
            .unwrap()
            .to_vec();
        let mut out = vec![LKCF_V1];
        out.extend_from_slice(&key);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&sealed);
        out
    }

    fn encrypt_v2(plain: &[u8], compressed: bool) -> Vec<u8> {
        let body = if compressed {
            ruzstd::encoding::compress_to_vec(plain, ruzstd::encoding::CompressionLevel::Fastest)
        } else {
            plain.to_vec()
        };
        let key = [0x33u8; LKCF_V2_KEY_LEN];
        let nonce = [0x44u8; LKCF_V2_NONCE_LEN];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let sealed = cipher
            .encrypt(
                Nonce::<Aes256Gcm>::from_slice(&nonce),
                Payload {
                    msg: &body,
                    aad: &[],
                },
            )
            .unwrap();
        let mut payload = key.to_vec();
        payload.extend_from_slice(&nonce);
        payload.extend_from_slice(&sealed);
        let mut head = vec![0u8; LKCF_V2_HEADER_LEN];
        head[..4].copy_from_slice(LKCF_V2_MAGIC);
        head[4] = LKCF_V2_VERSION;
        head[5] = 1;
        head[6] = if compressed { LKCF_V2_FLAG_ZSTD } else { 0 };
        head[8..12].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        head[12..16].copy_from_slice(&(plain.len() as u32).to_be_bytes());
        let head_crc = crc16_ccitt(&head[..16]);
        head[16..18].copy_from_slice(&head_crc.to_be_bytes());
        let payload_crc = crate::crc32(&payload);
        head[18..22].copy_from_slice(&payload_crc.to_be_bytes());
        let mut out = head;
        out.extend_from_slice(&payload);
        // 模拟 Lucky 附加的 RSA 签名尾部，解密时应忽略。
        out.resize(out.len() + 256, 0xab);
        out
    }

    #[test]
    fn lucky_v1_decrypts_cbc_and_gzip_payloads() {
        for compressed in [false, true] {
            let doc = parse_document(&encrypt_v1(PLAIN, compressed)).unwrap();
            assert_eq!(doc["WOLDeviceList"][0]["DeviceName"], "pc");
        }
        assert_eq!(
            parse_document(&encrypt_v1(PLAIN, false)).unwrap(),
            serde_json::from_slice::<Value>(PLAIN).unwrap()
        );
    }

    #[test]
    fn lucky_v2_decrypts_gcm_and_zstd_payloads() {
        for compressed in [false, true] {
            let doc = parse_document(&encrypt_v2(PLAIN, compressed)).unwrap();
            assert_eq!(doc["WOLDeviceList"][0]["DeviceName"], "pc");
        }
    }

    #[test]
    fn lucky_decrypt_rejects_garbage_and_tampering() {
        assert_eq!(
            decrypt_lucky_document(&[1, 2, 3]).unwrap_err(),
            "文件太短，不是有效的 lkcf"
        );
        let mut bad_v1 = encrypt_v1(PLAIN, false);
        bad_v1[0] = 2;
        assert_eq!(
            decrypt_lucky_document(&bad_v1).unwrap_err(),
            "不支持的 lkcf 版本 2"
        );
        let mut bad_v1 = encrypt_v1(PLAIN, false);
        bad_v1[5] ^= 0xff;
        assert!(decrypt_lucky_document(&bad_v1).is_err());

        let mut bad_head = encrypt_v2(PLAIN, false);
        bad_head[6] ^= 1;
        assert_eq!(
            decrypt_lucky_document(&bad_head).unwrap_err(),
            "lkcf 头部校验失败，文件可能已损坏"
        );
        let mut bad_payload = encrypt_v2(PLAIN, false);
        bad_payload[LKCF_V2_HEADER_LEN + 40] ^= 1;
        assert_eq!(
            decrypt_lucky_document(&bad_payload).unwrap_err(),
            "lkcf 载荷校验失败，文件可能已损坏"
        );
        let mut bad_version = encrypt_v2(PLAIN, false);
        bad_version[4] = 3;
        let head_crc = crc16_ccitt(&bad_version[..16]);
        bad_version[16..18].copy_from_slice(&head_crc.to_be_bytes());
        assert_eq!(
            decrypt_lucky_document(&bad_version).unwrap_err(),
            "不支持的 lkcf 版本 3"
        );
        assert_eq!(
            decrypt_lucky_document(&encrypt_v2(PLAIN, false)[..30]).unwrap_err(),
            "文件太短，不是有效的 lkcf"
        );
    }

    #[test]
    fn parse_document_accepts_plain_json_and_decrypted_lucky() {
        let doc = parse_document(b"  {\"a\":1}\n").unwrap();
        assert_eq!(doc["a"], 1);
        let doc = parse_document(&encrypt_v1(PLAIN, false)).unwrap();
        assert_eq!(doc["WOLDeviceList"][0]["DeviceName"], "pc");
        let doc = parse_document(&encrypt_v2(PLAIN, true)).unwrap();
        assert_eq!(doc["WOLDeviceList"][0]["DeviceName"], "pc");
    }
}
