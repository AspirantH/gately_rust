//! 备份执行状态机。压缩/上传用可声明的占位内容表示，接口与结果结构与 Go 一致；
//! 真实写入通过 `StorageBridge` / `MailSender` 端口交给上层接线。

use crate::config::{
    backup_name, format_time, is_backup_name, pick, BackupResult, BackupStatus, LocalFile,
    Settings, Target, KIND_MAIL, LOCAL_DIR_NAME, MAX_MAIL_BYTES,
};
use gately_config::valid_name;
use serde_json::Value;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// 存储挂载写入端口；与 Go `backup.Storage` 接口同形。
pub trait StorageBridge: Send + Sync {
    fn put_file(&self, mount: &str, dir: &str, name: &str, data: &[u8]) -> Result<(), String>;
    fn list_names(&self, mount: &str, dir: &str) -> Result<Vec<String>, String>;
    fn remove_file(&self, mount: &str, path: &str) -> Result<(), String>;
}

/// 通知中心邮件发送端口；未接线时邮件目的地直接失败。
pub trait MailSender: Send + Sync {
    fn send(
        &self,
        channel: &str,
        subject: &str,
        text: &str,
        name: &str,
        data: &[u8],
    ) -> Result<(), String>;
}

pub fn local_dir(config_dir: &Path) -> PathBuf {
    config_dir.join(LOCAL_DIR_NAME)
}

/// 兼容旧调用的占位清单；真实归档见 [`build_archive`]。
#[deprecated(note = "真实归档见 build_archive")]
pub fn build_placeholder(config_dir: &Path, now: SystemTime) -> Vec<u8> {
    let mut lines = vec![
        "GATELY-CONFIG-BACKUP-PLACEHOLDER".to_owned(),
        format_time(now),
    ];
    if let Ok(entries) = fs::read_dir(config_dir) {
        let mut names: Vec<String> = entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        lines.extend(names);
    }
    lines.join("\n").into_bytes()
}

/// 收集配置目录顶层可被恢复的 JSON 配置，按文件名排序保证输出稳定。
/// 目录项（含 `backups/`）不会被当作文件收集；其余不合格文件汇总为一条提示。
fn collect_config_files(
    config_dir: &Path,
    warnings: &mut Vec<String>,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    let entries = fs::read_dir(config_dir).map_err(|error| format!("读取配置目录失败: {error}"))?;
    let mut files = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                skipped.push(format!("<无法读取的目录项: {error}>"));
                continue;
            }
        };
        let kind = match entry.file_type() {
            Ok(kind) => kind,
            Err(error) => {
                skipped.push(format!("<无法识别的目录项: {error}>"));
                continue;
            }
        };
        if !kind.is_file() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            skipped.push("<非 UTF-8 文件名>".into());
            continue;
        };
        let path = entry.path();
        let stem = path.file_stem().and_then(OsStr::to_str);
        if path.extension() != Some(OsStr::new("json")) || !stem.is_some_and(valid_name) {
            skipped.push(name);
            continue;
        }
        let data = fs::read(&path).map_err(|error| format!("读取 {name} 失败: {error}"))?;
        match serde_json::from_slice::<Value>(&data) {
            Ok(value) if value.is_object() => files.push((name, data)),
            _ => skipped.push(name),
        }
    }
    if !skipped.is_empty() {
        let mut shown: Vec<String> = skipped.iter().take(8).cloned().collect();
        if skipped.len() > shown.len() {
            shown.push("...".into());
        }
        warnings.push(format!(
            "备份打包时跳过 {} 个非配置条目: {}",
            skipped.len(),
            shown.join(", ")
        ));
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(files)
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

/// 纯 std 手写 store-mode（method 0）ZIP：恢复侧支持 store 且校验 CRC32，
/// 因此无须引入 flate2/zip 依赖。时间戳固定为 DOS 零点以保证相同内容输出稳定。
fn zip_store(files: &[(String, Vec<u8>)], _now: SystemTime) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    let count = u16::try_from(files.len()).map_err(|_| "备份文件数量超过 ZIP 上限".to_owned())?;
    for (name, data) in files {
        let name_bytes = name.as_bytes();
        if name_bytes.is_empty() || name_bytes.len() > u16::MAX as usize {
            return Err("ZIP 文件名无效".into());
        }
        let size = u32::try_from(data.len()).map_err(|_| "备份文件过大".to_owned())?;
        let crc = crc32(data);
        let offset = u32::try_from(out.len()).map_err(|_| "ZIP 文件过大".to_owned())?;

        push_u32(&mut out, 0x0403_4b50);
        push_u16(&mut out, 20);
        push_u16(&mut out, 0);
        push_u16(&mut out, 0); // store
        push_u16(&mut out, 0); // DOS time
        push_u16(&mut out, 0); // DOS date
        push_u32(&mut out, crc);
        push_u32(&mut out, size);
        push_u32(&mut out, size);
        push_u16(&mut out, name_bytes.len() as u16);
        push_u16(&mut out, 0);
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        push_u32(&mut central, 0x0201_4b50);
        push_u16(&mut central, 20);
        push_u16(&mut central, 20);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u16(&mut central, 0);
        push_u32(&mut central, crc);
        push_u32(&mut central, size);
        push_u32(&mut central, size);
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
    push_u16(&mut out, count);
    push_u16(&mut out, count);
    push_u32(
        &mut out,
        u32::try_from(central.len()).map_err(|_| "ZIP 文件过大".to_owned())?,
    );
    push_u32(&mut out, central_offset);
    push_u16(&mut out, 0);
    Ok(out)
}

fn build_archive_with_warnings(
    config_dir: &Path,
    now: SystemTime,
    warnings: &mut Vec<String>,
) -> Result<Vec<u8>, String> {
    let files = collect_config_files(config_dir, warnings)?;
    zip_store(&files, now)
}

/// 生成可被 `/api/system/restore` 恢复的真实 ZIP 归档。
/// 仅收集顶层合法 JSON 对象配置；空目录返回只有 EOCD 的合法空 ZIP。
pub fn build_archive(config_dir: &Path, now: SystemTime) -> Result<Vec<u8>, String> {
    let mut warnings = Vec::new();
    build_archive_with_warnings(config_dir, now, &mut warnings)
}

/// 简化的下次执行时间：仅覆盖描述符与 `m h * * *`，其余情况留空由上层 cron 决定。
pub fn next_run(schedule: &str, now: SystemTime) -> Option<String> {
    let schedule = schedule.trim();
    let seconds = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let delta = match schedule {
        "@hourly" => 3600,
        "@daily" | "@midnight" => 86_400,
        "@weekly" => 7 * 86_400,
        "@monthly" => 30 * 86_400,
        "@yearly" | "@annually" => 365 * 86_400,
        other if other.starts_with("@every ") => 3600,
        other => {
            let fields: Vec<&str> = other.split_whitespace().collect();
            if fields.len() != 5 || fields[0] == "*" || fields[1] == "*" {
                return None;
            }
            let minute: u64 = fields[0].parse().ok()?;
            let hour: u64 = fields[1].parse().ok()?;
            let current_minute = seconds / 60;
            let today_minutes = hour * 60 + minute;
            let today = current_minute / 1440 * 1440 + today_minutes;
            let candidate = if today > current_minute {
                today
            } else {
                today + 1440
            };
            return Some(format_time(
                UNIX_EPOCH + Duration::from_secs(candidate * 60),
            ));
        }
    };
    Some(format_time(
        UNIX_EPOCH + Duration::from_secs(seconds + delta),
    ))
}

fn write_local(config_dir: &Path, name: &str, data: &[u8], keep: usize) -> BackupResult {
    let mut result = BackupResult {
        target: format!("本地目录 ({LOCAL_DIR_NAME})"),
        file: name.to_owned(),
        ..BackupResult::default()
    };
    let dir = local_dir(config_dir);
    if let Err(error) = fs::create_dir_all(&dir) {
        result.error = error.to_string();
        return result;
    }
    let path = dir.join(name);
    if let Err(error) = fs::write(&path, data) {
        result.error = error.to_string();
        return result;
    }
    result.ok = true;
    let names: Vec<String> = fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| is_backup_name(name))
                .collect()
        })
        .unwrap_or_default();
    for old in pick(&names, keep) {
        if fs::remove_file(dir.join(old)).is_ok() {
            result.pruned += 1;
        }
    }
    result
}

fn write_target(
    target: &Target,
    storage: Option<&dyn StorageBridge>,
    name: &str,
    data: &[u8],
    keep: usize,
) -> BackupResult {
    let mut result = BackupResult {
        target: target.name.clone(),
        file: name.to_owned(),
        ..BackupResult::default()
    };
    let Some(storage) = storage else {
        result.error = "存储挂载不可用".into();
        return result;
    };
    if let Err(error) = storage.put_file(&target.mount, &target.dir, name, data) {
        result.error = error;
        return result;
    }
    result.ok = true;
    let Ok(names) = storage.list_names(&target.mount, &target.dir) else {
        return result;
    };
    for old in pick(&names, keep) {
        if storage
            .remove_file(&target.mount, &format!("{}/{}", target.dir, old))
            .is_ok()
        {
            result.pruned += 1;
        }
    }
    result
}

fn write_mail(
    target: &Target,
    sender: Option<&dyn MailSender>,
    label: &str,
    name: &str,
    data: &[u8],
    encrypted: bool,
) -> BackupResult {
    let mut result = BackupResult {
        target: target.name.clone(),
        file: name.to_owned(),
        ..BackupResult::default()
    };
    let Some(sender) = sender else {
        result.error = "通知中心未提供邮件发送能力".into();
        return result;
    };
    if !encrypted {
        result.error = "发送邮件前必须先设置备份加密口令，未加密的备份不会通过邮件发送".into();
        return result;
    }
    if data.len() > MAX_MAIL_BYTES {
        result.error = format!(
            "备份文件 {:.1} MB 超过邮件附件上限 {} MB",
            data.len() as f64 / (1 << 20) as f64,
            MAX_MAIL_BYTES >> 20
        );
        return result;
    }
    let subject = if label.is_empty() {
        format!("Gately configuration backup {name}")
    } else {
        format!("Gately configuration backup [{label}] {name}")
    };
    let text = format!(
        "Gately configuration backup (encrypted)\nServer: {label}\nFile: {name}\nTo restore, import it in Settings > Backup and enter the backup password."
    );
    match sender.send(&target.channel, &subject, &text, name, data) {
        Ok(()) => result.ok = true,
        Err(error) => result.error = error,
    }
    result
}

/// 执行一次备份，返回本次结果；调用方负责写入 running/lastRun/manual/nextRun。
pub fn run_backup(
    config_dir: &Path,
    settings: &Settings,
    targets: &[Target],
    label: &str,
    storage: Option<&dyn StorageBridge>,
    mail: Option<&dyn MailSender>,
    now: SystemTime,
) -> BackupStatus {
    let encrypted = !settings.password.is_empty();
    let mut warnings = Vec::new();
    let data = match build_archive_with_warnings(config_dir, now, &mut warnings) {
        Ok(data) => data,
        Err(error) => {
            return BackupStatus {
                results: vec![BackupResult {
                    target: "打包".into(),
                    error,
                    ..BackupResult::default()
                }],
                ..BackupStatus::default()
            }
        }
    };
    let name = backup_name(label, now, encrypted);
    let mut results: Vec<BackupResult> = warnings
        .into_iter()
        .map(|warning| BackupResult {
            target: "打包".into(),
            warning,
            ..BackupResult::default()
        })
        .collect();
    if encrypted {
        // scrypt/AES-GCM 未在本 crate vendored，恢复侧也不解密：生成未加密归档，
        // 但绝不把明文配置交给邮件目的地；文件名后缀仍按口令状态保持 .zip.enc。
        results.push(BackupResult {
            target: "加密降级".into(),
            warning: "Rust 暂不支持备份加密，已生成未加密归档，未通过邮件发送".into(),
            ..BackupResult::default()
        });
    }
    if settings.local_enable {
        results.push(write_local(
            config_dir,
            &name,
            &data,
            settings.keep.max(0) as usize,
        ));
    }
    for target in targets.iter().filter(|target| target.enable) {
        if target.kind == KIND_MAIL {
            if encrypted {
                continue;
            }
            results.push(write_mail(target, mail, label, &name, &data, encrypted));
        } else {
            results.push(write_target(
                target,
                storage,
                &name,
                &data,
                settings.keep.max(0) as usize,
            ));
        }
    }
    if results.is_empty() {
        results.push(BackupResult {
            target: "无目的地".into(),
            error: "未启用本地备份，也没有启用的远程目的地".into(),
            ..BackupResult::default()
        });
    }
    BackupStatus {
        results,
        ..BackupStatus::default()
    }
}

pub fn local_files(config_dir: &Path) -> Vec<LocalFile> {
    let mut files = Vec::new();
    let entries = match fs::read_dir(local_dir(config_dir)) {
        Ok(entries) => entries,
        Err(_) => return files,
    };
    for entry in entries.filter_map(|entry| entry.ok()) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_backup_name(&name) {
            continue;
        }
        if let Ok(metadata) = entry.metadata() {
            let modified = metadata.modified().unwrap_or(UNIX_EPOCH);
            files.push(LocalFile {
                name,
                size: metadata.len(),
                mod_time: format_time(modified),
            });
        }
    }
    files.sort_by(|a, b| b.name.cmp(&a.name));
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn zip_names(data: &[u8]) -> Vec<String> {
        let eocd = data.len() - 22;
        assert_eq!(&data[eocd..eocd + 4], &0x0605_4b50u32.to_le_bytes());
        let total = u16::from_le_bytes([data[eocd + 10], data[eocd + 11]]) as usize;
        let mut cursor =
            u32::from_le_bytes(data[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        let mut names = Vec::new();
        for _ in 0..total {
            assert_eq!(&data[cursor..cursor + 4], &0x0201_4b50u32.to_le_bytes());
            let name_len = u16::from_le_bytes([data[cursor + 28], data[cursor + 29]]) as usize;
            let extra_len = u16::from_le_bytes([data[cursor + 30], data[cursor + 31]]) as usize;
            let comment_len = u16::from_le_bytes([data[cursor + 32], data[cursor + 33]]) as usize;
            let start = cursor + 46;
            names.push(String::from_utf8(data[start..start + name_len].to_vec()).unwrap());
            cursor = start + name_len + extra_len + comment_len;
        }
        names
    }

    #[test]
    fn build_archive_collects_only_valid_json_objects() {
        let dir =
            std::env::temp_dir().join(format!("gately-backup-archive-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("backups")).unwrap();
        fs::write(dir.join("account.json"), br#"{"user":"admin"}"#).unwrap();
        fs::write(dir.join("gately.json"), br#"{"listen":":80"}"#).unwrap();
        fs::write(dir.join("list.json"), br#"["not","an","object"]"#).unwrap();
        fs::write(dir.join("notes.txt"), b"ignore me").unwrap();
        fs::write(dir.join("backups").join("old.json"), br#"{"old":true}"#).unwrap();

        let bytes = build_archive(&dir, UNIX_EPOCH).unwrap();
        assert!(bytes.starts_with(b"PK\x03\x04"));
        let names = zip_names(&bytes);
        assert_eq!(names, vec!["account.json", "gately.json"]);
        for name in &names {
            assert!(name.ends_with(".json"));
            assert!(valid_name(name.trim_end_matches(".json")));
        }
        assert!(!names
            .iter()
            .any(|name| name.contains('/') || name.contains('\\')));
        let mut warnings = Vec::new();
        let _ = build_archive_with_warnings(&dir, UNIX_EPOCH, &mut warnings).unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("list.json"));
        assert!(warnings[0].contains("notes.txt"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_archive_empty_dir_is_valid_empty_zip() {
        let dir = std::env::temp_dir().join(format!("gately-backup-empty-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bytes = build_archive(&dir, UNIX_EPOCH).unwrap();
        assert_eq!(bytes.len(), 22);
        assert!(zip_names(&bytes).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_backup_reports_pack_failure_and_writes_nothing() {
        let base =
            std::env::temp_dir().join(format!("gately-backup-failure-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let config_file = base.join("not-a-directory");
        fs::write(&config_file, b"{}").unwrap();
        let settings = Settings {
            local_enable: true,
            ..Settings::default()
        };
        let status = run_backup(&config_file, &settings, &[], "", None, None, UNIX_EPOCH);
        assert_eq!(status.results.len(), 1);
        assert_eq!(status.results[0].target, "打包");
        assert!(!status.results[0].ok);
        assert!(!status.results[0].error.is_empty());
        assert!(!local_dir(&config_file).exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn local_write_prunes_and_lists() {
        let dir = std::env::temp_dir().join(format!("gately-backup-rt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let settings = Settings {
            local_enable: true,
            keep: 2,
            ..Settings::default()
        };
        for index in 0..3 {
            let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000 + index * 3600);
            let status = run_backup(&dir, &settings, &[], "", None, None, now);
            assert!(status.results[0].ok);
        }
        assert_eq!(local_files(&dir).len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mail_requires_encryption_and_is_skipped_when_password_set() {
        let dir = std::env::temp_dir().join(format!("gately-backup-mail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("account.json"), br#"{"user":"admin"}"#).unwrap();
        let target = Target {
            name: "mail".into(),
            enable: true,
            kind: KIND_MAIL.into(),
            channel: "smtp1".into(),
            ..Target::default()
        };
        struct Sender(AtomicUsize);
        impl MailSender for Sender {
            fn send(&self, _: &str, _: &str, _: &str, _: &str, _: &[u8]) -> Result<(), String> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }
        let sender = Sender(AtomicUsize::new(0));
        let plain = Settings {
            local_enable: false,
            ..Settings::default()
        };
        let status = run_backup(
            &dir,
            &plain,
            std::slice::from_ref(&target),
            "",
            None,
            Some(&sender),
            UNIX_EPOCH,
        );
        assert!(!status.results[0].ok);
        assert_eq!(sender.0.load(Ordering::SeqCst), 0);

        let mut encrypted = plain;
        encrypted.local_enable = true;
        encrypted.password = "secret".into();
        let status = run_backup(
            &dir,
            &encrypted,
            &[target],
            "",
            None,
            Some(&sender),
            UNIX_EPOCH,
        );
        assert_eq!(sender.0.load(Ordering::SeqCst), 0, "明文配置不得发送邮件");
        assert!(status.results.iter().any(|result| {
            result.warning == "Rust 暂不支持备份加密，已生成未加密归档，未通过邮件发送"
        }));
        let local = status
            .results
            .iter()
            .find(|result| result.file.ends_with(".zip.enc"))
            .expect("应保留 .zip.enc 文件名");
        assert!(local.ok);
        let bytes = fs::read(local_dir(&dir).join(&local.file)).unwrap();
        assert!(bytes.starts_with(b"PK\x03\x04"));
        assert!(!bytes.starts_with(b"GATELYBK1"));
        let _ = fs::remove_dir_all(&dir);
    }
}
