//! 备份执行状态机。压缩/上传用可声明的占位内容表示，接口与结果结构与 Go 一致；
//! 真实写入通过 `StorageBridge` / `MailSender` 端口交给上层接线。

use crate::config::{
    backup_name, format_time, is_backup_name, pick, BackupResult, BackupStatus, LocalFile,
    Settings, Target, KIND_MAIL, LOCAL_DIR_NAME, MAX_MAIL_BYTES,
};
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

/// 占位归档：记录配置目录文件清单。真实 tar/zip 压缩由上层打包器替换。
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
    let data = build_placeholder(config_dir, now);
    let name = backup_name(label, now, encrypted);
    let mut results = Vec::new();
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
    fn mail_requires_encryption_and_port() {
        let dir = std::env::temp_dir().join(format!("gately-backup-mail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = Target {
            name: "mail".into(),
            enable: true,
            kind: KIND_MAIL.into(),
            channel: "smtp1".into(),
            ..Target::default()
        };
        struct Sender;
        impl MailSender for Sender {
            fn send(&self, _: &str, _: &str, _: &str, _: &str, _: &[u8]) -> Result<(), String> {
                Ok(())
            }
        }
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
            Some(&Sender),
            UNIX_EPOCH,
        );
        assert!(!status.results[0].ok);
        let mut encrypted = plain.clone();
        encrypted.password = "secret".into();
        let status = run_backup(
            &dir,
            &encrypted,
            &[target],
            "",
            None,
            Some(&Sender),
            UNIX_EPOCH,
        );
        assert!(status.results[0].ok);
        let _ = fs::remove_dir_all(&dir);
    }
}
