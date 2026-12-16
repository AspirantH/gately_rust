//! 配置备份的 DTO、默认值与校验，对应 Go `internal/modules/backup` 的 Settings / Target。

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SECRET_MASK: &str = "********";
pub const DEFAULT_SCHEDULE: &str = "0 3 * * *";
pub const DEFAULT_KEEP: i32 = 7;
pub const MAX_KEEP: i32 = 365;
pub const LOCAL_DIR_NAME: &str = "backups";
pub const KIND_MOUNT: &str = "mount";
pub const KIND_MAIL: &str = "mail";
pub const MAX_MAIL_BYTES: usize = 15 << 20;
const NAME_PREFIX: &str = "gately-";
const NAME_SUFFIX: &str = ".zip";
const NAME_ENCRYPTED_SUFFIX: &str = ".zip.enc";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub enable: bool,
    pub schedule: String,
    pub keep: i32,
    pub password: String,
    pub local_enable: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            schedule: DEFAULT_SCHEDULE.into(),
            keep: DEFAULT_KEEP,
            password: String::new(),
            local_enable: true,
        }
    }
}

impl Settings {
    pub fn validate_mut(&mut self) -> Result<(), String> {
        self.schedule = self.schedule.trim().to_owned();
        if self.schedule.is_empty() {
            self.schedule = DEFAULT_SCHEDULE.into();
        }
        validate_schedule(&self.schedule)?;
        if self.keep == 0 {
            self.keep = DEFAULT_KEEP;
        }
        if !(1..=MAX_KEEP).contains(&self.keep) {
            return Err(format!("保留数量需在 1 到 {MAX_KEEP} 之间"));
        }
        Ok(())
    }

    pub fn masked(&self) -> SettingsView {
        SettingsView {
            settings: self.clone(),
            password: mask(&self.password),
            has_password: !self.password.is_empty(),
            effective_name: String::new(),
        }
    }

    pub fn merge_secret(&mut self, old: &Self) {
        keep_secret(&old.password, &mut self.password);
    }
}

/// 列表视图：口令只以掩码出现，并附带是否已设置与服务器标识。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    #[serde(flatten)]
    pub settings: Settings,
    pub password: String,
    pub has_password: bool,
    pub effective_name: String,
}

/// 校验 5 段 cron 或 `@daily` 一类描述符；详细的执行调度由上层cron模块负责。
pub fn validate_schedule(schedule: &str) -> Result<(), String> {
    let schedule = schedule.trim();
    if let Some(rest) = schedule.strip_prefix('@') {
        if matches!(
            rest,
            "yearly" | "annually" | "monthly" | "weekly" | "daily" | "midnight" | "hourly"
        ) || rest
            .strip_prefix("every ")
            .is_some_and(|duration| !duration.is_empty())
        {
            return Ok(());
        }
        return Err("计划表达式无效".into());
    }
    let fields: Vec<&str> = schedule.split_whitespace().collect();
    if fields.len() != 5 {
        return Err("计划表达式无效".into());
    }
    for field in fields {
        if field.is_empty()
            || !field
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, '*' | '/' | ',' | '-'))
        {
            return Err("计划表达式无效".into());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Target {
    pub key: String,
    pub name: String,
    pub enable: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub kind: String,
    pub mount: String,
    pub dir: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub channel: String,
}

impl Target {
    pub fn validate_mut(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err("名称不能为空".into());
        }
        match self.kind.as_str() {
            "" | KIND_MOUNT => {
                self.kind = KIND_MOUNT.into();
                if self.mount.trim().is_empty() {
                    return Err("请选择存储挂载点".into());
                }
                self.mount = self.mount.trim().to_owned();
                self.dir = self.dir.trim().trim_matches('/').to_owned();
                self.channel.clear();
            }
            KIND_MAIL => {
                if self.channel.trim().is_empty() {
                    return Err("请选择邮件渠道".into());
                }
                self.channel = self.channel.trim().to_owned();
                self.mount.clear();
                self.dir.clear();
            }
            other => return Err(format!("目的地类型无效: {other}")),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileConfig {
    pub settings: Settings,
    pub targets: Vec<Target>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupResult {
    pub target: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub file: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// 不影响本次备份结果的提示（例如 Rust 暂不支持加密时的降级说明）。
    #[serde(skip_serializing_if = "String::is_empty")]
    pub warning: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub pruned: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupStatus {
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_run: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_run: Option<String>,
    pub manual: bool,
    pub results: Vec<BackupResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalFile {
    pub name: String,
    pub size: u64,
    pub mod_time: String,
}

pub fn mask(secret: &str) -> String {
    if secret.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_owned()
    }
}

pub fn keep_secret(old: &str, updated: &mut String) {
    if updated == SECRET_MASK {
        *updated = old.to_owned();
    }
}

pub fn backup_name(label: &str, time: SystemTime, encrypted: bool) -> String {
    let stamp = format_stamp(time);
    let suffix = if encrypted {
        NAME_ENCRYPTED_SUFFIX
    } else {
        NAME_SUFFIX
    };
    if label.is_empty() {
        format!("{NAME_PREFIX}{stamp}{suffix}")
    } else {
        format!("{NAME_PREFIX}{label}-{stamp}{suffix}")
    }
}

pub fn is_backup_name(name: &str) -> bool {
    if !name.starts_with(NAME_PREFIX) {
        return false;
    }
    let stem = name
        .strip_suffix(NAME_ENCRYPTED_SUFFIX)
        .or_else(|| name.strip_suffix(NAME_SUFFIX));
    stem.is_some_and(|value| {
        value
            .rsplit('-')
            .next()
            .is_some_and(|part| part.len() >= 14)
    })
}

/// 按文件名中的时间戳倒序排列，保留最新的 keep 个，返回需要清理的旧文件名。
pub fn pick(names: &[String], keep: usize) -> Vec<String> {
    let mut sorted = names.to_vec();
    sorted.sort_by(|a, b| stamp_of(b).cmp(&stamp_of(a)).then_with(|| b.cmp(a)));
    sorted.into_iter().skip(keep).collect()
}

pub fn stamp_of(name: &str) -> String {
    name.rsplit('-')
        .next()
        .unwrap_or_default()
        .trim_start_matches(NAME_PREFIX)
        .to_owned()
}

pub fn format_time(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        second_of_day / 3600,
        (second_of_day % 3600) / 60,
        second_of_day % 60
    )
}

fn format_stamp(time: SystemTime) -> String {
    format_time(time).replace(['-', ':'], "")
}

/// 与 Go `backup.IsBackupName` 一致地拒绝路径分隔符与伪造文件名。
pub fn validate_download_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || !is_backup_name(name)
    {
        return Err("文件名无效".into());
    }
    Ok(())
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (year + if month <= 2 { 1 } else { 0 }, month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_defaults_and_validate() {
        let mut settings = Settings::default();
        assert_eq!(settings.schedule, DEFAULT_SCHEDULE);
        assert_eq!(settings.keep, DEFAULT_KEEP);
        assert!(settings.local_enable);
        settings.schedule.clear();
        settings.keep = 0;
        settings.validate_mut().unwrap();
        assert_eq!(settings.schedule, DEFAULT_SCHEDULE);
        assert_eq!(settings.keep, DEFAULT_KEEP);
        settings.keep = 366;
        assert!(settings.validate_mut().is_err());
        settings.keep = 7;
        settings.schedule = "bad schedule".into();
        assert!(settings.validate_mut().is_err());
        settings.schedule = "@daily".into();
        assert!(settings.validate_mut().is_ok());
    }

    #[test]
    fn target_validation_branches() {
        let mut mount = Target {
            name: " nas ".into(),
            kind: String::new(),
            mount: "store1".into(),
            dir: "/backups/".into(),
            ..Target::default()
        };
        mount.validate_mut().unwrap();
        assert_eq!(mount.kind, KIND_MOUNT);
        assert_eq!(mount.dir, "backups");
        let mut mail = Target {
            name: "mail".into(),
            kind: KIND_MAIL.into(),
            channel: " smtp1 ".into(),
            ..Target::default()
        };
        mail.validate_mut().unwrap();
        assert_eq!(mail.channel, "smtp1");
        assert!(mail.mount.is_empty());
        let mut invalid = Target {
            name: "x".into(),
            kind: KIND_MOUNT.into(),
            ..Target::default()
        };
        assert!(invalid.validate_mut().is_err());
        invalid.kind = "ftp".into();
        assert!(invalid.validate_mut().is_err());
    }

    #[test]
    fn backup_names_and_pruning() {
        let time = UNIX_EPOCH + std::time::Duration::from_secs(1_765_000_000);
        let name = backup_name("nas", time, true);
        assert!(name.starts_with("gately-nas-"));
        assert!(name.ends_with(NAME_ENCRYPTED_SUFFIX));
        assert!(is_backup_name(&name));
        assert!(validate_download_name(&name).is_ok());
        assert!(validate_download_name("../etc/passwd").is_err());
        let mut names: Vec<String> = (0..5)
            .map(|index| {
                backup_name(
                    "nas",
                    UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000 + index * 3600),
                    false,
                )
            })
            .collect();
        names.reverse();
        let old = pick(&names, 2);
        assert_eq!(old.len(), 3);
    }
}
