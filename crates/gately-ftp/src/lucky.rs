//! Lucky FTP 配置导入，对应 Go `internal/modules/ftp/lucky.go` 的字段映射。

use crate::config::{validate_mounts, Mount, Settings, User};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, Default)]
pub struct LuckyOptions {
    pub keep_enabled: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default)]
pub struct LuckyReport {
    pub module: &'static str,
    pub title: &'static str,
    pub found: usize,
    pub imported: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct LuckyMount {
    #[serde(default, rename = "Type", alias = "type")]
    kind: String,
    #[serde(default, rename = "Param", alias = "param")]
    param: String,
    #[serde(default, rename = "DisplayName", alias = "displayName")]
    display_name: String,
    #[serde(default, rename = "Writable", alias = "writable")]
    writable: bool,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct LuckyUser {
    #[serde(default, rename = "Username", alias = "username")]
    username: String,
    #[serde(default, rename = "Password", alias = "password")]
    password: String,
    #[serde(default, rename = "MountList", alias = "mountList")]
    mount_list: Vec<LuckyMount>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LuckyConfig {
    #[serde(default)]
    enable: bool,
    #[serde(default)]
    port: i32,
    #[serde(default)]
    passive_port_start: Option<i32>,
    #[serde(default)]
    passive_port_end: i32,
    #[serde(default, rename = "TLSRequired", alias = "TlsRequired")]
    tls_required: i32,
    #[serde(default)]
    idle_timeout: i32,
    #[serde(default)]
    connection_timeout: i32,
    #[serde(default)]
    disable_active_mode: bool,
    #[serde(default)]
    users: Vec<LuckyUser>,
}

fn mount_name(display: &str, path: &str) -> String {
    let name = display.trim();
    if !name.is_empty() {
        return name.to_owned();
    }
    let base = path
        .trim()
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("");
    if base.is_empty() {
        "root".to_owned()
    } else {
        base.to_owned()
    }
}

fn unique_name(mounts: &[Mount], name: &str) -> String {
    if !mounts.iter().any(|mount| mount.name == name) {
        return name.to_owned();
    }
    let mut index = 2;
    loop {
        let candidate = format!("{name} ({index})");
        if !mounts.iter().any(|mount| mount.name == candidate) {
            return candidate;
        }
        index += 1;
    }
}

/// 把 Lucky 用户列表转换为多目录用户，合并同名用户，跳过没有可用本地挂载的用户。
pub fn convert_file_users(raw: &Value, warnings: &mut Vec<String>) -> Vec<User> {
    let mut users: Vec<User> = Vec::new();
    let Some(items) = raw.as_array() else {
        return users;
    };
    for item in items {
        let Ok(lucky) = serde_json::from_value::<LuckyUser>(item.clone()) else {
            continue;
        };
        let name = lucky.username.trim().to_owned();
        if name.is_empty() || lucky.password.is_empty() {
            warnings.push("跳过用户名或密码为空的用户".into());
            continue;
        }
        let index = match users.iter().position(|user| user.name == name) {
            Some(index) if users[index].password != lucky.password => {
                warnings.push(format!("用户 {name} 出现多次且密码不同，仅保留第一个"));
                continue;
            }
            Some(index) => index,
            None => {
                users.push(User {
                    name: name.clone(),
                    password: lucky.password.clone(),
                    ..User::default()
                });
                users.len() - 1
            }
        };
        for mount in &lucky.mount_list {
            if mount.kind != "local" || mount.param.trim().is_empty() {
                warnings.push(format!(
                    "用户 {} 的挂载 {}: 仅支持本地目录，已跳过",
                    name,
                    if mount.display_name.is_empty() {
                        &mount.param
                    } else {
                        &mount.display_name
                    }
                ));
                continue;
            }
            let path = mount.param.trim().to_owned();
            let candidate = mount_name(&mount.display_name, &path);
            let mount_name = unique_name(&users[index].mounts, &candidate);
            users[index].mounts.push(Mount {
                name: mount_name,
                path,
                read_only: !mount.writable,
            });
        }
    }
    let mut out = Vec::new();
    for mut user in users {
        if let Err(error) = validate_mounts(&mut user.mounts) {
            warnings.push(format!("用户 {}: {error}，已跳过", user.name));
            continue;
        }
        if user.mounts.is_empty() {
            warnings.push(format!("用户 {} 没有可迁移的目录，已跳过", user.name));
            continue;
        }
        out.push(user);
    }
    out
}

/// 根据 Lucky 文档转换 FTP 设置；其他模块的配置也可能带 `Conf`，用 PassivePortStart 区分。
pub fn convert_lucky_document(
    doc: &Value,
    options: LuckyOptions,
    base: &Settings,
) -> (LuckyReport, Option<Settings>) {
    let mut report = LuckyReport {
        module: "ftp",
        title: "FTP 服务",
        ..LuckyReport::default()
    };
    let Some(raw) = doc.get("Conf") else {
        return (report, None);
    };
    if raw.get("PassivePortStart").is_none() {
        return (report, None);
    }
    let Ok(src) = serde_json::from_value::<LuckyConfig>(raw.clone()) else {
        report.warnings.push("FTP 配置格式无效，已跳过".into());
        return (report, None);
    };
    report.found = 1;
    let raw_users = serde_json::to_value(&src.users).unwrap_or(Value::Null);
    let converted = convert_file_users(&raw_users, &mut report.warnings);

    let mut settings = Settings {
        listen_ip: base.listen_ip.clone(),
        public_host: base.public_host.clone(),
        port: src.port,
        passive_start: src.passive_port_start.unwrap_or(0),
        passive_end: src.passive_port_end,
        tls_mode: src.tls_required,
        idle_timeout: src.idle_timeout,
        connection_timeout: src.connection_timeout,
        disable_active_mode: src.disable_active_mode,
        users: base.users.clone(),
        ..Settings::default()
    };
    let existing_names: std::collections::HashSet<String> = settings
        .users
        .iter()
        .map(|user| user.name.clone())
        .collect();
    let mut added = 0;
    for user in converted {
        if existing_names.contains(&user.name) {
            report.warnings.push(format!("跳过用户 {}", user.name));
            continue;
        }
        settings.users.push(user);
        added += 1;
    }
    settings.enable = src.enable && options.keep_enabled && !settings.users.is_empty();
    if let Err(error) = settings.validate() {
        report.warnings.push(format!("跳过，{error}"));
        return (report, None);
    }
    report.imported = 1;
    report.warnings.push(format!("导入 {added} 个用户"));
    if !settings.enable {
        report.warnings.push("FTP 服务参数已导入并保持停用".into());
    }
    let _ = options.dry_run;
    (report, Some(settings))
}
