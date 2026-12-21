//! Go 版 `internal/modules/docker` 的可测试纯函数边界与模块骨架。
//!
//! 已迁移：设置合并与脱敏、容器规格校验、shell 分词、镜像引用与仓库规则、
//! 进度格式化、路径与归档安全、日志流拆分、版本协商、状态/事件/摘要计算、
//! 统计与磁盘用量、任务状态机、自身升级辅助规则，以及完整路由契约。
//! Docker Engine HTTP 客户端、真实命令执行、WebSocket、定时任务与文件 IO 留到执行器阶段。

use base64::Engine;
use gately_module::Route;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

mod client;
pub use client::Client;

mod runtime;
pub use runtime::{run_self_upgrade_cli, Module};

mod watcher;
pub use watcher::{
    container_event_notice, events_path, parse_event_line, DockerEvent, EventWatcher,
    EVENTS_POLL_INTERVAL, EVENTS_RECONNECT_DELAY,
};

pub const ID: &str = "docker";
pub const TITLE: &str = "Docker";
pub const ROLE_ADMIN: &str = "admin";

pub const DEFAULT_HOST: &str = "unix:///var/run/docker.sock";
pub const DEFAULT_API_VERSION: &str = "1.41";
pub const SECRET_MASK: &str = "********";
pub const LEGACY_SECRET_MASK: &str = "******";
pub const DIRECT_PROXY: &str = "direct";
pub const UPDATE_PROXY: &str = "update";
pub const EMPTY_REGISTRY_AUTH: &str = "e30=";

pub const TASK_RUNNING: &str = "running";
pub const TASK_DONE: &str = "done";
pub const TASK_ERROR: &str = "error";
pub const TASK_CANCELLED: &str = "cancelled";
pub const ITEM_PENDING: &str = "pending";
pub const ITEM_RUNNING: &str = "running";
pub const ITEM_DONE: &str = "done";
pub const ITEM_FAILED: &str = "failed";
pub const ITEM_SKIPPED: &str = "skipped";

pub const MAX_TASK_LINES: usize = 300;
pub const MAX_TASKS: usize = 50;
pub const MAX_UPDATE_NAMES: usize = 20;
pub const MAX_UNUSED_VOLUMES: usize = 200;
pub const MAX_BATCH_UPGRADE: usize = 200;
pub const ARCHIVE_LIST_MAX_BYTES: usize = 64 << 20;
pub const ARCHIVE_LIST_MAX_ENTRIES: usize = 20_000;
pub const READ_FILE_LIMIT: usize = 1 << 20;
pub const UPLOAD_MAX_BYTES: usize = 2 << 30;
pub const SUMMARY_TTL: Duration = Duration::from_secs(10);
pub const SUMMARY_TIMEOUT: Duration = Duration::from_secs(2);
pub const STEP_TIMEOUT: Duration = Duration::from_secs(120);
pub const WAIT_TIMEOUT: Duration = Duration::from_secs(30 * 60);

pub const SELF_REBUILD_ERROR: &str = "不能在 Gately 内升级或重建 Gately 自身所在的容器，请在宿主机上执行 docker pull 后重建容器（Compose 部署执行 docker compose pull && docker compose up -d）";
pub const SELF_UPGRADE_COMMAND: &str = "docker-self-upgrade";
pub const SELF_UPGRADE_LABEL: &str = "cn.gately.self-upgrade";
pub const SELF_UPGRADE_DELAY: Duration = Duration::from_secs(3);
pub const HELPER_COLLECT_INTERVAL: Duration = Duration::from_secs(5);
pub const HELPER_COLLECT_ROUNDS: usize = 24;

pub const LABEL_COMPOSE_PROJECT: &str = "com.docker.compose.project";
pub const LABEL_COMPOSE_SERVICE: &str = "com.docker.compose.service";
pub const LABEL_COMPOSE_WORKING_DIR: &str = "com.docker.compose.project.working_dir";
pub const LABEL_COMPOSE_CONFIG: &str = "com.docker.compose.project.config_files";
pub const LABEL_COMPOSE_NUMBER: &str = "com.docker.compose.container-number";
pub const LABEL_COMPOSE_ONEOFF: &str = "com.docker.compose.oneoff";
pub const COMPOSE_FILE_NAMES: [&str; 4] = [
    "compose.yaml",
    "compose.yml",
    "docker-compose.yml",
    "docker-compose.yaml",
];
pub const MAX_COMPOSE_FILE: usize = 2 << 20;
pub const COMPOSE_ENGINE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
pub const COMPOSE_STOP_GRACE: Duration = Duration::from_secs(30);
pub const COMPOSE_CLI_ERROR: &str = "未找到 docker compose 命令：请在 Gately 所在环境安装 Docker CLI 及其 compose 插件（或 docker-compose），才能执行 up、pull 与应用配置";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerError(pub String);

impl DockerError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for DockerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for DockerError {}

/// Docker Engine 返回的错误；HTTP 状态码用于还原 Go 的 400/404/409 透传语义。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: Option<u16>,
    pub message: String,
}

impl ApiError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            status: None,
            message: message.into(),
        }
    }

    pub fn from_status(status: u16, message: impl Into<String>) -> Self {
        Self {
            status: Some(status),
            message: message.into(),
        }
    }
}

impl From<DockerError> for ApiError {
    fn from(error: DockerError) -> Self {
        Self::new(error.0)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Registry {
    pub server: String,
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub host: String,
    pub mirrors: Vec<String>,
    pub registries: Vec<Registry>,
    pub proxy: String,
    pub auto_check_hours: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateInfo {
    pub checked: Option<SystemTime>,
    pub has_update: bool,
    pub error: String,
    pub skipped: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    Pinned,
    Local,
}

pub fn skip_reason_message(reason: SkipReason, reference: &str) -> String {
    match reason {
        SkipReason::Pinned => format!("镜像引用固定了摘要，无法检查更新: {}", reference),
        SkipReason::Local => format!("本地镜像，仓库中不存在，无法检查更新: {}", reference),
    }
}

pub fn is_repo_missing(message: &str) -> bool {
    let lower = message.to_lowercase();
    [
        "pull access denied",
        "repository does not exist",
        "manifest unknown",
        "requested access to the resource is denied",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub fn normalize_registry(server: &str) -> String {
    let mut value = server.trim().to_lowercase();
    if let Some(rest) = value.strip_prefix("https://") {
        value = rest.to_string();
    } else if let Some(rest) = value.strip_prefix("http://") {
        value = rest.to_string();
    }
    if let Some((prefix, _)) = value.split_once('/') {
        value = prefix.to_string();
    }
    match value.as_str() {
        ""
        | "docker.io"
        | "index.docker.io"
        | "registry-1.docker.io"
        | "registry.hub.docker.com" => "docker.io".to_string(),
        _ => value,
    }
}

pub fn registry_host(reference: &str) -> String {
    let Some((first, _)) = reference.split_once('/') else {
        return "docker.io".to_string();
    };
    if first.contains('.')
        || first.contains(':')
        || first == "localhost"
        || first != first.to_lowercase()
    {
        normalize_registry(first)
    } else {
        "docker.io".to_string()
    }
}

/// 返回 Docker Engine `X-Registry-Auth` 头值；没有匹配凭据时返回空字符串。
pub fn registry_auth(settings: &Settings, reference: &str) -> String {
    let host = registry_host(reference);
    for registry in &settings.registries {
        if normalize_registry(&registry.server) != host {
            continue;
        }
        if registry.username.is_empty() && registry.password.is_empty() {
            return String::new();
        }
        let address = if host == "docker.io" {
            "https://index.docker.io/v1/"
        } else {
            registry.server.as_str()
        };
        let payload = json!({
            "username": registry.username,
            "password": registry.password,
            "serveraddress": address,
        })
        .to_string();
        return base64::engine::general_purpose::URL_SAFE.encode(payload);
    }
    String::new()
}

/// 构建接口使用的所有仓库凭据配置，编码方式与 Go `registryConfig` 一致。
pub fn registry_config(settings: &Settings) -> String {
    let mut config = Map::new();
    for registry in &settings.registries {
        if registry.server.trim().is_empty() {
            continue;
        }
        config.insert(
            registry.server.clone(),
            json!({
                "username": registry.username,
                "password": registry.password,
            }),
        );
    }
    if config.is_empty() {
        return String::new();
    }
    base64::engine::general_purpose::URL_SAFE.encode(json!(config).to_string())
}

pub fn normalize_proxy(setting: &str) -> String {
    let setting = setting.trim();
    match setting.to_lowercase().as_str() {
        DIRECT_PROXY => DIRECT_PROXY.to_string(),
        UPDATE_PROXY => UPDATE_PROXY.to_string(),
        _ => setting.to_string(),
    }
}

pub fn proxy_active(setting: &str, update_proxy: Option<&str>) -> bool {
    match normalize_proxy(setting).as_str() {
        "" | DIRECT_PROXY => false,
        UPDATE_PROXY => update_proxy.is_some_and(|proxy| !proxy.trim().is_empty()),
        _ => true,
    }
}

pub fn normalize_docker_host(host: &str) -> Result<String, DockerError> {
    let host = host.trim();
    if host.is_empty() {
        return Ok(DEFAULT_HOST.to_string());
    }
    let scheme = host
        .split_once("://")
        .map(|(scheme, _)| scheme.to_lowercase());
    match scheme.as_deref() {
        Some("unix") | Some("tcp") | Some("http") => Ok(host.to_string()),
        _ => Err(DockerError::new(format!("不支持的 Docker 地址 {:?}", host))),
    }
}

pub fn mask_settings(settings: &Settings) -> Settings {
    let mut out = settings.clone();
    out.mirrors = settings.mirrors.clone();
    out.registries = settings
        .registries
        .iter()
        .map(|registry| Registry {
            password: if registry.password.is_empty() {
                String::new()
            } else {
                SECRET_MASK.to_string()
            },
            ..registry.clone()
        })
        .collect();
    out
}

/// Go 的 `mergeSettings`：镜像加速去空去重，仓库按归一化 server 去重且后者覆盖前者，掩码密码沿用旧值。
pub fn merge_settings(old: &Settings, incoming: &Settings) -> Settings {
    let mut out = incoming.clone();
    out.host = incoming.host.trim().to_string();
    out.proxy = normalize_proxy(&incoming.proxy);
    out.mirrors.clear();
    let mut seen_mirrors = BTreeSet::new();
    for mirror in &incoming.mirrors {
        let mirror = mirror.trim();
        if mirror.is_empty() || !seen_mirrors.insert(mirror.to_string()) {
            continue;
        }
        out.mirrors.push(mirror.to_string());
    }

    let mut old_passwords = BTreeMap::new();
    for registry in &old.registries {
        old_passwords.insert(
            normalize_registry(&registry.server),
            registry.password.clone(),
        );
    }
    out.registries.clear();
    let mut index = BTreeMap::new();
    for registry in &incoming.registries {
        let mut registry = registry.clone();
        registry.server = registry.server.trim().to_string();
        registry.username = registry.username.trim().to_string();
        if registry.server.is_empty() {
            continue;
        }
        let key = normalize_registry(&registry.server);
        if registry.password == SECRET_MASK || registry.password == LEGACY_SECRET_MASK {
            registry.password = old_passwords.get(&key).cloned().unwrap_or_default();
        }
        if let Some(position) = index.get(&key).copied() {
            out.registries[position] = registry;
        } else {
            index.insert(key, out.registries.len());
            out.registries.push(registry);
        }
    }
    if out.auto_check_hours < 0 {
        out.auto_check_hours = 0;
    }
    out
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpecPort {
    pub host_ip: String,
    pub host: i32,
    pub container: i32,
    pub proto: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpecVolume {
    pub typ: String,
    pub source: String,
    pub target: String,
    pub read_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpecDevice {
    pub host: String,
    pub container: String,
    pub perm: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ContainerSpec {
    pub name: String,
    pub image: String,
    pub pull: bool,
    pub auto_start: bool,
    pub command: String,
    pub entrypoint: String,
    pub env: Vec<String>,
    pub ports: Vec<SpecPort>,
    pub volumes: Vec<SpecVolume>,
    pub network: String,
    pub networks: Vec<String>,
    pub ip: String,
    pub aliases: Vec<String>,
    pub restart: String,
    pub restart_max_retries: i32,
    pub privileged: bool,
    pub cap_add: Vec<String>,
    pub cap_drop: Vec<String>,
    pub devices: Vec<SpecDevice>,
    pub user: String,
    pub workdir: String,
    pub hostname: String,
    pub dns: Vec<String>,
    pub labels: BTreeMap<String, String>,
    pub memory_mb: i64,
    pub cpus: f64,
    pub tty: bool,
    pub stdin_open: bool,
}

impl Default for ContainerSpec {
    fn default() -> Self {
        Self {
            name: String::new(),
            image: String::new(),
            pull: false,
            auto_start: false,
            command: String::new(),
            entrypoint: String::new(),
            env: Vec::new(),
            ports: Vec::new(),
            volumes: Vec::new(),
            network: String::new(),
            networks: Vec::new(),
            ip: String::new(),
            aliases: Vec::new(),
            restart: String::new(),
            restart_max_retries: 0,
            privileged: false,
            cap_add: Vec::new(),
            cap_drop: Vec::new(),
            devices: Vec::new(),
            user: String::new(),
            workdir: String::new(),
            hostname: String::new(),
            dns: Vec::new(),
            labels: BTreeMap::new(),
            memory_mb: 0,
            cpus: 0.0,
            tty: false,
            stdin_open: false,
        }
    }
}

pub fn valid_container_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-'))
}

pub fn valid_compose_name(name: &str) -> bool {
    let mut chars = chars_lower(name);
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    chars.all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '_' | '-'))
}

fn chars_lower(value: &str) -> std::str::Chars<'_> {
    value.chars()
}

pub fn network_mode(mode: &str) -> String {
    if mode == "default" {
        "bridge".to_string()
    } else {
        mode.to_string()
    }
}

pub fn no_endpoint_mode(mode: &str) -> bool {
    mode == "host" || mode == "none" || mode.starts_with("container:")
}

pub fn validate_spec(spec: &mut ContainerSpec) -> Result<(), DockerError> {
    spec.image = spec.image.trim().to_string();
    spec.name = spec.name.trim().to_string();
    if spec.image.is_empty() {
        return Err(DockerError::new("镜像不能为空"));
    }
    if !spec.name.is_empty() && !valid_container_name(&spec.name) {
        return Err(DockerError::new(format!(
            "容器名称 {:?} 无效，只能包含字母、数字、下划线、点和连字符，且以字母或数字开头",
            spec.name
        )));
    }
    match spec.restart.as_str() {
        "" | "no" | "always" | "unless-stopped" | "on-failure" => {}
        other => {
            return Err(DockerError::new(format!(
                "重启策略 {:?} 无效，可选 no / always / unless-stopped / on-failure",
                other
            )))
        }
    }
    if spec.restart_max_retries < 0 {
        return Err(DockerError::new("最大重启次数不能为负数"));
    }
    if spec.memory_mb < 0 || spec.cpus < 0.0 || !spec.cpus.is_finite() {
        return Err(DockerError::new("内存与 CPU 限制不能为负数"));
    }
    if !spec.ip.is_empty() && spec.ip.parse::<IpAddr>().is_err() {
        return Err(DockerError::new(format!("固定 IP {:?} 格式无效", spec.ip)));
    }
    Ok(())
}

pub fn validate_ports(ports: &[SpecPort]) -> Result<(), DockerError> {
    let mut used = BTreeSet::new();
    for port in ports {
        if !(1..=65535).contains(&port.container) {
            return Err(DockerError::new(format!(
                "容器端口 {} 无效",
                port.container
            )));
        }
        if port.host < 0 || port.host > 65535 {
            return Err(DockerError::new(format!("宿主机端口 {} 无效", port.host)));
        }
        let proto = if port.proto.is_empty() {
            "tcp".to_string()
        } else {
            port.proto.to_lowercase()
        };
        if !matches!(proto.as_str(), "tcp" | "udp" | "sctp") {
            return Err(DockerError::new(format!(
                "端口协议 {:?} 无效，可选 tcp / udp / sctp",
                port.proto
            )));
        }
        if !port.host_ip.is_empty() && port.host_ip.parse::<IpAddr>().is_err() {
            return Err(DockerError::new(format!(
                "监听地址 {:?} 格式无效",
                port.host_ip
            )));
        }
        let key = format!("{}|{}|{}", port.host_ip, port.host, proto);
        if !used.insert(key) {
            return Err(DockerError::new(format!(
                "宿主机端口 {}/{} 重复映射",
                port.host, proto
            )));
        }
    }
    Ok(())
}

fn posix_clean(path: &str) -> String {
    let rooted = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|last| *last != "..") {
                    parts.pop();
                } else if !rooted {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("/");
    if rooted {
        if joined.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", joined)
        }
    } else if joined.is_empty() {
        ".".to_string()
    } else {
        joined
    }
}

pub fn validate_volumes(volumes: &[SpecVolume]) -> Result<(), DockerError> {
    let mut seen = BTreeSet::new();
    for volume in volumes {
        if !volume.target.starts_with('/') {
            return Err(DockerError::new(format!(
                "挂载目标 {:?} 必须是绝对路径",
                volume.target
            )));
        }
        let target = posix_clean(&volume.target);
        if !seen.insert(target.clone()) {
            return Err(DockerError::new(format!("挂载目标 {} 重复", target)));
        }
        if volume.source.contains(':') || volume.target.contains(':') {
            return Err(DockerError::new(format!(
                "挂载 {}:{} 的路径不能包含冒号",
                volume.source, volume.target
            )));
        }
        let typ = if volume.typ.is_empty() {
            if volume.source.starts_with('/') {
                "bind"
            } else {
                "volume"
            }
        } else {
            volume.typ.as_str()
        };
        match typ {
            "bind" => {
                if !volume.source.starts_with('/') {
                    return Err(DockerError::new(format!(
                        "目录挂载的宿主机路径 {:?} 必须是绝对路径",
                        volume.source
                    )));
                }
            }
            "volume" => {}
            other => {
                return Err(DockerError::new(format!(
                    "挂载类型 {:?} 无效，可选 bind / volume",
                    other
                )))
            }
        }
    }
    Ok(())
}

pub fn validate_network_attachments(spec: &ContainerSpec) -> Result<(), DockerError> {
    let mode = network_mode(&spec.network);
    if !no_endpoint_mode(&mode) {
        return Ok(());
    }
    if !spec.ports.is_empty() {
        return Err(DockerError::new(format!(
            "网络模式 {} 不支持端口映射，请移除端口或改用其它网络",
            mode
        )));
    }
    if !spec.aliases.is_empty() {
        return Err(DockerError::new(format!(
            "网络模式 {} 不支持网络别名",
            mode
        )));
    }
    if !spec.ip.is_empty() {
        return Err(DockerError::new(format!("网络模式 {} 不支持固定 IP", mode)));
    }
    if !spec.networks.is_empty() {
        return Err(DockerError::new(format!(
            "网络模式 {} 不能再加入其它网络",
            mode
        )));
    }
    Ok(())
}

pub fn bind_parts(value: &str) -> (String, String, String) {
    let parts: Vec<&str> = value.splitn(3, ':').collect();
    match parts.len() {
        1 => (String::new(), parts[0].to_string(), String::new()),
        2 => (parts[0].to_string(), parts[1].to_string(), String::new()),
        _ => (
            parts[0].to_string(),
            parts[1].to_string(),
            parts[2..].join(":"),
        ),
    }
}

pub fn has_option(options: &str, wanted: &str) -> bool {
    options.split(',').any(|item| item == wanted)
}

pub fn shell_split(value: &str) -> Result<Vec<String>, DockerError> {
    let chars: Vec<char> = value.chars().collect();
    let mut args = Vec::new();
    let mut current = String::new();
    let mut has = false;
    let mut index = 0;
    while index < chars.len() {
        let ch = chars[index];
        match ch {
            ' ' | '\t' | '\n' | '\r' => {
                if has {
                    args.push(std::mem::take(&mut current));
                    has = false;
                }
            }
            '\'' => {
                has = true;
                index += 1;
                while index < chars.len() && chars[index] != '\'' {
                    current.push(chars[index]);
                    index += 1;
                }
                if index >= chars.len() {
                    return Err(DockerError::new("引号未闭合"));
                }
            }
            '"' => {
                has = true;
                index += 1;
                let mut closed = false;
                while index < chars.len() {
                    let inner = chars[index];
                    if inner == '"' {
                        closed = true;
                        break;
                    }
                    if inner == '\\' && index + 1 < chars.len() {
                        let next = chars[index + 1];
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            current.push(next);
                            index += 2;
                            continue;
                        }
                        if next == '\n' {
                            index += 2;
                            continue;
                        }
                    }
                    current.push(inner);
                    index += 1;
                }
                if !closed {
                    return Err(DockerError::new("引号未闭合"));
                }
            }
            '\\' => {
                if index + 1 >= chars.len() {
                    has = true;
                    current.push('\\');
                } else {
                    index += 1;
                    if chars[index] != '\n' {
                        has = true;
                        current.push(chars[index]);
                    }
                }
            }
            other => {
                has = true;
                current.push(other);
            }
        }
        index += 1;
    }
    if has {
        args.push(current);
    }
    Ok(args)
}

fn shell_safe(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_@%+=:,./-".contains(ch))
}

pub fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|arg| {
            if arg.is_empty() {
                "''".to_string()
            } else if shell_safe(arg) {
                arg.clone()
            } else {
                format!("'{}'", arg.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn split_ref(reference: &str) -> (String, String) {
    if reference.contains('@') {
        return (reference.to_string(), String::new());
    }
    let slash = reference.rfind('/');
    let colon = reference.rfind(':');
    if let Some(colon) = colon {
        if slash.is_none_or(|slash| colon > slash) {
            return (
                reference[..colon].to_string(),
                reference[colon + 1..].to_string(),
            );
        }
    }
    (reference.to_string(), "latest".to_string())
}

const HUB_PREFIXES: &[&str] = &["docker.io/", "index.docker.io/", "registry-1.docker.io/"];

fn strip_hub_prefix(reference: &str) -> String {
    let mut value = reference.trim().to_string();
    for prefix in HUB_PREFIXES {
        if let Some(rest) = value.strip_prefix(prefix) {
            value = rest.to_string();
        }
    }
    value
}

pub fn normalize_ref(reference: &str) -> (String, String, bool) {
    let value = strip_hub_prefix(reference);
    let (mut repo, tag) = split_ref(&value);
    let first = repo.split('/').next().unwrap_or(&repo).to_string();
    if repo.contains('/') && (first.contains('.') || first.contains(':') || first == "localhost") {
        return (repo, tag, false);
    }
    if !repo.contains('/') {
        repo = format!("library/{}", repo);
    }
    (repo, tag, true)
}

pub fn mirror_image_ref(mirror: &str, reference: &str) -> (String, bool) {
    let mut mirror = mirror.trim();
    if let Some(rest) = mirror.strip_prefix("https://") {
        mirror = rest;
    }
    if let Some(rest) = mirror.strip_prefix("http://") {
        mirror = rest;
    }
    let mirror = mirror.trim_matches('/');
    if mirror.is_empty() {
        return (String::new(), false);
    }
    let (repo, tag, _) = normalize_ref(reference);
    if tag.is_empty() {
        return (String::new(), false);
    }
    (format!("{}/{}:{}", mirror, repo, tag), true)
}

pub fn original_name(reference: &str) -> (String, String) {
    split_ref(&strip_hub_prefix(reference))
}

pub fn human_bytes(bytes: i64) -> String {
    if bytes < 1000 {
        return format!("{}B", bytes);
    }
    let units = ["kB", "MB", "GB", "TB", "PB"];
    let mut value = bytes as f64;
    let mut index: i32 = -1;
    while value >= 1000.0 && index < units.len() as i32 - 1 {
        value /= 1000.0;
        index += 1;
    }
    let text = format!("{:.1}", value);
    let text = text.strip_suffix(".0").unwrap_or(&text);
    format!("{}{}", text, units[index as usize])
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProgressDetail {
    pub current: i64,
    pub total: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ErrorDetail {
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct JsonMessage {
    pub status: String,
    pub id: String,
    pub stream: String,
    pub error: String,
    pub error_detail: ErrorDetail,
    #[serde(rename = "progressDetail", default)]
    pub progress: ProgressDetail,
}

impl JsonMessage {
    pub fn error_text(&self) -> String {
        if self.error.trim().is_empty() {
            self.error_detail.message.trim().to_string()
        } else {
            self.error.trim().to_string()
        }
    }

    pub fn stream_lines(&self) -> Vec<String> {
        build_output_lines(&self.stream)
    }
}

pub fn format_pull_message(message: &JsonMessage) -> (String, String, bool) {
    let status = message.status.trim();
    if status.is_empty() {
        return (String::new(), String::new(), false);
    }
    if message.id.is_empty() {
        return (String::new(), status.to_string(), false);
    }
    if status.starts_with("Pulling from ") {
        return (String::new(), format!("{}:{}", status, message.id), false);
    }
    let mut line = format!("layer {}: {}", message.id, status);
    if message.progress.total > 0 {
        line.push_str(&format!(
            " {}/{}",
            human_bytes(message.progress.current),
            human_bytes(message.progress.total)
        ));
        return (message.id.clone(), line, true);
    }
    (message.id.clone(), line, false)
}

/// 与 Go `progressThrottle` 一致的进度限频器：同一层的频繁更新只保留最新一行。
pub struct ProgressThrottle<F, N = fn() -> SystemTime> {
    emit: F,
    interval: Duration,
    now: N,
    last: BTreeMap<String, SystemTime>,
    pending: BTreeMap<String, String>,
    order: Vec<String>,
}

impl<F> ProgressThrottle<F, fn() -> SystemTime>
where
    F: FnMut(String),
{
    pub fn new(emit: F, interval: Duration) -> Self {
        Self::with_clock(emit, interval, SystemTime::now)
    }
}

impl<F, N> ProgressThrottle<F, N>
where
    F: FnMut(String),
    N: Fn() -> SystemTime,
{
    pub fn with_clock(emit: F, interval: Duration, now: N) -> Self {
        Self {
            emit,
            interval,
            now,
            last: BTreeMap::new(),
            pending: BTreeMap::new(),
            order: Vec::new(),
        }
    }

    pub fn add(&mut self, message: &JsonMessage) {
        let (id, line, transient) = format_pull_message(message);
        if line.is_empty() {
            return;
        }
        if !transient {
            if !id.is_empty() {
                self.pending.remove(&id);
            }
            (self.emit)(line);
            return;
        }
        let now = (self.now)();
        let fresh = self
            .last
            .get(&id)
            .is_none_or(|last| now.duration_since(*last).unwrap_or_default() >= self.interval);
        if fresh {
            self.last.insert(id.clone(), now);
            self.pending.remove(&id);
            (self.emit)(line);
            return;
        }
        if !self.pending.contains_key(&id) {
            self.order.push(id.clone());
        }
        self.pending.insert(id, line);
    }

    pub fn flush(&mut self) {
        for id in std::mem::take(&mut self.order) {
            if let Some(line) = self.pending.remove(&id) {
                (self.emit)(line);
            }
        }
        self.pending.clear();
    }
}

pub fn build_output_lines(value: &str) -> Vec<String> {
    value
        .split('\n')
        .map(|line| line.trim_end_matches(['\r', ' ']))
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

fn write_tar_str(target: &mut [u8], value: &str) {
    let bytes = value.as_bytes();
    let len = bytes.len().min(target.len().saturating_sub(1));
    target[..len].copy_from_slice(&bytes[..len]);
}

fn write_tar_octal(target: &mut [u8], value: u64) {
    let text = format!("{value:0width$o}", width = target.len() - 1);
    let bytes = text.as_bytes();
    target[..bytes.len()].copy_from_slice(bytes);
    target[bytes.len()] = 0;
}

/// 把内联 Dockerfile 打成最小 USTAR 构建上下文，等价 Go `buildInlineContext`。
pub fn build_inline_context(dockerfile: &str) -> Vec<u8> {
    let data = dockerfile.as_bytes();
    let mut header = [0u8; 512];
    write_tar_str(&mut header[0..100], "Dockerfile");
    write_tar_octal(&mut header[100..108], 0o644);
    write_tar_octal(&mut header[108..116], 0);
    write_tar_octal(&mut header[116..124], 0);
    write_tar_octal(&mut header[124..136], data.len() as u64);
    write_tar_octal(
        &mut header[136..148],
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u64 = header.iter().map(|byte| *byte as u64).sum();
    let checksum_text = format!("{checksum:06o}");
    header[148..154].copy_from_slice(checksum_text.as_bytes());
    header[154] = 0;
    header[155] = b' ';

    let mut out = header.to_vec();
    out.extend_from_slice(data);
    let padding = (512 - data.len() % 512) % 512;
    out.resize(out.len() + padding, 0);
    out.extend_from_slice(&[0u8; 1024]);
    out
}

pub fn safe_filename(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        match ch {
            '/' | ':' | '\\' | '"' => out.push('_'),
            '\r' | '\n' => {}
            other => out.push(other),
        }
    }
    if let Some(rest) = out.strip_prefix("sha256_") {
        out = rest.to_string();
    }
    while out.len() > 80 {
        out.pop();
    }
    if out.is_empty() {
        "image".to_string()
    } else {
        out
    }
}

fn is_path_segment_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'_'
                | b'.'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b':'
                | b'@'
        )
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        if is_path_segment_byte(*byte) {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{:02X}", byte));
        }
    }
    out
}

pub fn esc_path(reference: &str) -> String {
    reference
        .split('/')
        .map(percent_encode)
        .collect::<Vec<_>>()
        .join("/")
}

pub fn content_disposition(name: &str) -> String {
    format!("attachment; filename*=UTF-8''{}", percent_encode(name))
}

pub fn clean_container_path(path: &str) -> Result<String, DockerError> {
    if path.is_empty() {
        return Err(DockerError::new("路径不能为空"));
    }
    if path.contains('\0') {
        return Err(DockerError::new("路径包含非法字符"));
    }
    if !path.starts_with('/') {
        return Err(DockerError::new("路径必须是容器内的绝对路径"));
    }
    Ok(posix_clean(path))
}

pub fn safe_tar_rel(name: &str) -> (String, bool) {
    let mut value = name.strip_prefix("./").unwrap_or(name).to_string();
    while value.starts_with('/') {
        value.remove(0);
    }
    if value.split('/').any(|segment| segment == "..") {
        return (String::new(), false);
    }
    let cleaned = posix_clean(&value);
    if cleaned == "." {
        (String::new(), true)
    } else {
        (cleaned, true)
    }
}

pub fn upload_file_name(name: &str) -> Result<String, DockerError> {
    let normalized = name.replace('\\', "/");
    let base = normalized
        .rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or("");
    if base.is_empty() || base == "." || base == ".." || base == "/" || base.contains('\0') {
        return Err(DockerError::new(format!("文件名 {:?} 无效", name)));
    }
    Ok(base.to_string())
}

pub fn trim_partial_rune(mut data: Vec<u8>) -> Vec<u8> {
    let mut count = 0;
    while count < 3 && !data.is_empty() && std::str::from_utf8(&data).is_err() {
        data.pop();
        count += 1;
    }
    data
}

pub const MODE_DIR: u32 = 1 << 31;
pub const MODE_SYMLINK: u32 = 1 << 27;
pub const MODE_DEVICE: u32 = 1 << 26;
pub const MODE_NAMED_PIPE: u32 = 1 << 25;
pub const MODE_SOCKET: u32 = 1 << 24;
pub const MODE_SETUID: u32 = 1 << 23;
pub const MODE_SETGID: u32 = 1 << 22;
pub const MODE_CHAR_DEVICE: u32 = 1 << 21;
pub const MODE_STICKY: u32 = 1 << 20;

/// Docker HEAD archive 返回的 `X-Docker-Container-Path-Stat` 内容。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PathStat {
    pub name: String,
    pub size: i64,
    pub mode: u32,
    pub mtime: String,
    pub link_target: String,
}

pub fn parse_path_stat(raw: &str) -> Result<PathStat, DockerError> {
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|error| DockerError::new(format!("路径信息解码失败: {error}")))?;
    serde_json::from_slice(&decoded)
        .map_err(|error| DockerError::new(format!("路径信息解析失败: {error}")))
}

pub fn path_stat_is_dir(stat: &PathStat) -> bool {
    stat.mode & MODE_DIR != 0
}

pub fn path_stat_is_symlink(stat: &PathStat) -> bool {
    stat.mode & MODE_SYMLINK != 0
}

pub fn posix_join(dir: &str, name: &str) -> String {
    if dir == "/" {
        posix_clean(&format!("/{name}"))
    } else {
        posix_clean(&format!("{dir}/{name}"))
    }
}

pub fn posix_base(path: &str) -> String {
    path.trim_end_matches('/')
        .rsplit('/')
        .find(|part| !part.is_empty())
        .unwrap_or("")
        .to_string()
}

pub fn rfc3339_unix_seconds(seconds: i64) -> String {
    let stamp = if seconds <= 0 {
        UNIX_EPOCH
    } else {
        UNIX_EPOCH + Duration::from_secs(seconds as u64)
    };
    system_time_rfc3339(stamp)
}

pub fn mode_from_stat(typ: &str, octal: &str) -> u32 {
    let perm = u32::from_str_radix(octal, 8).unwrap_or(0);
    let mut mode = perm & 0o777;
    if perm & 0o4000 != 0 {
        mode |= MODE_SETUID;
    }
    if perm & 0o2000 != 0 {
        mode |= MODE_SETGID;
    }
    if perm & 0o1000 != 0 {
        mode |= MODE_STICKY;
    }
    if typ == "directory" {
        mode |= MODE_DIR;
    } else if typ == "symbolic link" {
        mode |= MODE_SYMLINK;
    } else if typ.contains("fifo") {
        mode |= MODE_NAMED_PIPE;
    } else if typ.contains("socket") {
        mode |= MODE_SOCKET;
    } else if typ.contains("character") {
        mode |= MODE_DEVICE | MODE_CHAR_DEVICE;
    } else if typ.contains("block") {
        mode |= MODE_DEVICE;
    }
    mode
}

pub fn tar_file_mode(permission: u32, typeflag: u8) -> u32 {
    let mut mode = permission & 0o777;
    match typeflag {
        b'5' => mode |= MODE_DIR,
        b'2' => mode |= MODE_SYMLINK,
        b'3' => mode |= MODE_CHAR_DEVICE,
        b'4' => mode |= MODE_DEVICE,
        b'6' => mode |= MODE_NAMED_PIPE,
        b'D' => mode |= MODE_SOCKET,
        _ => {}
    }
    mode
}

pub fn format_file_mode(mode: u32) -> String {
    let first = if mode & MODE_DIR != 0 {
        'd'
    } else if mode & MODE_SYMLINK != 0 {
        'l'
    } else if mode & MODE_NAMED_PIPE != 0 {
        'p'
    } else if mode & MODE_SOCKET != 0 {
        's'
    } else if mode & MODE_CHAR_DEVICE != 0 {
        'c'
    } else if mode & MODE_DEVICE != 0 {
        'D'
    } else {
        '-'
    };
    let mut out = String::with_capacity(10);
    out.push(first);
    for shift in [6, 3, 0] {
        let read = (mode >> (shift + 2)) & 1 != 0;
        let write = (mode >> (shift + 1)) & 1 != 0;
        let exec = (mode >> shift) & 1 != 0;
        out.push(if read { 'r' } else { '-' });
        out.push(if write { 'w' } else { '-' });
        out.push(if exec { 'x' } else { '-' });
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub dir: bool,
    pub size: i64,
    pub mode: String,
    pub modified: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub link: String,
}

pub fn sort_file_entries(entries: &mut [FileEntry]) {
    entries.sort_by(|left, right| {
        left.dir
            .cmp(&right.dir)
            .reverse()
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
    });
}

pub fn parse_list_output(dir: &str, output: &[u8]) -> Vec<FileEntry> {
    let text = String::from_utf8_lossy(output);
    let mut links = BTreeMap::new();
    let mut link_dirs = BTreeSet::new();
    let mut files = Vec::new();
    for line in text.split('\n') {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("F|") {
            let parts = rest.splitn(5, '|').collect::<Vec<_>>();
            if parts.len() == 5 {
                files.push(parts);
            }
        } else if let Some(rest) = line.strip_prefix("L|") {
            let parts = rest.splitn(2, '|').collect::<Vec<_>>();
            if parts.len() == 2 {
                links.insert(
                    parts[0].trim_start_matches("./").to_string(),
                    parts[1].to_string(),
                );
            }
        } else if let Some(rest) = line.strip_prefix("D|") {
            link_dirs.insert(rest.trim_start_matches("./").to_string());
        }
    }
    let mut list = Vec::new();
    for parts in files {
        let name = parts[4].trim_start_matches("./").to_string();
        if name.is_empty() || name == "." {
            continue;
        }
        let size = parts[1].parse::<i64>().unwrap_or(0);
        let mtime = parts[3].parse::<i64>().unwrap_or(0);
        let mode = mode_from_stat(parts[0], parts[2]);
        let dir_entry = mode & MODE_DIR != 0 || link_dirs.contains(&name);
        list.push(FileEntry {
            path: posix_join(dir, &name),
            name,
            dir: dir_entry,
            size,
            mode: format_file_mode(mode),
            modified: rfc3339_unix_seconds(mtime),
            link: links
                .get(parts[4].trim_start_matches("./"))
                .cloned()
                .unwrap_or_default(),
        });
        if list.len() >= ARCHIVE_LIST_MAX_ENTRIES {
            break;
        }
    }
    sort_file_entries(&mut list);
    list
}

#[derive(Debug, Clone)]
pub struct TarEntry<'a> {
    pub name: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: usize,
    pub mtime: i64,
    pub typeflag: u8,
    pub linkname: String,
    pub data: &'a [u8],
}

fn tar_string(field: &[u8]) -> String {
    let end = field
        .iter()
        .rposition(|byte| *byte != 0 && *byte != b' ')
        .map(|index| index + 1)
        .unwrap_or(0);
    String::from_utf8_lossy(&field[..end]).into_owned()
}

fn tar_octal(field: &[u8]) -> u64 {
    let text = tar_string(field);
    u64::from_str_radix(text.trim(), 8).unwrap_or(0)
}

pub fn parse_tar_entries(data: &[u8], max_entries: usize, max_bytes: usize) -> Vec<TarEntry<'_>> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset + 512 <= data.len() && entries.len() < max_entries && offset <= max_bytes {
        let header = &data[offset..offset + 512];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let expected = tar_octal(&header[148..156]) as u32;
        let mut checksum = 0u32;
        for (index, byte) in header.iter().enumerate() {
            checksum += if (148..156).contains(&index) {
                b' ' as u32
            } else {
                *byte as u32
            };
        }
        if expected != checksum {
            break;
        }
        let name = tar_string(&header[0..100]);
        let prefix = tar_string(&header[345..500]);
        let name = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let size = tar_octal(&header[124..136]) as usize;
        let body_start = offset + 512;
        let body_end = match body_start.checked_add(size) {
            Some(end) if end <= data.len() => end,
            _ => break,
        };
        entries.push(TarEntry {
            name,
            mode: tar_octal(&header[100..108]) as u32,
            uid: tar_octal(&header[108..116]) as u32,
            gid: tar_octal(&header[116..124]) as u32,
            size,
            mtime: tar_octal(&header[136..148]) as i64,
            typeflag: header[156],
            linkname: tar_string(&header[157..257]),
            data: &data[body_start..body_end],
        });
        let blocks = size.div_ceil(512);
        offset = body_end.saturating_add(blocks.saturating_mul(512) - size);
    }
    entries
}

pub fn entries_from_tar(data: &[u8], root: &str, dir: &str) -> Vec<FileEntry> {
    let prefix = if root == "/" {
        String::new()
    } else {
        posix_base(root)
    };
    let mut list = Vec::new();
    for entry in parse_tar_entries(data, ARCHIVE_LIST_MAX_ENTRIES, ARCHIVE_LIST_MAX_BYTES) {
        let (mut relative, ok) = safe_tar_rel(&entry.name);
        if !ok || relative.is_empty() {
            continue;
        }
        if !prefix.is_empty() {
            if relative == prefix {
                continue;
            }
            if let Some(rest) = relative.strip_prefix(&format!("{prefix}/")) {
                relative = rest.to_string();
            }
        }
        if relative.contains('/') {
            continue;
        }
        let mode = tar_file_mode(entry.mode, entry.typeflag);
        list.push(FileEntry {
            path: posix_join(dir, &relative),
            name: relative,
            dir: entry.typeflag == b'5',
            size: entry.size as i64,
            mode: format_file_mode(mode),
            modified: rfc3339_unix_seconds(entry.mtime),
            link: if entry.typeflag == b'2' {
                entry.linkname.clone()
            } else {
                String::new()
            },
        });
        if list.len() >= ARCHIVE_LIST_MAX_ENTRIES {
            break;
        }
    }
    sort_file_entries(&mut list);
    list
}

pub fn build_file_tar(
    name: &str,
    data: &[u8],
    mode: u32,
    uid: u32,
    gid: u32,
    typeflag: u8,
) -> Vec<u8> {
    let mut header = [0u8; 512];
    write_tar_str(&mut header[0..100], name);
    write_tar_octal(&mut header[100..108], mode as u64);
    write_tar_octal(&mut header[108..116], uid as u64);
    write_tar_octal(&mut header[116..124], gid as u64);
    write_tar_octal(&mut header[124..136], data.len() as u64);
    write_tar_octal(
        &mut header[136..148],
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );
    header[148..156].fill(b' ');
    header[156] = typeflag;
    write_tar_str(&mut header[157..257], "");
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u64 = header.iter().map(|byte| *byte as u64).sum();
    let checksum_text = format!("{checksum:06o}");
    header[148..154].copy_from_slice(checksum_text.as_bytes());
    header[154] = 0;
    header[155] = b' ';
    let mut out = header.to_vec();
    out.extend_from_slice(data);
    let padding = (512 - data.len() % 512) % 512;
    out.resize(out.len() + padding, 0);
    out.extend_from_slice(&[0u8; 1024]);
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in data {
        crc ^= *byte as u32;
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

/// 用未压缩 DEFLATE 块生成标准 gzip 流，避免为目录下载引入额外依赖。
pub fn gzip_store(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
    let chunks = data.chunks(65_535).collect::<Vec<_>>();
    if chunks.is_empty() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    } else {
        for (index, chunk) in chunks.iter().enumerate() {
            let length = chunk.len() as u16;
            out.push(u8::from(index + 1 == chunks.len()));
            out.extend_from_slice(&length.to_le_bytes());
            out.extend_from_slice(&(!length).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

pub fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                let hex = &value[index + 1..index + 3];
                if let Ok(byte) = u8::from_str_radix(hex, 16) {
                    out.push(byte);
                    index += 3;
                } else {
                    out.push(bytes[index]);
                    index += 1;
                }
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartPart {
    pub name: String,
    pub filename: Option<String>,
    pub body: Vec<u8>,
}

pub fn multipart_boundary(content_type: &str) -> Option<String> {
    content_type.split(';').find_map(|part| {
        let (name, value) = part.trim().split_once('=')?;
        if !name.eq_ignore_ascii_case("boundary") {
            return None;
        }
        Some(value.trim().trim_matches('"').to_string())
    })
}

pub fn parse_multipart(body: &[u8], boundary: &str) -> Vec<MultipartPart> {
    let delimiter = format!("--{boundary}");
    let mut parts = Vec::new();
    let mut rest = body;
    while let Some(start) = find_bytes(rest, delimiter.as_bytes()) {
        let after = &rest[start + delimiter.len()..];
        if after.starts_with(b"--") {
            break;
        }
        let Some(header_end) = find_bytes(after, b"\r\n\r\n") else {
            break;
        };
        let header = String::from_utf8_lossy(&after[..header_end]);
        let payload = &after[header_end + 4..];
        let Some(next) = find_bytes(payload, format!("\r\n{delimiter}").as_bytes()) else {
            break;
        };
        let mut name = String::new();
        let mut filename = None;
        for line in header.split("\r\n") {
            if let Some((key, value)) = line.split_once(':') {
                if !key.trim().eq_ignore_ascii_case("content-disposition") {
                    continue;
                }
                for param in value.split(';').skip(1) {
                    let param = param.trim();
                    if let Some(raw) = param.strip_prefix("name=\"") {
                        name = raw.trim_end_matches('"').to_string();
                    } else if let Some(raw) = param.strip_prefix("filename=\"") {
                        filename = Some(raw.trim_end_matches('"').to_string());
                    }
                }
            }
        }
        if !name.is_empty() {
            parts.push(MultipartPart {
                name,
                filename,
                body: payload[..next].to_vec(),
            });
        }
        rest = &payload[next + 2..];
    }
    parts
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn demux_frames(data: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut rest = data;
    let mut frames = Vec::new();
    while rest.len() >= 8 {
        let stream = rest[0];
        if !matches!(stream, 0..=2) || rest[1] != 0 || rest[2] != 0 || rest[3] != 0 {
            return None;
        }
        let size = u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
        if 8 + size > rest.len() {
            return None;
        }
        frames.push((stream, &rest[8..8 + size]));
        rest = &rest[8 + size..];
    }
    if !rest.is_empty() {
        return None;
    }
    Some(frames)
}

pub fn demux(data: &[u8]) -> String {
    let Some(frames) = demux_frames(data) else {
        return String::from_utf8_lossy(data).into_owned();
    };
    let mut out = Vec::new();
    for (_, payload) in frames {
        out.extend_from_slice(payload);
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn demux_split(data: &[u8]) -> (Vec<u8>, Vec<u8>) {
    if data.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let Some(frames) = demux_frames(data) else {
        return (data.to_vec(), Vec::new());
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    for (stream, payload) in frames {
        if stream == 2 {
            stderr.extend_from_slice(payload);
        } else {
            stdout.extend_from_slice(payload);
        }
    }
    (stdout, stderr)
}

pub fn compare_version(left: &str, right: &str) -> i32 {
    let left: Vec<i32> = left
        .split('.')
        .map(|item| item.parse::<i32>().unwrap_or(0))
        .collect();
    let right: Vec<i32> = right
        .split('.')
        .map(|item| item.parse::<i32>().unwrap_or(0))
        .collect();
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        if a > b {
            return 1;
        }
        if a < b {
            return -1;
        }
    }
    0
}

pub fn negotiate_version(max: &str, min: &str) -> String {
    let mut version = DEFAULT_API_VERSION.to_string();
    if !min.is_empty() && compare_version(min, &version) > 0 {
        version = min.to_string();
    }
    if !max.is_empty() && compare_version(max, &version) < 0 {
        version = max.to_string();
    }
    version
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

pub fn ingest_helper_log(input: &str) -> Vec<(LogLevel, String)> {
    input
        .split('\n')
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| !line.is_empty())
        .map(|line| {
            for (prefix, level) in [
                ("[info] ", LogLevel::Info),
                ("[warn] ", LogLevel::Warn),
                ("[error] ", LogLevel::Error),
            ] {
                if let Some(message) = line.strip_prefix(prefix) {
                    return (level, message.to_string());
                }
            }
            (LogLevel::Info, line.to_string())
        })
        .collect()
}

pub fn daemon_platform(arch: &str) -> String {
    let arch = arch.trim().to_lowercase();
    let platform = match arch.as_str() {
        "x86_64" | "amd64" => "amd64",
        "aarch64" | "arm64" => "arm64",
        "armv7l" | "armv7" => "arm/v7",
        "armv6l" | "armv6" => "arm/v6",
        "i386" | "i686" | "x86" => "386",
        other => other,
    };
    if platform.is_empty() {
        "linux/amd64".to_string()
    } else {
        format!("linux/{}", platform)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperState {
    Running,
    Created,
    Restarting,
    Other,
}

pub fn helper_pending(state: HelperState) -> bool {
    matches!(
        state,
        HelperState::Running | HelperState::Created | HelperState::Restarting
    )
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MountBinding {
    pub source: String,
    pub destination: String,
}

pub fn helper_docker_access(
    mounts: &[MountBinding],
    sock: &str,
) -> Result<Vec<String>, DockerError> {
    let sock = posix_clean(sock);
    for mount in mounts {
        let destination = posix_clean(&mount.destination);
        if destination == sock || sock.starts_with(&format!("{}/", destination)) {
            return Ok(vec![format!("{}:{}", mount.source, mount.destination)]);
        }
    }
    Err(DockerError::new(format!(
        "未在 Gately 容器的挂载中找到 Docker 套接字 {}，无法创建升级辅助容器，请在宿主机上执行 docker pull 后重建容器",
        sock
    )))
}

pub fn helper_pending_state(state: &str) -> bool {
    matches!(state, "running" | "created" | "restarting")
}

pub fn helper_log_line(line: &str) -> Option<(&'static str, &str)> {
    for (prefix, level) in [
        ("[info] ", "info"),
        ("[warn] ", "warn"),
        ("[error] ", "error"),
    ] {
        if let Some(message) = line.strip_prefix(prefix) {
            return Some((level, message));
        }
    }
    None
}

pub fn compose_status(total: usize, running: usize) -> &'static str {
    if total > 0 && running == total {
        "running"
    } else if running > 0 {
        "partial"
    } else {
        "stopped"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeCli {
    pub bin: String,
    pub prefix: Vec<String>,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComposeLogPart {
    pub label: String,
    pub text: String,
}

pub fn split_compose_config_files(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

fn compose_labels(item: &Value) -> BTreeMap<String, String> {
    field_string_map(item.get("Labels"))
}

fn compose_container_number(item: &Value) -> i64 {
    compose_labels(item)
        .get(LABEL_COMPOSE_NUMBER)
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

pub fn compose_port_strings(item: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for port in array_items(item.get("Ports")) {
        let private = field_i64(port, "PrivatePort");
        let kind = field_string(port, "Type");
        let public = field_i64(port, "PublicPort");
        let text = if public > 0 {
            format!("{public}→{private}/{kind}")
        } else {
            format!("{private}/{kind}")
        };
        if !out.contains(&text) {
            out.push(text);
        }
    }
    out
}

pub fn sort_compose_containers(items: &[Value], reverse: bool) -> Vec<Value> {
    let mut out = items.to_vec();
    out.sort_by(|left, right| {
        let left_labels = compose_labels(left);
        let right_labels = compose_labels(right);
        let left_service = left_labels
            .get(LABEL_COMPOSE_SERVICE)
            .map(String::as_str)
            .unwrap_or_default();
        let right_service = right_labels
            .get(LABEL_COMPOSE_SERVICE)
            .map(String::as_str)
            .unwrap_or_default();
        if left_service != right_service {
            return if reverse {
                right_service.cmp(left_service)
            } else {
                left_service.cmp(right_service)
            };
        }
        let by_number = compose_container_number(left).cmp(&compose_container_number(right));
        if by_number != std::cmp::Ordering::Equal {
            return if reverse {
                by_number.reverse()
            } else {
                by_number
            };
        }
        field_string(left, "Id").cmp(&field_string(right, "Id"))
    });
    out
}

pub fn aggregate_compose_projects(items: &[Value], is_self: &dyn Fn(&str) -> bool) -> Vec<Value> {
    let mut groups: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for item in items {
        let labels = compose_labels(item);
        let Some(project) = labels
            .get(LABEL_COMPOSE_PROJECT)
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        if labels
            .get(LABEL_COMPOSE_ONEOFF)
            .is_some_and(|value| value.eq_ignore_ascii_case("true"))
        {
            continue;
        }
        groups
            .entry(project.clone())
            .or_default()
            .push(item.clone());
    }
    let mut out = Vec::new();
    for (name, containers) in groups {
        let total = containers.len();
        let mut running = 0usize;
        let mut working_dir = String::new();
        let mut config_files = Vec::new();
        let mut services = Vec::new();
        let mut self_container = false;
        for item in sort_compose_containers(&containers, false) {
            let labels = compose_labels(&item);
            let id = field_string(&item, "Id");
            if working_dir.is_empty() {
                working_dir = labels
                    .get(LABEL_COMPOSE_WORKING_DIR)
                    .cloned()
                    .unwrap_or_default();
            }
            if config_files.is_empty() {
                config_files = labels
                    .get(LABEL_COMPOSE_CONFIG)
                    .map(|value| split_compose_config_files(value))
                    .unwrap_or_default();
            }
            if field_string(&item, "State") == "running" {
                running += 1;
            }
            if is_self(&id) {
                self_container = true;
            }
            services.push(json!({
                "name": labels.get(LABEL_COMPOSE_SERVICE).cloned().unwrap_or_default(),
                "state": field_string(&item, "State"),
                "containerId": id,
                "image": field_string(&item, "Image"),
                "ports": strings_value(compose_port_strings(&item)),
            }));
        }
        let mut view = json!({
            "name": name,
            "workingDir": working_dir,
            "configFiles": strings_value(config_files),
            "status": compose_status(total, running),
            "total": total,
            "running": running,
            "services": Value::Array(services),
            "managed": false,
        });
        if self_container {
            view["self"] = Value::Bool(true);
        }
        out.push(view);
    }
    out
}

pub fn compose_args(project: &str, config_files: &[String], extra: &[String]) -> Vec<String> {
    let mut args = vec!["-p".to_string(), project.to_string()];
    for file in config_files {
        args.push("-f".to_string());
        args.push(file.clone());
    }
    args.extend_from_slice(extra);
    args
}

fn compose_log_time(line: &str) -> Option<(i64, i64)> {
    let end = line.find(' ')?;
    if end == 0 {
        return None;
    }
    let stamp = &line[..end];
    let bytes = stamp.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || !matches!(bytes.last(), Some(b'Z' | b'+' | b'-'))
    {
        return None;
    }
    let seconds = rfc3339_unix(stamp);
    let fraction = stamp[19..]
        .trim_start_matches('.')
        .split(['Z', '+', '-'])
        .next()
        .unwrap_or_default();
    if fraction.is_empty() || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some((seconds, 0));
    }
    let padded = format!("{fraction:0<9}");
    Some((seconds, padded[..9].parse().unwrap_or(0)))
}

pub fn merge_compose_logs(parts: &[ComposeLogPart], limit: usize) -> String {
    let mut all: Vec<(i64, i64, usize, String, String)> = Vec::new();
    let mut sequence = 0usize;
    for part in parts {
        let mut last: Option<(i64, i64)> = None;
        let normalized = part.text.replace("\r\n", "\n");
        for line in normalized.split('\n') {
            if line.is_empty() {
                continue;
            }
            if let Some(time) = compose_log_time(line) {
                last = Some(time);
            }
            let (seconds, nanos) = last.unwrap_or((0, 0));
            all.push((
                seconds,
                nanos,
                sequence,
                part.label.clone(),
                line.to_string(),
            ));
            sequence += 1;
        }
    }
    all.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then_with(|| left.1.cmp(&right.1))
            .then_with(|| left.2.cmp(&right.2))
    });
    if limit > 0 && all.len() > limit {
        let skip = all.len() - limit;
        all.drain(..skip);
    }
    let mut out = String::new();
    for (_, _, _, label, line) in all {
        out.push_str(&label);
        out.push_str(" | ");
        out.push_str(&line);
        out.push('\n');
    }
    out
}

pub fn clean_local_path(path: &str) -> String {
    use std::path::Component;
    let mut out = std::path::PathBuf::new();
    for component in std::path::Path::new(path).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            _ => out.push(component.as_os_str()),
        }
    }
    let text = out.to_string_lossy().into_owned();
    if text.is_empty() {
        ".".to_string()
    } else {
        text
    }
}

pub fn pick_compose_config_file(files: &[String], want: &str) -> Result<String, DockerError> {
    let Some(first) = files.first() else {
        return Err(DockerError::new("项目没有记录配置文件"));
    };
    if want.is_empty() {
        return Ok(clean_local_path(first));
    }
    let wanted = clean_local_path(want);
    for file in files {
        if clean_local_path(file) == wanted {
            return Ok(wanted);
        }
    }
    Err(DockerError::new("该路径不是项目的配置文件"))
}

pub fn clean_compose_project_dir(dir: &str) -> Result<String, DockerError> {
    if dir.contains('\0') || !std::path::Path::new(dir).is_absolute() {
        return Err(DockerError::new("项目目录必须是绝对路径"));
    }
    let cleaned = clean_local_path(dir);
    let path = std::path::Path::new(&cleaned);
    if path.parent().is_none() || path.parent() == Some(path) {
        return Err(DockerError::new("项目目录不能是根目录"));
    }
    Ok(cleaned)
}

pub fn is_managed_compose_project(name: &str, files: &[String], root: &str) -> bool {
    if !valid_compose_name(name) || root.is_empty() {
        return false;
    }
    let dir = clean_local_path(&std::path::Path::new(root).join(name).to_string_lossy());
    if !std::path::Path::new(&dir).is_dir() {
        return false;
    }
    let prefix = format!("{dir}{}", std::path::MAIN_SEPARATOR);
    files
        .iter()
        .all(|file| clean_local_path(file).starts_with(&prefix))
}

pub fn compose_docker_host(host: &str) -> String {
    let normalized = normalize_docker_host(host).unwrap_or_else(|_| host.trim().to_string());
    match normalized.strip_prefix("http://") {
        Some(rest) => format!("tcp://{rest}"),
        None => normalized,
    }
}

pub fn exited_code(status: &str) -> Option<i64> {
    let rest = status.strip_prefix("Exited (")?;
    let end = rest.find(')')?;
    rest[..end].parse::<i64>().ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryContainer {
    pub id: String,
    pub state: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryItem {
    pub label: String,
    pub value: String,
    pub level: String,
}

pub fn build_summary(
    containers: &[SummaryContainer],
    updates: &BTreeMap<String, UpdateInfo>,
) -> Vec<SummaryItem> {
    let mut running = 0;
    let mut stopped = 0;
    let mut bad = 0;
    let mut unhealthy = 0;
    let mut updated = 0;
    for container in containers {
        if updates
            .get(&container.id)
            .is_some_and(|info| info.has_update)
        {
            updated += 1;
        }
        match container.state.as_str() {
            "restarting" | "dead" => bad += 1,
            "running" | "paused" => {
                running += 1;
                if container.status.contains("(unhealthy)") {
                    unhealthy += 1;
                }
            }
            _ => {
                if exited_code(&container.status).is_some_and(|code| code != 0) {
                    bad += 1;
                } else {
                    stopped += 1;
                }
            }
        }
    }
    let level = if bad > 0 || unhealthy > 0 {
        "warn"
    } else {
        "ok"
    };
    let bad_level = if bad > 0 { "warn" } else { "ok" };
    let mut items = vec![
        SummaryItem {
            label: "运行中".to_string(),
            value: format!("{} / {}", running, containers.len()),
            level: level.to_string(),
        },
        SummaryItem {
            label: "已停止".to_string(),
            value: stopped.to_string(),
            level: String::new(),
        },
        SummaryItem {
            label: "异常".to_string(),
            value: bad.to_string(),
            level: bad_level.to_string(),
        },
    ];
    if unhealthy > 0 {
        items.push(SummaryItem {
            label: "健康检查失败".to_string(),
            value: unhealthy.to_string(),
            level: "warn".to_string(),
        });
    }
    if updated > 0 {
        items.push(SummaryItem {
            label: "有更新".to_string(),
            value: updated.to_string(),
            level: "info".to_string(),
        });
    }
    items
}

pub fn disconnected_summary() -> Vec<SummaryItem> {
    vec![SummaryItem {
        label: "状态".to_string(),
        value: "未连接".to_string(),
        level: "info".to_string(),
    }]
}

pub fn short_id(id: &str) -> String {
    if id.chars().count() > 12 {
        id.chars().take(12).collect()
    } else {
        id.to_string()
    }
}

pub fn clean_time(value: &str) -> String {
    if value.starts_with("0001-01-01") {
        String::new()
    } else {
        value.to_string()
    }
}

pub fn dedupe_ids(ids: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    ids.iter()
        .filter(|id| !id.is_empty() && seen.insert((*id).clone()))
        .cloned()
        .collect()
}

/// 创建重建容器时需要额外连接的网络及其用户配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkAttach {
    pub name: String,
    pub endpoint: Value,
}

/// 用旧容器的 inspect 结果构造 Docker `containers/create` 请求。
/// 主网络放在 NetworkingConfig，其余网络由调用方在创建后逐个连接。
pub fn recreate_body(info: &Value) -> Result<(Value, Vec<NetworkAttach>), DockerError> {
    let mut config = info
        .get("Config")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| DockerError::new("容器配置缺失，无法重建"))?;
    let id = field_string(info, "Id");
    if let Some(host) = config.get("Hostname").and_then(Value::as_str) {
        if !host.is_empty() && id.starts_with(host) {
            config.remove("Hostname");
        }
    }
    let mut host_config = info
        .get("HostConfig")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| DockerError::new("容器 HostConfig 缺失，无法重建"))?;
    keep_anonymous_volumes(info, &mut host_config);

    let networks = info
        .get("NetworkSettings")
        .and_then(|value| value.get("Networks"));
    let mut names = object_items(networks)
        .into_iter()
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    names.sort();
    if let Some(mode) = host_config
        .get("NetworkMode")
        .and_then(Value::as_str)
        .filter(|mode| !mode.is_empty())
    {
        if let Some(index) = names.iter().position(|name| name == mode) {
            names.swap(0, index);
        }
    }

    let mut endpoints = Map::new();
    let mut extra = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let network = networks
            .and_then(|value| value.get(name))
            .unwrap_or(&Value::Null);
        let mut endpoint = Map::new();
        let aliases = field_strings(network.get("Aliases"));
        if !aliases.is_empty() {
            endpoint.insert("Aliases".into(), strings_value(aliases));
        }
        if let Some(ipam) = network
            .get("IPAMConfig")
            .filter(|value| value.as_object().is_some_and(|object| !object.is_empty()))
        {
            endpoint.insert("IPAMConfig".into(), ipam.clone());
        }
        let links = field_strings(network.get("Links"));
        if !links.is_empty() {
            endpoint.insert("Links".into(), strings_value(links));
        }
        if index == 0 {
            endpoints.insert(name.clone(), Value::Object(endpoint));
        } else {
            extra.push(NetworkAttach {
                name: name.clone(),
                endpoint: Value::Object(endpoint),
            });
        }
    }

    let mut body = config;
    body.insert("HostConfig".into(), Value::Object(host_config));
    body.insert(
        "NetworkingConfig".into(),
        json!({"EndpointsConfig": endpoints}),
    );
    Ok((Value::Object(body), extra))
}

fn keep_anonymous_volumes(info: &Value, host_config: &mut Map<String, Value>) {
    let mut covered = BTreeSet::new();
    let mut binds = host_config
        .get("Binds")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for bind in &binds {
        if let Some(text) = bind.as_str() {
            let parts = text.split(':').collect::<Vec<_>>();
            if parts.len() >= 2 {
                covered.insert(parts[1].to_string());
            }
        }
    }
    for mount in array_items(host_config.get("Mounts")) {
        if let Some(target) = mount.get("Target").and_then(Value::as_str) {
            if !target.is_empty() {
                covered.insert(target.to_string());
            }
        }
    }
    let mut added = false;
    for mount in array_items(info.get("Mounts")) {
        if field_string(mount, "Type") != "volume" {
            continue;
        }
        let name = field_string(mount, "Name");
        let destination = field_string(mount, "Destination");
        if name.is_empty() || destination.is_empty() || covered.contains(&destination) {
            continue;
        }
        let mut bind = format!("{name}:{destination}");
        if !mount.get("RW").and_then(Value::as_bool).unwrap_or(false) {
            bind.push_str(":ro");
        }
        binds.push(Value::String(bind));
        covered.insert(destination);
        added = true;
    }
    if added {
        host_config.insert("Binds".into(), Value::Array(binds));
    }
}

pub fn container_event_reason(
    kind: &str,
    name: &str,
    id: &str,
    exit_code: Option<&str>,
) -> Option<(LogLevel, String)> {
    let display = if name.is_empty() {
        short_id(id)
    } else {
        name.to_string()
    };
    match kind {
        "oom" => Some((LogLevel::Error, format!("容器内存不足被终止：{}", display))),
        "die" => {
            let code = exit_code.unwrap_or("");
            if code.is_empty() || code == "0" {
                None
            } else {
                Some((LogLevel::Warn, format!("容器异常退出：{}", display)))
            }
        }
        _ => None,
    }
}

pub fn image_update_event(names: &[String]) -> (String, String) {
    let count = names.len();
    let shown = names
        .iter()
        .take(MAX_UPDATE_NAMES)
        .cloned()
        .collect::<Vec<_>>();
    let more = if count > MAX_UPDATE_NAMES {
        format!("等 {} 个", count)
    } else {
        String::new()
    };
    let title = format!("{} 个容器的镜像有新版本", count);
    let mut message = format!("定时检查发现以下容器的镜像有新版本：{}。", shown.join(", "));
    if !more.is_empty() {
        message.push_str(&more);
        message.push('。');
    }
    message.push_str("可在 Docker 页面升级，升级失败会自动回滚");
    (title, message)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TaskItem {
    pub id: String,
    pub state: String,
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub status: String,
    pub error: String,
    pub lines: Vec<String>,
    pub started: SystemTime,
    pub finished: Option<SystemTime>,
    pub cancelling: bool,
    pub items: Vec<TaskItem>,
}

impl Task {
    pub fn new(id: impl Into<String>, kind: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind: kind.into(),
            title: title.into(),
            status: TASK_RUNNING.to_string(),
            error: String::new(),
            lines: Vec::new(),
            started: SystemTime::now(),
            finished: None,
            cancelling: false,
            items: Vec::new(),
        }
    }

    pub fn append_line(&mut self, line: impl Into<String>) {
        self.lines.push(line.into());
        if self.lines.len() > MAX_TASK_LINES {
            let split = self.lines.len() - MAX_TASK_LINES;
            self.lines.drain(..split);
        }
    }

    pub fn finish(&mut self, error: Option<&str>, cancelled: bool, now: SystemTime) {
        self.finished = Some(now);
        self.cancelling = false;
        match (error, cancelled) {
            (Some(err), true) => {
                self.status = TASK_CANCELLED.to_string();
                self.error = String::new();
                self.append_line("任务已中断");
                let _ = err;
            }
            (Some(err), false) => {
                self.status = TASK_ERROR.to_string();
                self.error = err.to_string();
            }
            (None, _) => self.status = TASK_DONE.to_string(),
        }
    }

    pub fn cancel(&mut self) -> Result<(), DockerError> {
        if self.status != TASK_RUNNING {
            return Err(DockerError::new("任务已结束"));
        }
        if !self.cancelling {
            self.cancelling = true;
            self.append_line("已请求中断，正在停止…");
        }
        Ok(())
    }

    pub fn set_items(&mut self, ids: &[String]) {
        self.items = ids
            .iter()
            .map(|id| TaskItem {
                id: id.clone(),
                state: ITEM_PENDING.to_string(),
                error: String::new(),
            })
            .collect();
    }

    pub fn set_item(&mut self, index: usize, state: &str, error: Option<&str>) {
        if let Some(item) = self.items.get_mut(index) {
            item.state = state.to_string();
            item.error = error.unwrap_or("").to_string();
        }
    }

    pub fn mark_pending_skipped(&mut self, reason: &str) {
        for item in &mut self.items {
            if matches!(item.state.as_str(), ITEM_PENDING | ITEM_RUNNING) {
                item.state = ITEM_SKIPPED.to_string();
                item.error = reason.to_string();
            }
        }
    }
}

pub fn prune_tasks(tasks: &mut BTreeMap<String, Task>) {
    if tasks.len() <= MAX_TASKS {
        return;
    }
    let mut removable: Vec<(String, SystemTime)> = tasks
        .iter()
        .filter(|(_, task)| task.status != TASK_RUNNING)
        .map(|(id, task)| (id.clone(), task.started))
        .collect();
    removable.sort_by_key(|left| std::cmp::Reverse(left.1));
    let excess = tasks.len() - MAX_TASKS;
    for (id, _) in removable.into_iter().take(excess) {
        tasks.remove(&id);
    }
}

pub fn cancel_task(tasks: &mut BTreeMap<String, Task>, id: &str) -> Result<Task, DockerError> {
    let task = tasks
        .get_mut(id)
        .ok_or_else(|| DockerError::new("任务不存在"))?;
    task.cancel()?;
    Ok(task.clone())
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct StatsView {
    pub cpu_percent: f64,
    pub mem_usage: i64,
    pub mem_percent: f64,
    pub mem_limit: i64,
    pub net_rx: i64,
    pub net_tx: i64,
    pub block_read: i64,
    pub block_write: i64,
    pub pids: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetCounter {
    pub rx_bytes: i64,
    pub tx_bytes: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockCounter {
    pub op: String,
    pub value: i64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct RawStats {
    pub cpu_delta: i64,
    pub system_cpu_delta: i64,
    pub online_cpus: usize,
    pub percpu: Vec<i64>,
    pub memory: BTreeMap<String, i64>,
    pub limit: i64,
    pub networks: BTreeMap<String, NetCounter>,
    pub blocks: Vec<BlockCounter>,
    pub pids: i64,
}

pub fn round2(value: f64) -> f64 {
    (value * 100.0 + 0.5) as i64 as f64 / 100.0
}

pub fn compute_stats(raw: &RawStats) -> StatsView {
    let mut stats = StatsView {
        mem_limit: raw.limit,
        pids: raw.pids,
        ..StatsView::default()
    };
    if raw.cpu_delta > 0 && raw.system_cpu_delta > 0 {
        let online = if raw.online_cpus > 0 {
            raw.online_cpus
        } else if !raw.percpu.is_empty() {
            raw.percpu.len()
        } else {
            1
        };
        stats.cpu_percent =
            round2(raw.cpu_delta as f64 / raw.system_cpu_delta as f64 * online as f64 * 100.0);
    }
    let usage = raw.memory.get("usage").copied().unwrap_or(0);
    let cache = ["total_inactive_file", "inactive_file", "cache"]
        .iter()
        .find_map(|key| raw.memory.get(*key).copied());
    let usage = match cache {
        Some(cache) if cache < usage => usage - cache,
        _ => usage,
    };
    stats.mem_usage = usage;
    if raw.limit > 0 {
        stats.mem_percent = round2(usage as f64 / raw.limit as f64 * 100.0);
    }
    for network in raw.networks.values() {
        stats.net_rx += network.rx_bytes;
        stats.net_tx += network.tx_bytes;
    }
    for block in &raw.blocks {
        match block.op.to_lowercase().as_str() {
            "read" => stats.block_read += block.value,
            "write" => stats.block_write += block.value,
            _ => {}
        }
    }
    stats
}

pub fn pos(value: i64) -> i64 {
    value.max(0)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageItem {
    pub count: usize,
    pub size: i64,
    pub reclaimable: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnusedVolume {
    pub name: String,
    pub size: i64,
    pub anonymous: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskUsage {
    pub images: UsageItem,
    pub containers: UsageItem,
    pub volumes: UsageItem,
    pub build_cache: UsageItem,
    pub unused_volumes: Vec<UnusedVolume>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DfImage {
    pub containers: usize,
    pub size: i64,
    pub layers_size: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DfContainer {
    pub size_rw: i64,
    pub state: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VolumeUsage {
    pub size: i64,
    pub ref_count: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DfVolume {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub usage: Option<VolumeUsage>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DfBuildCache {
    pub size: i64,
    pub in_use: bool,
    pub shared: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskUsageInput {
    /// `/system/df` 顶层 `LayersSize`：去掉镜像间共享层后的总大小。
    pub layers_size: i64,
    pub images: Vec<DfImage>,
    pub containers: Vec<DfContainer>,
    pub volumes: Vec<DfVolume>,
    pub build_cache: Vec<DfBuildCache>,
}

pub fn disk_usage_from(input: &DiskUsageInput) -> DiskUsage {
    let mut images = UsageItem {
        count: input.images.len(),
        ..UsageItem::default()
    };
    let image_size: i64 = input.images.iter().map(|image| pos(image.size)).sum();
    images.size = if input.layers_size > 0 {
        input.layers_size
    } else {
        image_size
    };
    images.reclaimable = input
        .images
        .iter()
        .filter(|image| image.containers == 0)
        .map(|image| pos(image.size))
        .sum::<i64>()
        .min(images.size);

    let mut containers = UsageItem {
        count: input.containers.len(),
        ..UsageItem::default()
    };
    for container in &input.containers {
        containers.size += pos(container.size_rw);
        if !matches!(
            container.state.as_str(),
            "running" | "paused" | "restarting"
        ) {
            containers.reclaimable += pos(container.size_rw);
        }
    }

    let mut volumes = UsageItem {
        count: input.volumes.len(),
        ..UsageItem::default()
    };
    let mut unused = Vec::new();
    for volume in &input.volumes {
        let Some(usage) = &volume.usage else {
            continue;
        };
        volumes.size += pos(usage.size);
        if usage.ref_count == 0 {
            volumes.reclaimable += pos(usage.size);
            unused.push(UnusedVolume {
                name: volume.name.clone(),
                size: usage.size,
                anonymous: volume.labels.contains_key("com.docker.volume.anonymous"),
            });
        }
    }
    unused.sort_by_key(|left| std::cmp::Reverse(left.size));
    unused.truncate(MAX_UNUSED_VOLUMES);

    let mut build_cache = UsageItem {
        count: input.build_cache.len(),
        ..UsageItem::default()
    };
    for item in &input.build_cache {
        if item.shared {
            continue;
        }
        build_cache.size += pos(item.size);
        if !item.in_use {
            build_cache.reclaimable += pos(item.size);
        }
    }

    DiskUsage {
        images,
        containers,
        volumes,
        build_cache,
        unused_volumes: unused,
    }
}

pub fn prune_endpoint(target: &str, all: bool) -> Option<String> {
    match target {
        "containers" => Some("/containers/prune".to_string()),
        "images" => {
            let value = if all { "false" } else { "true" };
            Some(format!(
                "/images/prune?filters=%7B%22dangling%22%3A%5B%22{}%22%5D%7D",
                value
            ))
        }
        "networks" => Some("/networks/prune".to_string()),
        "volumes" => {
            if all {
                Some("/volumes/prune?filters=%7B%22all%22%3A%5B%22true%22%5D%7D".to_string())
            } else {
                Some("/volumes/prune".to_string())
            }
        }
        "buildcache" => {
            if all {
                Some("/build/prune?all=1".to_string())
            } else {
                Some("/build/prune".to_string())
            }
        }
        _ => None,
    }
}

/// Go `parsePruneResult`：统计所有 `*Deleted` 数组与 `SpaceReclaimed`。
pub fn parse_prune_result(value: &Value) -> (i64, i64) {
    let mut deleted = 0;
    if let Some(object) = value.as_object() {
        for (name, item) in object {
            if name.ends_with("Deleted") {
                deleted += item.as_array().map(Vec::len).unwrap_or(0) as i64;
            }
        }
    }
    let space = value
        .get("SpaceReclaimed")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    (deleted, space)
}

// ---- Engine 原始 JSON → Gately 视图投影 ----

fn field_string(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn map_string(value: &Map<String, Value>, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn field_i64(value: &Value, key: &str) -> i64 {
    value.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn field_bool(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn array_items(value: Option<&Value>) -> &[Value] {
    value
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn object_items(value: Option<&Value>) -> Vec<(&String, &Value)> {
    value
        .and_then(Value::as_object)
        .map(|object| object.iter().collect())
        .unwrap_or_default()
}

fn field_strings(value: Option<&Value>) -> Vec<String> {
    array_items(value)
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

fn field_string_map(value: Option<&Value>) -> BTreeMap<String, String> {
    value
        .and_then(Value::as_object)
        .map(|object| {
            object
                .iter()
                .filter_map(|(key, item)| item.as_str().map(|text| (key.clone(), text.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

fn field_i64_map(value: Option<&Value>) -> BTreeMap<String, i64> {
    value
        .and_then(Value::as_object)
        .map(|object| {
            object
                .iter()
                .filter_map(|(key, item)| {
                    item.as_i64()
                        .or_else(|| item.as_str().and_then(|text| text.parse().ok()))
                        .map(|number| (key.clone(), number))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn strings_value(values: Vec<String>) -> Value {
    Value::Array(values.into_iter().map(Value::String).collect())
}

fn string_map_value(values: BTreeMap<String, String>) -> Value {
    Value::Object(
        values
            .into_iter()
            .map(|(key, value)| (key, Value::String(value)))
            .collect(),
    )
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let shifted = year - if month <= 2 { 1 } else { 0 };
    let era = if shifted >= 0 {
        shifted / 400
    } else {
        (shifted - 399) / 400
    };
    let year_of_era = shifted - era * 400;
    let month_index = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted / 146_097
    } else {
        (shifted - 146_096) / 146_097
    };
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = month_index + if month_index < 10 { 3 } else { -9 };
    (year + if month <= 2 { 1 } else { 0 }, month, day)
}

pub fn system_time_rfc3339(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = duration.as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let mut text = format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        day_seconds / 3_600,
        (day_seconds % 3_600) / 60,
        day_seconds % 60
    );
    let nanos = duration.subsec_nanos();
    if nanos > 0 {
        let fraction = format!("{nanos:09}").trim_end_matches('0').to_string();
        text.push('.');
        text.push_str(&fraction);
    }
    text.push('Z');
    text
}

fn digits(bytes: &[u8], start: usize, len: usize) -> Option<i64> {
    let slice = bytes.get(start..start + len)?;
    if !slice.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let text = std::str::from_utf8(slice).ok()?;
    text.parse().ok()
}

/// Go `time.Parse(time.RFC3339Nano, ...).Unix()` 的秒级等价物，失败时为 0。
pub fn rfc3339_unix(value: &str) -> i64 {
    let bytes = value.as_bytes();
    if bytes.len() < 19 {
        return 0;
    }
    let Some(year) = digits(bytes, 0, 4) else {
        return 0;
    };
    let Some(month) = digits(bytes, 5, 2) else {
        return 0;
    };
    let Some(day) = digits(bytes, 8, 2) else {
        return 0;
    };
    let Some(hour) = digits(bytes, 11, 2) else {
        return 0;
    };
    let Some(minute) = digits(bytes, 14, 2) else {
        return 0;
    };
    let Some(second) = digits(bytes, 17, 2) else {
        return 0;
    };
    let mut seconds =
        days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second;
    if bytes.len() >= 25 && matches!(bytes[19], b'+' | b'-') {
        if let (Some(offset_hour), Some(offset_minute)) =
            (digits(bytes, 20, 2), digits(bytes, 23, 2))
        {
            let offset = offset_hour * 3_600 + offset_minute * 60;
            if bytes[19] == b'-' {
                seconds += offset;
            } else {
                seconds -= offset;
            }
        }
    }
    seconds
}

pub fn compose_version_from_output(output: &str) -> String {
    let mut version = output.trim().strip_prefix('v').unwrap_or(output.trim());
    if let Some(index) = version.find('\n') {
        version = version[..index].trim();
    }
    version.to_string()
}

/// 从 mountinfo/cgroup 文本中提取 64 位十六进制容器 ID。
pub fn extract_container_id(text: &str) -> Option<String> {
    let patterns = ["/containers/", "/docker/", "docker-"];
    let bytes = text.as_bytes();
    for (index, _) in text.char_indices() {
        let Some(pattern) = patterns
            .iter()
            .find(|pattern| text[index..].starts_with(**pattern))
        else {
            continue;
        };
        let start = index + pattern.len();
        let end = start + 64;
        let Some(id) = bytes.get(start..end) else {
            continue;
        };
        if id.iter().all(u8::is_ascii_hexdigit)
            && (end == bytes.len() || !bytes[end].is_ascii_hexdigit())
        {
            return Some(String::from_utf8_lossy(id).into_owned());
        }
    }
    None
}

pub fn mask_env(entry: &str) -> String {
    match entry.split_once('=') {
        Some((key, value)) if !value.is_empty() => format!("{key}={SECRET_MASK}"),
        _ => entry.to_string(),
    }
}

fn mask_env_value(values: Vec<String>) -> Value {
    strings_value(values.iter().map(|value| mask_env(value)).collect())
}

fn mask_string_list(values: Vec<String>) -> Value {
    if values.is_empty() {
        strings_value(values)
    } else {
        strings_value(vec![SECRET_MASK.to_string()])
    }
}

pub fn mask_detail_view(view: &mut Value) {
    let Some(object) = view.as_object_mut() else {
        return;
    };
    let env = field_strings(object.get("env").cloned().as_ref());
    object.insert("env".into(), mask_env_value(env));
    for key in ["command", "entrypoint"] {
        let value = map_string(object, key);
        if !value.is_empty() {
            object.insert(key.into(), Value::String(SECRET_MASK.to_string()));
        }
    }
    let args = field_strings(object.get("args").cloned().as_ref());
    object.insert("args".into(), mask_string_list(args));
}

pub fn mask_image_view(view: &mut Value) {
    let Some(object) = view.as_object_mut() else {
        return;
    };
    let env = field_strings(object.get("env").cloned().as_ref());
    object.insert("env".into(), mask_env_value(env));
    for key in ["cmd", "entrypoint"] {
        let values = field_strings(object.get(key).cloned().as_ref());
        object.insert(key.into(), mask_string_list(values));
    }
    if let Some(layers) = object.get_mut("layers").and_then(Value::as_array_mut) {
        for layer in layers {
            if let Some(item) = layer.as_object_mut() {
                if !map_string(item, "createdBy").is_empty() {
                    item.insert("createdBy".into(), Value::String(SECRET_MASK.to_string()));
                }
            }
        }
    }
}

fn mask_process_commands(titles: Vec<String>, processes: Vec<Vec<String>>) -> Value {
    let column = titles
        .iter()
        .position(|title| title == "CMD" || title == "COMMAND");
    let mut rows = processes;
    if let Some(column) = column {
        for row in &mut rows {
            if let Some(command) = row.get_mut(column) {
                let trimmed = command.trim();
                if let Some((executable, rest)) = trimmed.split_once(' ') {
                    if !rest.trim().is_empty() {
                        *command = format!("{executable} {SECRET_MASK}");
                    }
                }
            }
        }
    }
    json!({
        "titles": titles,
        "processes": rows,
    })
}

pub fn container_name(item: &Value) -> String {
    let names = field_strings(item.get("Names"));
    names
        .first()
        .map(|name| name.trim_start_matches('/').to_string())
        .unwrap_or_else(|| short_id(&field_string(item, "Id")))
}

pub fn update_view(info: &UpdateInfo) -> Value {
    let mut object = Map::new();
    let checked = info
        .checked
        .map(system_time_rfc3339)
        .unwrap_or_else(|| system_time_rfc3339(UNIX_EPOCH));
    object.insert("checked".into(), Value::String(checked));
    object.insert("hasUpdate".into(), Value::Bool(info.has_update));
    if !info.error.is_empty() {
        object.insert("error".into(), Value::String(info.error.clone()));
    }
    if !info.skipped.is_empty() {
        object.insert("skipped".into(), Value::String(info.skipped.clone()));
    }
    Value::Object(object)
}

pub fn build_container_views(
    list: &Value,
    started: &BTreeMap<String, String>,
    busy: &BTreeSet<String>,
    self_prefixes: &BTreeSet<String>,
    updates: &BTreeMap<String, UpdateInfo>,
) -> Vec<Value> {
    let mut views: Vec<(String, String, Value)> = Vec::new();
    for item in array_items(Some(list)) {
        let id = field_string(item, "Id");
        let name = container_name(item);
        let mut ports = Vec::new();
        let mut seen = BTreeSet::new();
        for port in array_items(item.get("Ports")) {
            let private = field_i64(port, "PrivatePort");
            let public = field_i64(port, "PublicPort");
            let protocol = field_string(port, "Type");
            let mut text = format!("{private}/{protocol}");
            if public > 0 {
                text = format!("{public}→{text}");
            }
            if seen.insert(text.clone()) {
                ports.push(text);
            }
        }
        let networks = object_items(item.get("NetworkSettings").and_then(|v| v.get("Networks")))
            .into_iter()
            .map(|(name, _)| name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let labels = field_string_map(item.get("Labels"));
        let mut view = Map::new();
        view.insert("id".into(), Value::String(id.clone()));
        view.insert("name".into(), Value::String(name.clone()));
        view.insert("image".into(), Value::String(field_string(item, "Image")));
        view.insert(
            "imageId".into(),
            Value::String(field_string(item, "ImageID")),
        );
        view.insert("state".into(), Value::String(field_string(item, "State")));
        view.insert("status".into(), Value::String(field_string(item, "Status")));
        view.insert(
            "created".into(),
            Value::Number(field_i64(item, "Created").into()),
        );
        view.insert(
            "started".into(),
            Value::String(started.get(&id).cloned().unwrap_or_default()),
        );
        view.insert("ports".into(), strings_value(ports));
        view.insert("networks".into(), strings_value(networks));
        view.insert(
            "mounts".into(),
            Value::Number(array_items(item.get("Mounts")).len().into()),
        );
        view.insert(
            "project".into(),
            Value::String(
                labels
                    .get("com.docker.compose.project")
                    .cloned()
                    .unwrap_or_default(),
            ),
        );
        view.insert("busy".into(), Value::Bool(busy.contains(&id)));
        view.insert(
            "self".into(),
            Value::Bool(
                self_prefixes
                    .iter()
                    .any(|prefix| !prefix.is_empty() && id.starts_with(prefix)),
            ),
        );
        if let Some(info) = updates.get(&id) {
            view.insert("update".into(), update_view(info));
        }
        views.push((
            labels
                .get("com.docker.compose.project")
                .cloned()
                .unwrap_or_default(),
            name,
            Value::Object(view),
        ));
    }
    views.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    views.into_iter().map(|(_, _, view)| view).collect()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImageDefaults {
    pub cmd: Vec<String>,
    pub entrypoint: Vec<String>,
    pub env: Vec<String>,
    pub user: String,
    pub working_dir: String,
    pub labels: BTreeMap<String, String>,
}

pub fn image_defaults_from_inspect(value: &Value) -> ImageDefaults {
    let config = value.get("Config").unwrap_or(value);
    ImageDefaults {
        cmd: field_strings(config.get("Cmd")),
        entrypoint: field_strings(config.get("Entrypoint")),
        env: field_strings(config.get("Env")),
        user: field_string(config, "User"),
        working_dir: field_string(config, "WorkingDir"),
        labels: field_string_map(config.get("Labels")),
    }
}

pub fn spec_view(spec: &ContainerSpec) -> Value {
    json!({
        "name": spec.name,
        "image": spec.image,
        "pull": spec.pull,
        "autoStart": spec.auto_start,
        "command": spec.command,
        "entrypoint": spec.entrypoint,
        "env": spec.env,
        "ports": spec.ports.iter().map(|port| json!({
            "hostIp": port.host_ip,
            "host": port.host,
            "container": port.container,
            "proto": port.proto,
        })).collect::<Vec<_>>(),
        "volumes": spec.volumes.iter().map(|volume| json!({
            "type": volume.typ,
            "source": volume.source,
            "target": volume.target,
            "readOnly": volume.read_only,
        })).collect::<Vec<_>>(),
        "network": spec.network,
        "networks": spec.networks,
        "ip": spec.ip,
        "aliases": spec.aliases,
        "restart": spec.restart,
        "restartMaxRetries": spec.restart_max_retries,
        "privileged": spec.privileged,
        "capAdd": spec.cap_add,
        "capDrop": spec.cap_drop,
        "devices": spec.devices.iter().map(|device| json!({
            "host": device.host,
            "container": device.container,
            "perm": device.perm,
        })).collect::<Vec<_>>(),
        "user": spec.user,
        "workdir": spec.workdir,
        "hostname": spec.hostname,
        "dns": spec.dns,
        "labels": spec.labels,
        "memoryMB": spec.memory_mb,
        "cpus": spec.cpus,
        "tty": spec.tty,
        "stdinOpen": spec.stdin_open,
    })
}

pub fn spec_from_inspect(info: &Value, image: &ImageDefaults) -> ContainerSpec {
    let config = info.get("Config").unwrap_or(&Value::Null);
    let host = info.get("HostConfig").unwrap_or(&Value::Null);
    let id = field_string(info, "Id");
    let name = field_string(info, "Name")
        .trim_start_matches('/')
        .to_string();
    let mut spec = ContainerSpec {
        name,
        image: field_string(config, "Image"),
        env: field_strings(config.get("Env")),
        ports: Vec::new(),
        volumes: Vec::new(),
        network: String::new(),
        networks: Vec::new(),
        ip: String::new(),
        aliases: Vec::new(),
        restart: field_string(host.get("RestartPolicy").unwrap_or(&Value::Null), "Name"),
        restart_max_retries: field_i64(
            host.get("RestartPolicy").unwrap_or(&Value::Null),
            "MaximumRetryCount",
        ) as i32,
        privileged: field_bool(host, "Privileged"),
        cap_add: field_strings(host.get("CapAdd")),
        cap_drop: field_strings(host.get("CapDrop")),
        devices: Vec::new(),
        user: field_string(config, "User"),
        workdir: field_string(config, "WorkingDir"),
        hostname: field_string(config, "Hostname"),
        dns: field_strings(host.get("Dns")),
        labels: field_string_map(config.get("Labels")),
        tty: field_bool(config, "Tty"),
        stdin_open: field_bool(config, "OpenStdin"),
        command: shell_join(&field_strings(config.get("Cmd"))),
        entrypoint: shell_join(&field_strings(config.get("Entrypoint"))),
        ..ContainerSpec::default()
    };
    if spec.restart.is_empty() {
        spec.restart = "no".to_string();
    }
    if !spec.hostname.is_empty() && !id.is_empty() && id.starts_with(&spec.hostname) {
        spec.hostname.clear();
    }
    if field_i64(host, "Memory") > 0 {
        spec.memory_mb = (field_i64(host, "Memory") >> 20).max(1);
    }
    let nano_cpus = field_i64(host, "NanoCpus");
    if nano_cpus > 0 {
        spec.cpus = nano_cpus as f64 / 1e9;
    }
    if field_strings(config.get("Cmd")) == image.cmd {
        spec.command.clear();
    }
    if field_strings(config.get("Entrypoint")) == image.entrypoint {
        spec.entrypoint.clear();
    }
    if !image.env.is_empty() {
        let inherited: BTreeSet<&String> = image.env.iter().collect();
        spec.env.retain(|entry| !inherited.contains(entry));
    }
    for (key, value) in &image.labels {
        if spec.labels.get(key) == Some(value) {
            spec.labels.remove(key);
        }
    }
    if spec.user == image.user {
        spec.user.clear();
    }
    if spec.workdir == image.working_dir {
        spec.workdir.clear();
    }

    let mut bindings: Vec<(i32, String, String, i32)> = Vec::new();
    for (key, value) in object_items(host.get("PortBindings")) {
        let (port, protocol) = key.split_once('/').unwrap_or((key.as_str(), "tcp"));
        let Ok(container) = port.parse::<i32>() else {
            continue;
        };
        let protocol = if protocol.is_empty() {
            "tcp".to_string()
        } else {
            protocol.to_string()
        };
        for bind in array_items(Some(value)) {
            bindings.push((
                container,
                protocol.clone(),
                field_string(bind, "HostIp"),
                field_i64(bind, "HostPort") as i32,
            ));
        }
    }
    bindings.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    spec.ports = bindings
        .into_iter()
        .map(|(container, protocol, host_ip, host_port)| SpecPort {
            host_ip,
            host: host_port,
            container,
            proto: protocol,
        })
        .collect();

    let mut volumes = Vec::new();
    for mount in array_items(info.get("Mounts")) {
        match field_string(mount, "Type").as_str() {
            "bind" | "volume" => volumes.push(SpecVolume {
                typ: field_string(mount, "Type"),
                source: if field_string(mount, "Type") == "volume" {
                    field_string(mount, "Name")
                } else {
                    field_string(mount, "Source")
                },
                target: field_string(mount, "Destination"),
                read_only: !field_bool(mount, "RW"),
            }),
            _ => {}
        }
    }
    volumes.sort_by(|left, right| left.target.cmp(&right.target));
    spec.volumes = volumes;
    spec.devices = array_items(host.get("Devices"))
        .iter()
        .map(|device| SpecDevice {
            host: field_string(device, "PathOnHost"),
            container: field_string(device, "PathInContainer"),
            perm: field_string(device, "CgroupPermissions"),
        })
        .collect();

    let networks = info
        .get("NetworkSettings")
        .and_then(|value| value.get("Networks"))
        .and_then(Value::as_object);
    let mut names = networks
        .map(|object| object.keys().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    names.sort();
    let network_mode = field_string(host, "NetworkMode");
    let primary = if network_mode == "default" {
        "bridge".to_string()
    } else {
        network_mode.clone()
    };
    let primary = if primary.is_empty() {
        names.first().cloned().unwrap_or_default()
    } else {
        primary
    };
    spec.network = primary.clone();
    spec.networks = names
        .iter()
        .filter(|name| *name != &primary && *name != &network_mode)
        .cloned()
        .collect();
    let endpoint = networks
        .and_then(|object| object.get(&primary))
        .or_else(|| networks.and_then(|object| object.get(&network_mode)));
    if let Some(endpoint) = endpoint {
        spec.aliases = field_strings(endpoint.get("Aliases"))
            .into_iter()
            .filter(|alias| !(alias.len() >= 12 && id.starts_with(alias)))
            .collect();
        let ipam = endpoint.get("IPAMConfig").unwrap_or(&Value::Null);
        let ip = field_string(ipam, "IPv4Address");
        spec.ip = if ip.is_empty() {
            field_string(ipam, "IPv6Address")
        } else {
            ip
        };
    }
    spec
}

pub fn container_detail_from_inspect(info: &Value, image: &ImageDefaults, status: &str) -> Value {
    let config = info.get("Config").unwrap_or(&Value::Null);
    let state = info.get("State").unwrap_or(&Value::Null);
    let spec = spec_from_inspect(info, image);
    let mut view = spec_view(&spec);
    let mut detail_state = field_string(state, "Status");
    if detail_state.is_empty() {
        detail_state = if field_bool(state, "Paused") {
            "paused".to_string()
        } else if field_bool(state, "Restarting") {
            "restarting".to_string()
        } else if field_bool(state, "Running") {
            "running".to_string()
        } else {
            "exited".to_string()
        };
    }
    let detail_status = if status.is_empty() {
        detail_state.clone()
    } else {
        status.to_string()
    };
    let health = state.get("Health").unwrap_or(&Value::Null);
    let labels = field_string_map(config.get("Labels"));
    let mounts = array_items(info.get("Mounts"))
        .iter()
        .map(|mount| {
            json!({
                "type": field_string(mount, "Type"),
                "name": field_string(mount, "Name"),
                "source": field_string(mount, "Source"),
                "destination": field_string(mount, "Destination"),
                "rw": field_bool(mount, "RW"),
            })
        })
        .collect::<Vec<_>>();
    let mut network_names = object_items(
        info.get("NetworkSettings")
            .and_then(|value| value.get("Networks")),
    )
    .into_iter()
    .map(|(name, _)| name.clone())
    .collect::<Vec<_>>();
    network_names.sort();
    let network_details = network_names
        .into_iter()
        .map(|name| {
            let endpoint = info
                .get("NetworkSettings")
                .and_then(|value| value.get("Networks"))
                .and_then(|networks| networks.get(&name))
                .unwrap_or(&Value::Null);
            json!({
                "name": name,
                "ip": field_string(endpoint, "IPAddress"),
                "gateway": field_string(endpoint, "Gateway"),
                "mac": field_string(endpoint, "MacAddress"),
                "aliases": field_strings(endpoint.get("Aliases")),
            })
        })
        .collect::<Vec<_>>();
    if let Some(object) = view.as_object_mut() {
        object.insert("id".into(), Value::String(field_string(info, "Id")));
        object.insert("state".into(), Value::String(detail_state));
        object.insert("status".into(), Value::String(detail_status));
        object.insert(
            "created".into(),
            Value::String(field_string(info, "Created")),
        );
        object.insert(
            "started".into(),
            Value::String(clean_time(&field_string(state, "StartedAt"))),
        );
        object.insert("imageId".into(), Value::String(field_string(info, "Image")));
        object.insert("path".into(), Value::String(field_string(info, "Path")));
        object.insert(
            "args".into(),
            strings_value(field_strings(info.get("Args"))),
        );
        object.insert("mounts".into(), Value::Array(mounts));
        object.insert("networkDetails".into(), Value::Array(network_details));
        object.insert(
            "exitCode".into(),
            Value::Number(field_i64(state, "ExitCode").into()),
        );
        object.insert(
            "restartCount".into(),
            Value::Number(field_i64(info, "RestartCount").into()),
        );
        object.insert(
            "healthStatus".into(),
            Value::String(field_string(health, "Status")),
        );
        object.insert(
            "composeProject".into(),
            Value::String(
                labels
                    .get("com.docker.compose.project")
                    .cloned()
                    .unwrap_or_default(),
            ),
        );
        object.insert(
            "composeService".into(),
            Value::String(
                labels
                    .get("com.docker.compose.service")
                    .cloned()
                    .unwrap_or_default(),
            ),
        );
    }
    view
}

pub fn container_secrets_view(detail: &Value) -> Value {
    let mut secrets = Map::new();
    for key in ["env", "command", "entrypoint", "args"] {
        secrets.insert(
            key.to_string(),
            detail.get(key).cloned().unwrap_or(Value::Null),
        );
    }
    Value::Object(secrets)
}

pub fn build_image_views(images: &Value, containers: &Value) -> Vec<Value> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for container in array_items(Some(containers)) {
        *counts
            .entry(field_string(container, "ImageID"))
            .or_insert(0) += 1;
    }
    let mut views: Vec<(i64, Value)> = Vec::new();
    for image in array_items(Some(images)) {
        let tags = field_strings(image.get("RepoTags"))
            .into_iter()
            .filter(|tag| tag != "<none>:<none>")
            .collect::<Vec<_>>();
        let digests = field_strings(image.get("RepoDigests"))
            .into_iter()
            .filter(|digest| digest != "<none>@<none>")
            .collect::<Vec<_>>();
        let id = field_string(image, "Id");
        let created = field_i64(image, "Created");
        views.push((
            created,
            json!({
                "id": id.clone(),
                "tags": tags,
                "digests": digests,
                "size": field_i64(image, "Size"),
                "created": created,
                "containers": counts.get(&id).copied().unwrap_or(0),
                "dangling": tags_filtered(image).is_empty(),
            }),
        ));
    }
    views.sort_by_key(|(created, _)| std::cmp::Reverse(*created));
    views.into_iter().map(|(_, view)| view).collect()
}

fn tags_filtered(image: &Value) -> Vec<String> {
    field_strings(image.get("RepoTags"))
        .into_iter()
        .filter(|tag| tag != "<none>:<none>")
        .collect()
}

pub fn build_image_detail(inspect: &Value, history: &Value) -> Value {
    let config = inspect.get("Config").unwrap_or(&Value::Null);
    let mut exposed = object_items(config.get("ExposedPorts"))
        .into_iter()
        .map(|(name, _)| name.clone())
        .collect::<Vec<_>>();
    exposed.sort();
    let layers = array_items(Some(history))
        .iter()
        .map(|item| {
            json!({
                "createdBy": field_string(item, "CreatedBy"),
                "size": field_i64(item, "Size"),
                "created": field_i64(item, "Created"),
            })
        })
        .collect::<Vec<_>>();
    json!({
        "id": field_string(inspect, "Id"),
        "tags": field_strings(inspect.get("RepoTags")),
        "size": field_i64(inspect, "Size"),
        "created": rfc3339_unix(&field_string(inspect, "Created")),
        "os": field_string(inspect, "Os"),
        "arch": field_string(inspect, "Architecture"),
        "author": field_string(inspect, "Author"),
        "cmd": field_strings(config.get("Cmd")),
        "entrypoint": field_strings(config.get("Entrypoint")),
        "env": field_strings(config.get("Env")),
        "exposedPorts": exposed,
        "workdir": field_string(config, "WorkingDir"),
        "user": field_string(config, "User"),
        "labels": string_map_value(field_string_map(config.get("Labels"))),
        "layers": layers,
    })
}

pub fn build_network_views(networks: &Value, containers: &Value) -> Vec<Value> {
    let mut by_name: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for container in array_items(Some(containers)) {
        let id = field_string(container, "Id");
        let name = container_name(container);
        for (network, endpoint) in object_items(
            container
                .get("NetworkSettings")
                .and_then(|value| value.get("Networks")),
        ) {
            by_name.entry(network.clone()).or_default().push(json!({
                "id": id,
                "name": name,
                "ip": field_string(endpoint, "IPAddress"),
            }));
        }
    }
    let mut views: Vec<(bool, String, Value)> = Vec::new();
    for network in array_items(Some(networks)) {
        let name = field_string(network, "Name");
        let builtin = matches!(name.as_str(), "bridge" | "host" | "none");
        let mut attached = by_name.remove(&name).unwrap_or_default();
        attached.sort_by(|left, right| {
            field_string(left, "name")
                .cmp(&field_string(right, "name"))
                .then_with(|| field_string(left, "id").cmp(&field_string(right, "id")))
        });
        let ipam = network.get("IPAM").unwrap_or(&Value::Null);
        let config = array_items(ipam.get("Config"))
            .first()
            .cloned()
            .unwrap_or_default();
        views.push((
            builtin,
            name.clone(),
            json!({
                "id": field_string(network, "Id"),
                "name": name,
                "driver": field_string(network, "Driver"),
                "scope": field_string(network, "Scope"),
                "subnet": field_string(&config, "Subnet"),
                "gateway": field_string(&config, "Gateway"),
                "internal": field_bool(network, "Internal"),
                "ipv6": field_bool(network, "EnableIPv6"),
                "builtin": builtin,
                "containers": attached,
            }),
        ));
    }
    views.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(&right.1)));
    views.into_iter().map(|(_, _, view)| view).collect()
}

pub fn parse_volume_usage(value: &Value) -> BTreeMap<String, (i64, i64)> {
    array_items(value.get("Volumes"))
        .iter()
        .filter_map(|volume| {
            let usage = volume.get("UsageData")?;
            Some((
                field_string(volume, "Name"),
                (field_i64(usage, "Size"), field_i64(usage, "RefCount")),
            ))
        })
        .collect()
}

pub fn build_volume_views(
    volumes: &Value,
    usage: &BTreeMap<String, (i64, i64)>,
    containers: &Value,
) -> Vec<Value> {
    let mut used_by: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for container in array_items(Some(containers)) {
        let id = field_string(container, "Id");
        let name = container_name(container);
        let mut seen = BTreeSet::new();
        for mount in array_items(container.get("Mounts")) {
            if field_string(mount, "Type") != "volume" {
                continue;
            }
            let volume = field_string(mount, "Name");
            if volume.is_empty() || !seen.insert(volume.clone()) {
                continue;
            }
            used_by.entry(volume).or_default().push(json!({
                "id": id,
                "name": name,
            }));
        }
    }
    let mut views = Vec::new();
    for volume in array_items(volumes.get("Volumes")) {
        let name = field_string(volume, "Name");
        let mut refs = used_by.remove(&name).unwrap_or_default();
        refs.sort_by(|left, right| {
            field_string(left, "name")
                .cmp(&field_string(right, "name"))
                .then_with(|| field_string(left, "id").cmp(&field_string(right, "id")))
        });
        let mut ref_count = refs.len() as i64;
        let mut size = -1;
        if let Some((usage_size, usage_refs)) = usage.get(&name) {
            size = *usage_size;
            if *usage_refs >= 0 && *usage_refs > ref_count {
                ref_count = *usage_refs;
            }
        }
        views.push((
            name.clone(),
            json!({
                "name": name,
                "driver": field_string(volume, "Driver"),
                "mountpoint": field_string(volume, "Mountpoint"),
                "created": field_string(volume, "CreatedAt"),
                "size": size,
                "refCount": ref_count,
                "usedBy": refs,
                "labels": string_map_value(field_string_map(volume.get("Labels"))),
            }),
        ));
    }
    views.sort_by(|left, right| left.0.cmp(&right.0));
    views.into_iter().map(|(_, view)| view).collect()
}

pub fn build_info_view(info: &Value, version: &Value, compose: (bool, String)) -> Value {
    let registry = info.get("RegistryConfig").unwrap_or(&Value::Null);
    json!({
        "version": field_string(info, "ServerVersion"),
        "apiVersion": field_string(version, "ApiVersion"),
        "os": field_string(info, "OSType"),
        "arch": field_string(info, "Architecture"),
        "kernel": field_string(info, "KernelVersion"),
        "name": field_string(info, "Name"),
        "cpus": field_i64(info, "NCPU"),
        "memTotal": field_i64(info, "MemTotal"),
        "storageDriver": field_string(info, "Driver"),
        "rootDir": field_string(info, "DockerRootDir"),
        "containers": {
            "total": field_i64(info, "Containers"),
            "running": field_i64(info, "ContainersRunning"),
            "paused": field_i64(info, "ContainersPaused"),
            "stopped": field_i64(info, "ContainersStopped"),
        },
        "images": field_i64(info, "Images"),
        "composeCli": compose.0,
        "composeCliVersion": compose.1,
        "daemonMirrors": field_strings(registry.get("Mirrors")),
    })
}

pub fn parse_raw_stats(value: &Value) -> RawStats {
    let cpu = value.get("cpu_stats").unwrap_or(&Value::Null);
    let previous = value.get("precpu_stats").unwrap_or(&Value::Null);
    let memory = value.get("memory_stats").unwrap_or(&Value::Null);
    let network = value.get("networks").unwrap_or(&Value::Null);
    let block = value.get("blkio_stats").unwrap_or(&Value::Null);
    let pids = value.get("pids_stats").unwrap_or(&Value::Null);
    let total = cpu.get("cpu_usage").unwrap_or(&Value::Null);
    let previous_total = previous.get("cpu_usage").unwrap_or(&Value::Null);
    let mut memory_stats = field_i64_map(memory.get("stats"));
    memory_stats.insert("usage".to_string(), field_i64(memory, "usage"));
    RawStats {
        cpu_delta: field_i64(total, "total_usage") - field_i64(previous_total, "total_usage"),
        system_cpu_delta: field_i64(cpu, "system_cpu_usage")
            - field_i64(previous, "system_cpu_usage"),
        online_cpus: field_i64(cpu, "online_cpus").max(0) as usize,
        percpu: array_items(total.get("percpu_usage"))
            .iter()
            .filter_map(Value::as_i64)
            .collect(),
        memory: memory_stats,
        limit: field_i64(memory, "limit"),
        networks: object_items(Some(network))
            .into_iter()
            .map(|(name, item)| {
                (
                    name.clone(),
                    NetCounter {
                        rx_bytes: field_i64(item, "rx_bytes"),
                        tx_bytes: field_i64(item, "tx_bytes"),
                    },
                )
            })
            .collect(),
        blocks: array_items(block.get("io_service_bytes_recursive"))
            .iter()
            .map(|item| BlockCounter {
                op: field_string(item, "op"),
                value: field_i64(item, "value"),
            })
            .collect(),
        pids: field_i64(pids, "current"),
    }
}

pub fn stats_view_value(stats: &StatsView) -> Value {
    json!({
        "cpuPercent": stats.cpu_percent,
        "memUsage": stats.mem_usage,
        "memLimit": stats.mem_limit,
        "memPercent": stats.mem_percent,
        "netRx": stats.net_rx,
        "netTx": stats.net_tx,
        "blockRead": stats.block_read,
        "blockWrite": stats.block_write,
        "pids": stats.pids,
    })
}

pub fn parse_process_view(value: &Value, masked: bool) -> Value {
    let titles = field_strings(value.get("Titles"));
    let processes = array_items(value.get("Processes"))
        .iter()
        .map(|row| {
            array_items(Some(row))
                .iter()
                .map(|item| item.as_str().unwrap_or_default().to_string())
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    if masked {
        mask_process_commands(titles, processes)
    } else {
        json!({
            "titles": titles,
            "processes": processes,
        })
    }
}

pub fn parse_disk_usage_input(value: &Value) -> DiskUsageInput {
    DiskUsageInput {
        layers_size: field_i64(value, "LayersSize"),
        images: array_items(value.get("Images"))
            .iter()
            .map(|item| DfImage {
                containers: field_i64(item, "Containers").max(0) as usize,
                size: field_i64(item, "Size"),
                layers_size: 0,
            })
            .collect(),
        containers: array_items(value.get("Containers"))
            .iter()
            .map(|item| DfContainer {
                size_rw: field_i64(item, "SizeRw"),
                state: field_string(item, "State"),
            })
            .collect(),
        volumes: array_items(value.get("Volumes"))
            .iter()
            .map(|item| {
                let usage = item.get("UsageData").map(|data| VolumeUsage {
                    size: field_i64(data, "Size"),
                    ref_count: field_i64(data, "RefCount").max(0) as usize,
                });
                DfVolume {
                    name: field_string(item, "Name"),
                    labels: field_string_map(item.get("Labels")),
                    usage,
                }
            })
            .collect(),
        build_cache: array_items(value.get("BuildCache"))
            .iter()
            .map(|item| DfBuildCache {
                size: field_i64(item, "Size"),
                in_use: field_bool(item, "InUse"),
                shared: field_bool(item, "Shared"),
            })
            .collect(),
    }
}

fn usage_view(item: &UsageItem) -> Value {
    json!({
        "count": item.count,
        "size": item.size,
        "reclaimable": item.reclaimable,
    })
}

pub fn disk_usage_view(usage: &DiskUsage, disk: Option<&Value>) -> Value {
    let mut view = json!({
        "images": usage_view(&usage.images),
        "containers": usage_view(&usage.containers),
        "volumes": usage_view(&usage.volumes),
        "buildCache": usage_view(&usage.build_cache),
        "unusedVolumes": usage.unused_volumes.iter().map(|item| json!({
            "name": item.name,
            "size": item.size,
            "anonymous": item.anonymous,
        })).collect::<Vec<_>>(),
    });
    if let Some(disk) = disk {
        view.as_object_mut()
            .expect("disk usage object")
            .insert("disk".into(), disk.clone());
    }
    view
}

fn routes_tasks() -> Vec<Route> {
    vec![
        Route::new("GET", "tasks"),
        Route::new("GET", "tasks/{id}"),
        Route::new("POST", "tasks/{id}/cancel"),
        Route::new("DELETE", "tasks"),
    ]
}

fn routes_resources() -> Vec<Route> {
    vec![
        Route::new("GET", "images"),
        Route::new("POST", "images/pull"),
        Route::new("POST", "images/push"),
        Route::new("POST", "images/search"),
        Route::new("POST", "images/load"),
        Route::new("POST", "images/build"),
        Route::new("GET", "images/{id}"),
        Route::new("POST", "images/{id}/tag"),
        Route::new("DELETE", "images/{id}"),
        Route::new("GET", "images/{id}/export"),
        Route::new("GET", "networks"),
        Route::new("POST", "networks"),
        Route::new("DELETE", "networks/{id}"),
        Route::new("POST", "networks/{id}/connect"),
        Route::new("POST", "networks/{id}/disconnect"),
        Route::new("GET", "volumes"),
        Route::new("POST", "volumes"),
        Route::new("DELETE", "volumes/{name}"),
        Route::new("GET", "volumes/{name}/export"),
        Route::new("POST", "volumes/{name}/import"),
        Route::new("GET", "compose/projects"),
        Route::new("POST", "compose/projects"),
        Route::new("POST", "compose/{project}/up"),
        Route::new("POST", "compose/{project}/pull"),
        Route::new("POST", "compose/{project}/{action}"),
        Route::new("GET", "compose/{project}/config"),
        Route::new("PUT", "compose/{project}/config"),
        Route::new("GET", "compose/{project}/logs"),
        Route::new("DELETE", "compose/{project}"),
    ]
}

fn routes_system() -> Vec<Route> {
    vec![
        Route::new("GET", "info"),
        Route::new("GET", "disk-usage"),
        Route::new("POST", "prune"),
        Route::new("GET", "settings"),
        Route::new("PUT", "settings"),
        Route::new("GET", "settings/secrets"),
    ]
}

fn routes_containers() -> Vec<Route> {
    vec![
        Route::new("GET", "containers"),
        Route::new("POST", "containers"),
        Route::new("POST", "containers/check-all"),
        Route::new("POST", "containers/upgrade-batch"),
        Route::new("POST", "images/upgrade-check"),
        Route::new("GET", "containers/{id}"),
        Route::new("GET", "containers/{id}/secrets"),
        Route::new("DELETE", "containers/{id}"),
        Route::new("POST", "containers/{id}/edit"),
        Route::new("POST", "containers/{id}/rename"),
        Route::new("POST", "containers/{id}/commit"),
        Route::new("POST", "containers/{id}/check"),
        Route::new("POST", "containers/{id}/upgrade"),
        Route::new("POST", "containers/{id}/{action}"),
        Route::new("GET", "containers/{id}/logs"),
        Route::new("GET", "containers/{id}/stats"),
        Route::new("GET", "containers/{id}/processes"),
    ]
}

fn routes_files() -> Vec<Route> {
    vec![
        Route::new("GET", "containers/{id}/files/list"),
        Route::new("GET", "containers/{id}/files/read"),
        Route::new("GET", "containers/{id}/files/download"),
        Route::new("POST", "containers/{id}/files/write"),
        Route::new("POST", "containers/{id}/files/mkdir"),
        Route::new("POST", "containers/{id}/files/rename"),
        Route::new("POST", "containers/{id}/files/upload"),
        Route::new("DELETE", "containers/{id}/files"),
    ]
}

/// 对应 Go `Module.Routes`，注册顺序与 Go 一致，共 65 条模块路由。
pub fn routes() -> Vec<Route> {
    let mut all = routes_tasks();
    all.extend(routes_resources());
    all.extend(routes_system());
    all.extend(routes_containers());
    all.extend(routes_files());
    all.push(Route::new("GET", "containers/{id}/exec"));
    all
}

// 运行时 Module、配置持久化与任务管理位于 `runtime.rs`。

#[cfg(test)]
mod tests {
    use super::*;
    use gately_module::Module as _;

    fn registry(server: &str, username: &str, password: &str) -> Registry {
        Registry {
            server: server.to_string(),
            username: username.to_string(),
            password: password.to_string(),
        }
    }

    #[test]
    fn settings_merge_mask_and_host_validation() {
        let old = Settings {
            registries: vec![
                registry("GHCR.io", "u1", "secret"),
                registry("https://index.docker.io/v1/", "h", "hp"),
            ],
            ..Settings::default()
        };
        let incoming = Settings {
            host: " tcp://docker:2375 ".to_string(),
            mirrors: vec![
                " a.com ".to_string(),
                String::new(),
                "a.com".to_string(),
                "b.com".to_string(),
            ],
            registries: vec![
                registry("", "bad", "x"),
                registry(" ghcr.io ", "u3", SECRET_MASK),
                registry("https://index.docker.io/v1/", "h", "hp"),
                registry("new.io", "n", ""),
                registry("GHCR.IO", "u4", "new"),
            ],
            proxy: " DIRECT ".to_string(),
            auto_check_hours: -5,
        };
        let merged = merge_settings(&old, &incoming);
        assert_eq!(merged.host, "tcp://docker:2375");
        assert_eq!(merged.proxy, "direct");
        assert_eq!(merged.auto_check_hours, 0);
        assert_eq!(merged.mirrors, vec!["a.com", "b.com"]);
        assert_eq!(merged.registries.len(), 3);
        assert_eq!(merged.registries[0], registry("GHCR.IO", "u4", "new"));
        assert_eq!(
            merged.registries[1],
            registry("https://index.docker.io/v1/", "h", "hp")
        );
        assert_eq!(merged.registries[2], registry("new.io", "n", ""));
        let masked = mask_settings(&merged);
        assert_eq!(masked.registries[0].password, SECRET_MASK);
        assert_eq!(masked.registries[2].password, "");

        let legacy = merge_settings(
            &old,
            &Settings {
                registries: vec![registry("GHCR.io", "u", LEGACY_SECRET_MASK)],
                ..Settings::default()
            },
        );
        assert_eq!(legacy.registries[0].password, "secret");
        assert_eq!(
            normalize_docker_host("").unwrap(),
            "unix:///var/run/docker.sock"
        );
        assert!(normalize_docker_host("ftp://x").is_err());
    }

    #[test]
    fn proxy_rules_match_go() {
        assert!(!proxy_active("", None));
        assert!(!proxy_active("direct", Some("http://p")));
        assert!(!proxy_active("DIRECT", None));
        assert!(proxy_active("http://127.0.0.1:7890", None));
        assert!(proxy_active("socks5://u:p@h:1080", None));
        assert!(!proxy_active("update", None));
        assert!(proxy_active(" UPDATE ", Some("http://127.0.0.1:7890")));
    }

    #[test]
    fn shell_split_and_join_match_go_cases() {
        let cases = [
            ("nginx -g 'daemon off;'", vec!["nginx", "-g", "daemon off;"]),
            ("a \"b c\" d\\ e", vec!["a", "b c", "d e"]),
            ("echo \"\"", vec!["echo", ""]),
            (
                "sh -c \"echo \\\"hi\\\" \\$HOME\"",
                vec!["sh", "-c", "echo \"hi\" $HOME"],
            ),
            ("'it'\\''s'", vec!["it's"]),
            ("\"a\\nb\"", vec!["a\\nb"]),
            ("a \\\n b", vec!["a", "b"]),
            ("a\nb", vec!["a", "b"]),
            ("a'b c'd", vec!["ab cd"]),
        ];
        for (input, expected) in cases {
            assert_eq!(
                shell_split(input).unwrap(),
                expected.into_iter().map(str::to_string).collect::<Vec<_>>(),
                "输入 {:?}",
                input
            );
        }
        assert_eq!(shell_split("  \t ").unwrap(), Vec::<String>::new());
        assert_eq!(shell_split("a 'b").unwrap_err().0, "引号未闭合");
        assert_eq!(shell_split("\"unclosed").unwrap_err().0, "引号未闭合");
        assert_eq!(
            shell_join(&["nginx".into(), "-g".into(), "daemon off;".into()]),
            "nginx -g 'daemon off;'"
        );
        let args = vec![
            "echo".to_string(),
            String::new(),
            "it's".to_string(),
            "a\"b".into(),
            "$HOME".into(),
            "x y".into(),
        ];
        assert_eq!(shell_split(&shell_join(&args)).unwrap(), args);
    }

    #[test]
    fn references_registry_and_mirror_rules() {
        assert_eq!(
            split_ref("nginx"),
            ("nginx".to_string(), "latest".to_string())
        );
        assert_eq!(
            split_ref("registry.local:5000/app:v2"),
            ("registry.local:5000/app".to_string(), "v2".to_string())
        );
        assert_eq!(
            split_ref("ghcr.io/a/b@sha256:abcdef0123"),
            ("ghcr.io/a/b@sha256:abcdef0123".to_string(), String::new())
        );
        assert_eq!(registry_host("nginx"), "docker.io");
        assert_eq!(registry_host("library/nginx"), "docker.io");
        assert_eq!(registry_host("GHCR.io/a/b"), "ghcr.io");
        assert_eq!(registry_host("localhost:5000/x"), "localhost:5000");
        assert_eq!(
            normalize_registry("https://Registry.Example.com/v2/"),
            "registry.example.com"
        );
        assert_eq!(
            normalize_ref("nginx"),
            ("library/nginx".into(), "latest".into(), true)
        );
        assert_eq!(
            normalize_ref("docker.io/user/app:1.2"),
            ("user/app".into(), "1.2".into(), true)
        );
        assert_eq!(
            mirror_image_ref("https://docker.m.daocloud.io/", "nginx:1.27"),
            ("docker.m.daocloud.io/library/nginx:1.27".into(), true)
        );
        assert_eq!(
            mirror_image_ref("mirror.local", "ghcr.io/a/b@sha256:x"),
            (String::new(), false)
        );
        assert_eq!(
            original_name("index.docker.io/user/app:v1"),
            ("user/app".into(), "v1".into())
        );
    }

    #[test]
    fn image_helpers_format_like_go() {
        assert_eq!(human_bytes(0), "0B");
        assert_eq!(human_bytes(999), "999B");
        assert_eq!(human_bytes(1000), "1kB");
        assert_eq!(human_bytes(12_300_000), "12.3MB");
        assert_eq!(human_bytes(45_000_000), "45MB");
        assert_eq!(human_bytes(2_500_000_000), "2.5GB");

        let message = JsonMessage {
            status: "Downloading".into(),
            id: "abc".into(),
            progress: ProgressDetail {
                current: 12_300_000,
                total: 45_000_000,
            },
            ..JsonMessage::default()
        };
        assert_eq!(
            format_pull_message(&message),
            (
                "abc".into(),
                "layer abc: Downloading 12.3MB/45MB".into(),
                true
            )
        );
        let pulling = JsonMessage {
            status: "Pulling from library/nginx".into(),
            id: "latest".into(),
            ..JsonMessage::default()
        };
        assert_eq!(
            format_pull_message(&pulling),
            (
                String::new(),
                "Pulling from library/nginx:latest".into(),
                false
            )
        );
        assert_eq!(build_output_lines("a\r\n \nb \t"), vec!["a", "b \t"]);
        assert_eq!(safe_filename("sha256_foo/bar:baz"), "foo_bar_baz");
        assert_eq!(safe_filename(""), "image");
        assert_eq!(esc_path("library/nginx:1.27"), "library/nginx:1.27");
        assert_eq!(
            content_disposition("a b.txt"),
            "attachment; filename*=UTF-8''a%20b.txt"
        );
    }

    #[test]
    fn spec_validation_covers_go_constraints() {
        let mut spec = ContainerSpec {
            name: " web-1 ".into(),
            image: " nginx:1.27 ".into(),
            restart: "on-failure".into(),
            restart_max_retries: 3,
            memory_mb: 256,
            cpus: 1.5,
            ip: "127.0.0.1".into(),
            ..ContainerSpec::default()
        };
        validate_spec(&mut spec).unwrap();
        assert_eq!(spec.name, "web-1");
        assert_eq!(spec.image, "nginx:1.27");
        assert!(valid_container_name("A.b_1"));
        assert!(!valid_container_name("-bad"));
        assert!(valid_compose_name("web_app-1"));
        assert!(!valid_compose_name("Web"));

        let cases: Vec<ContainerSpec> = vec![
            ContainerSpec::default(),
            ContainerSpec {
                name: "-bad".into(),
                image: "nginx".into(),
                ..ContainerSpec::default()
            },
            ContainerSpec {
                image: "nginx".into(),
                restart: "sometimes".into(),
                ..ContainerSpec::default()
            },
            ContainerSpec {
                image: "nginx".into(),
                restart_max_retries: -1,
                ..ContainerSpec::default()
            },
            ContainerSpec {
                image: "nginx".into(),
                cpus: -1.0,
                ..ContainerSpec::default()
            },
            ContainerSpec {
                image: "nginx".into(),
                ip: "999.1.1.1".into(),
                ..ContainerSpec::default()
            },
        ];
        for mut case in cases {
            assert!(validate_spec(&mut case).is_err());
        }
    }

    #[test]
    fn ports_volumes_networks_and_bind_parts_validate() {
        let ports = vec![
            SpecPort {
                host_ip: "127.0.0.1".into(),
                host: 8080,
                container: 80,
                proto: "tcp".into(),
            },
            SpecPort {
                host: 8080,
                container: 53,
                proto: "udp".into(),
                ..SpecPort::default()
            },
        ];
        validate_ports(&ports).unwrap();
        assert_eq!(
            validate_ports(&[SpecPort {
                host: 0,
                container: 70000,
                proto: String::new(),
                ..SpecPort::default()
            }])
            .unwrap_err()
            .0,
            "容器端口 70000 无效"
        );
        assert!(validate_ports(&[
            SpecPort {
                host: 80,
                container: 80,
                proto: "sctp".into(),
                ..SpecPort::default()
            },
            SpecPort {
                host: 80,
                container: 81,
                proto: "sctp".into(),
                ..SpecPort::default()
            },
        ])
        .is_err());
        assert!(validate_ports(&[SpecPort {
            host: 80,
            container: 80,
            proto: "icmp".into(),
            ..SpecPort::default()
        }])
        .is_err());

        let volumes = vec![SpecVolume {
            typ: "bind".into(),
            source: "/data".into(),
            target: "/data".into(),
            read_only: true,
        }];
        validate_volumes(&volumes).unwrap();
        assert!(validate_volumes(&[SpecVolume {
            source: "data".into(),
            target: "relative".into(),
            ..SpecVolume::default()
        }])
        .is_err());
        assert!(validate_volumes(&[SpecVolume {
            typ: "nfs".into(),
            source: "x".into(),
            target: "/x".into(),
            ..SpecVolume::default()
        }])
        .is_err());

        assert_eq!(network_mode("default"), "bridge");
        assert!(no_endpoint_mode("host"));
        assert!(no_endpoint_mode("container:abc"));
        let mut network_spec = ContainerSpec {
            image: "nginx".into(),
            network: "host".into(),
            ports: vec![SpecPort {
                host: 80,
                container: 80,
                proto: "tcp".into(),
                ..SpecPort::default()
            }],
            ..ContainerSpec::default()
        };
        assert!(validate_network_attachments(&network_spec).is_err());
        network_spec.ports.clear();
        validate_network_attachments(&network_spec).unwrap();

        assert_eq!(
            bind_parts("/data:/data:ro,z"),
            ("/data".into(), "/data".into(), "ro,z".into())
        );
        assert_eq!(
            bind_parts("vol"),
            (String::new(), "vol".into(), String::new())
        );
        assert!(has_option("ro,z", "z"));
        assert!(!has_option("ro, z", "z"));
    }

    #[test]
    fn container_path_and_archive_safety() {
        assert_eq!(
            clean_container_path("/etc/../root/./x/").unwrap(),
            "/root/x"
        );
        assert_eq!(clean_container_path("//a///b").unwrap(), "/a/b");
        assert_eq!(clean_container_path("/../..").unwrap(), "/");
        assert_eq!(clean_container_path("").unwrap_err().0, "路径不能为空");
        assert_eq!(
            clean_container_path("relative").unwrap_err().0,
            "路径必须是容器内的绝对路径"
        );
        assert_eq!(
            clean_container_path("a\0b").unwrap_err().0,
            "路径包含非法字符"
        );

        assert_eq!(safe_tar_rel("etc/hosts"), ("etc/hosts".into(), true));
        assert_eq!(safe_tar_rel("./etc/"), ("etc".into(), true));
        assert_eq!(safe_tar_rel("/abs/x"), ("abs/x".into(), true));
        assert_eq!(safe_tar_rel("./"), (String::new(), true));
        for bad in ["../evil", "a/../../b", "a/b/../c", ".."] {
            assert_eq!(safe_tar_rel(bad), (String::new(), false));
        }
        assert_eq!(
            safe_tar_rel("normal/..name"),
            ("normal/..name".into(), true)
        );

        assert_eq!(upload_file_name("C:\\dir\\b.txt").unwrap(), "b.txt");
        assert_eq!(upload_file_name("../../c").unwrap(), "c");
        assert!(upload_file_name("").is_err());
        assert!(upload_file_name("a/..").is_err());
        assert_eq!(
            trim_partial_rune("你好".as_bytes()[..4].to_vec()),
            "你".as_bytes()
        );
    }

    #[test]
    fn file_archive_helpers_match_go_shapes() {
        let stat_json = serde_json::json!({
            "name": "etc",
            "size": 4096,
            "mode": MODE_DIR | 0o755,
            "mtime": "2026-01-01T00:00:00Z",
            "linkTarget": ""
        })
        .to_string();
        let encoded = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            stat_json.as_bytes(),
        );
        let stat = parse_path_stat(&encoded).expect("path stat");
        assert!(path_stat_is_dir(&stat));
        assert_eq!(format_file_mode(MODE_DIR | 0o755), "drwxr-xr-x");
        assert_eq!(format_file_mode(0o640), "-rw-r-----");

        let output = b"F|directory|0|755|1767225600|./sub\nF|regular file|12|640|1767225600|./hosts\nL|./alias|hosts\nD|./alias\n";
        let entries = parse_list_output("/etc", output);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "sub");
        assert!(entries[0].dir);
        assert_eq!(entries[1].path, "/etc/hosts");
        assert_eq!(entries[1].mode, "-rw-r-----");
        assert_eq!(entries[1].size, 12);

        let archive = build_file_tar("hosts", b"x", 0o640, 1000, 1001, b'0');
        let parsed = parse_tar_entries(&archive, 4, 64 * 1024);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "hosts");
        assert_eq!(parsed[0].uid, 1000);
        assert_eq!(parsed[0].gid, 1001);
        assert_eq!(parsed[0].data, b"x");

        let gz = gzip_store(b"hello");
        assert_eq!(&gz[..3], &[0x1f, 0x8b, 8]);
        assert!(gz.windows(5).any(|window| window == b"hello"));
        assert_eq!(
            u32::from_le_bytes(gz[gz.len() - 4..].try_into().unwrap()),
            5
        );

        let body = b"--X\r\nContent-Disposition: form-data; name=\"path\"\r\n\r\n/etc\r\n--X\r\nContent-Disposition: form-data; name=\"file\"; filename=\"evil.txt\"\r\n\r\nuploaded\r\n--X--\r\n";
        let parts = parse_multipart(body, "X");
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].body, b"/etc");
        assert_eq!(parts[1].filename.as_deref(), Some("evil.txt"));
        assert_eq!(parts[1].body, b"uploaded");
        assert_eq!(percent_decode("%2Fetc%2Fhosts"), "/etc/hosts");
    }

    #[test]
    fn docker_log_demux_and_versions() {
        let data = b"plain tty output";
        assert_eq!(demux(data), "plain tty output");
        assert_eq!(demux_split(&[]), (Vec::new(), Vec::new()));
        let mut stream = Vec::new();
        for (channel, text) in [(1u8, "out1\n"), (2, "err\n"), (1, "out2")] {
            stream.push(channel);
            stream.extend_from_slice(&[0, 0, 0]);
            stream.extend_from_slice(&(text.len() as u32).to_be_bytes());
            stream.extend_from_slice(text.as_bytes());
        }
        let (stdout, stderr) = demux_split(&stream);
        assert_eq!(stdout, b"out1\nout2");
        assert_eq!(stderr, b"err\n");
        assert_eq!(demux(&stream), "out1\nerr\nout2");

        assert_eq!(compare_version("1.41", "1.4"), 1);
        assert_eq!(compare_version("1.4", "1.41"), -1);
        assert_eq!(compare_version("1.41.0", "1.41"), 0);
        assert_eq!(negotiate_version("1.52", "1.44"), "1.44");
        assert_eq!(negotiate_version("1.45", "1.24"), "1.41");
        assert_eq!(negotiate_version("1.40", "1.12"), "1.40");
        assert_eq!(negotiate_version("", ""), "1.41");
    }

    #[test]
    fn compose_project_rules_match_go_contract() {
        assert_eq!(
            split_compose_config_files(" a.yml, , b.yml "),
            vec!["a.yml", "b.yml"]
        );
        let mk = |id: &str, project: &str, service: &str, state: &str, number: i64| {
            json!({
                "Id": id,
                "Names": [format!("/{project}-{service}-{number}")],
                "Image": format!("{service}:1"),
                "State": state,
                "Labels": {
                    LABEL_COMPOSE_PROJECT: project,
                    LABEL_COMPOSE_SERVICE: service,
                    LABEL_COMPOSE_NUMBER: number.to_string(),
                    LABEL_COMPOSE_WORKING_DIR: format!("/srv/{project}"),
                    LABEL_COMPOSE_CONFIG: format!("/srv/{project}/a.yml,/srv/{project}/b.yml"),
                },
            })
        };
        let mut oneoff = mk("6", "solo", "run", "exited", 1);
        oneoff["Labels"][LABEL_COMPOSE_ONEOFF] = Value::String("True".into());
        let mut app = mk("3", "web", "app", "running", 1);
        app["Ports"] = json!([{"PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}]);
        let items = vec![
            mk("1", "web", "db", "running", 1),
            mk("2", "web", "app", "exited", 2),
            app,
            mk("4", "z", "q", "running", 1),
            mk("5", "solo", "x", "exited", 1),
            oneoff,
            json!({"Id": "9", "Labels": {}}),
        ];
        let projects = aggregate_compose_projects(&items, &|id| id == "4");
        assert_eq!(
            projects
                .iter()
                .map(|item| item["name"].as_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["solo", "web", "z"]
        );
        assert_eq!(projects[0]["total"], 1);
        assert_eq!(projects[0]["status"], "stopped");
        assert_eq!(projects[1]["status"], "partial");
        assert_eq!(projects[1]["total"], 3);
        assert_eq!(projects[1]["running"], 2);
        assert_eq!(projects[1]["configFiles"].as_array().map(Vec::len), Some(2));
        assert_eq!(projects[1]["services"][0]["name"], "app");
        assert_eq!(projects[1]["services"][0]["containerId"], "3");
        assert_eq!(projects[1]["services"][0]["ports"][0], "8080→80/tcp");
        assert_eq!(projects[1]["services"][2]["name"], "db");
        assert_eq!(projects[2]["self"], true);

        let ids = |items: &[Value]| -> Vec<String> {
            items.iter().map(|item| field_string(item, "Id")).collect()
        };
        let input = vec![
            json!({"Id": "a1", "Labels": {LABEL_COMPOSE_SERVICE: "app", LABEL_COMPOSE_NUMBER: "1"}}),
            json!({"Id": "a2", "Labels": {LABEL_COMPOSE_SERVICE: "app", LABEL_COMPOSE_NUMBER: "2"}}),
            json!({"Id": "d1", "Labels": {LABEL_COMPOSE_SERVICE: "db", LABEL_COMPOSE_NUMBER: "1"}}),
        ];
        assert_eq!(
            ids(&sort_compose_containers(&input, false)),
            vec!["a1", "a2", "d1"]
        );
        assert_eq!(
            ids(&sort_compose_containers(&input, true)),
            vec!["d1", "a2", "a1"]
        );

        let parts = [
            ComposeLogPart {
                label: "web".into(),
                text: "2024-01-01T00:00:01.000000000Z w1\n2024-01-01T00:00:03.000000000Z w3\ncontinued\n".into(),
            },
            ComposeLogPart {
                label: "db".into(),
                text: "2024-01-01T00:00:02.000000000Z d2\n2024-01-01T00:00:04.000000000Z d4\n".into(),
            },
        ];
        let want = concat!(
            "web | 2024-01-01T00:00:01.000000000Z w1\n",
            "db | 2024-01-01T00:00:02.000000000Z d2\n",
            "web | 2024-01-01T00:00:03.000000000Z w3\n",
            "web | continued\n",
            "db | 2024-01-01T00:00:04.000000000Z d4\n"
        );
        assert_eq!(merge_compose_logs(&parts, 0), want);
        assert_eq!(
            merge_compose_logs(&parts, 2),
            "web | continued\ndb | 2024-01-01T00:00:04.000000000Z d4\n"
        );

        let files = vec![
            clean_local_path("/a/compose.yaml"),
            clean_local_path("/a/override.yaml"),
        ];
        assert_eq!(
            pick_compose_config_file(&files, "").expect("first"),
            files[0]
        );
        assert_eq!(
            pick_compose_config_file(&files, &files[1]).expect("override"),
            files[1]
        );
        assert!(pick_compose_config_file(&files, &clean_local_path("/etc/passwd")).is_err());
        assert_eq!(
            compose_args("web", &files, &["up".into(), "-d".into(), "--build".into()]),
            vec![
                "-p".to_string(),
                "web".to_string(),
                "-f".to_string(),
                files[0].clone(),
                "-f".to_string(),
                files[1].clone(),
                "up".to_string(),
                "-d".to_string(),
                "--build".to_string(),
            ]
        );
        assert!(clean_compose_project_dir("relative/dir").is_err());
        assert!(clean_compose_project_dir("/").is_err());
        assert_eq!(
            compose_docker_host("http://127.0.0.1:2375"),
            "tcp://127.0.0.1:2375"
        );
    }

    #[test]
    fn summary_status_and_event_rules() {
        assert_eq!(compose_status(3, 3), "running");
        assert_eq!(compose_status(3, 1), "partial");
        assert_eq!(compose_status(3, 0), "stopped");
        assert_eq!(compose_status(0, 0), "stopped");
        assert_eq!(exited_code("Exited (137) 1 hour ago"), Some(137));
        assert_eq!(exited_code("Exited (0)"), Some(0));
        assert_eq!(exited_code("Up 1 hour"), None);

        let containers = vec![
            SummaryContainer {
                id: "a".into(),
                state: "running".into(),
                status: "Up 1 hour".into(),
            },
            SummaryContainer {
                id: "b".into(),
                state: "running".into(),
                status: "Up 1 hour (unhealthy)".into(),
            },
            SummaryContainer {
                id: "c".into(),
                state: "exited".into(),
                status: "Exited (0)".into(),
            },
            SummaryContainer {
                id: "d".into(),
                state: "exited".into(),
                status: "Exited (137)".into(),
            },
        ];
        let updates = BTreeMap::from([(
            "a".to_string(),
            UpdateInfo {
                has_update: true,
                ..UpdateInfo::default()
            },
        )]);
        let summary = build_summary(&containers, &updates);
        assert_eq!(summary[0].value, "2 / 4");
        assert_eq!(summary[0].level, "warn");
        assert_eq!(summary[1].value, "1");
        assert_eq!(summary[2].value, "1");
        assert_eq!(summary[2].level, "warn");
        assert_eq!(summary[3].label, "健康检查失败");
        assert_eq!(summary[4].label, "有更新");
        assert_eq!(disconnected_summary()[0].value, "未连接");

        assert_eq!(
            container_event_reason("die", "api", "abcdef0123456789", Some("0")),
            None
        );
        assert_eq!(
            container_event_reason("die", "api", "abcdef0123456789", Some("137")),
            Some((LogLevel::Warn, "容器异常退出：api".into()))
        );
        assert_eq!(
            container_event_reason("oom", "", "def012345678", None),
            Some((LogLevel::Error, "容器内存不足被终止：def012345678".into()))
        );
    }

    #[test]
    fn image_update_event_and_update_errors() {
        let names: Vec<String> = (0..25).map(|index| format!("c{}", index)).collect();
        let (title, message) = image_update_event(&names);
        assert_eq!(title, "25 个容器的镜像有新版本");
        assert!(!message.contains("c20 ("));
        assert!(message.contains("等 25 个"));
        assert!(message.contains("升级失败会自动回滚"));
        assert!(is_repo_missing("pull access denied for x"));
        assert_eq!(
            skip_reason_message(SkipReason::Pinned, "nginx@sha256:abc"),
            "镜像引用固定了摘要，无法检查更新: nginx@sha256:abc"
        );
        assert!(SELF_REBUILD_ERROR.contains("docker compose pull"));
    }

    #[test]
    fn recreate_body_keeps_networks_and_anonymous_volumes() {
        let info = json!({
            "Id": "abcdef1234567890",
            "Config": {
                "Image": "nginx:1.27",
                "Hostname": "abcdef123456",
                "Env": ["A=B"]
            },
            "HostConfig": {
                "NetworkMode": "bridge",
                "Binds": ["/host:/data"]
            },
            "Mounts": [
                {"Type": "volume", "Name": "v1", "Destination": "/cache", "RW": false},
                {"Type": "volume", "Name": "v2", "Destination": "/data", "RW": true}
            ],
            "NetworkSettings": {"Networks": {
                "other": {"Aliases": ["alt"], "Links": ["svc:alias"]},
                "bridge": {"Aliases": ["web"], "IPAMConfig": {"IPv4Address": "172.17.0.2"}}
            }}
        });
        let (body, extra) = recreate_body(&info).expect("recreate body");
        assert!(body.get("Hostname").is_none());
        assert_eq!(body["Env"][0], "A=B");
        assert_eq!(
            body["HostConfig"]["Binds"][0], "/host:/data",
            "已有挂载不应被重复追加"
        );
        assert_eq!(body["HostConfig"]["Binds"][1], "v1:/cache:ro");
        let endpoints = body["NetworkingConfig"]["EndpointsConfig"]
            .as_object()
            .expect("endpoints");
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints["bridge"]["Aliases"][0], "web");
        assert_eq!(
            endpoints["bridge"]["IPAMConfig"]["IPv4Address"],
            "172.17.0.2"
        );
        assert_eq!(extra.len(), 1);
        assert_eq!(extra[0].name, "other");
        assert_eq!(extra[0].endpoint["Aliases"][0], "alt");
        assert_eq!(extra[0].endpoint["Links"][0], "svc:alias");
    }

    #[test]
    fn task_state_machine_and_pruning() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        let mut task = Task::new("t1", "upgrade", "升级");
        task.set_items(&["a".into(), "b".into()]);
        task.set_item(0, ITEM_FAILED, Some("boom"));
        task.mark_pending_skipped("已中断");
        assert_eq!(task.items[0].state, ITEM_FAILED);
        assert_eq!(task.items[1].state, ITEM_SKIPPED);
        task.cancel().unwrap();
        assert!(task.cancelling);
        assert_eq!(
            task.lines.last().map(String::as_str),
            Some("已请求中断，正在停止…")
        );
        task.finish(Some("boom"), true, now);
        assert_eq!(task.status, TASK_CANCELLED);
        assert!(task.lines.iter().any(|line| line == "任务已中断"));
        assert!(task.cancel().is_err());

        let mut tasks = BTreeMap::new();
        for index in 0..=MAX_TASKS {
            let mut item = Task::new(format!("t{}", index), "x", "x");
            if index > 0 {
                item.finish(None, false, now);
            }
            tasks.insert(item.id.clone(), item);
        }
        prune_tasks(&mut tasks);
        assert_eq!(tasks.len(), MAX_TASKS);
        assert!(tasks.contains_key("t0"));
        assert_eq!(
            cancel_task(&mut tasks, "missing").unwrap_err().0,
            "任务不存在"
        );
    }

    #[test]
    fn helper_upgrade_rules_and_log_levels() {
        assert!(helper_pending(HelperState::Running));
        assert!(helper_pending(HelperState::Created));
        assert!(helper_pending(HelperState::Restarting));
        assert!(!helper_pending(HelperState::Other));
        assert_eq!(daemon_platform("x86_64"), "linux/amd64");
        assert_eq!(daemon_platform("aarch64"), "linux/arm64");
        assert_eq!(daemon_platform("armv7l"), "linux/arm/v7");
        assert_eq!(daemon_platform("x"), "linux/x");

        let logs = ingest_helper_log("[info] a\r\n[warn] b\n[error] c\nplain\n");
        assert_eq!(
            logs,
            vec![
                (LogLevel::Info, "a".into()),
                (LogLevel::Warn, "b".into()),
                (LogLevel::Error, "c".into()),
                (LogLevel::Info, "plain".into()),
            ]
        );
        let mounts = vec![MountBinding {
            source: "/run".into(),
            destination: "/var/run".into(),
        }];
        assert_eq!(
            helper_docker_access(&mounts, "/var/run/docker.sock").unwrap(),
            vec!["/run:/var/run".to_string()]
        );
        assert!(helper_docker_access(&mounts, "/other/docker.sock").is_err());
    }

    #[test]
    fn engine_view_projections_match_go_rules() {
        let containers = serde_json::json!([
            {
                "Id": "cccccccccccc1",
                "Names": ["/web"],
                "Image": "nginx:latest",
                "ImageID": "sha256:img1",
                "State": "running",
                "Status": "Up 2 hours",
                "Created": 1704067200,
                "Labels": {"com.docker.compose.project": "demo"},
                "Ports": [
                    {"PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"},
                    {"PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}
                ],
                "Mounts": [{"Type": "volume"}],
                "NetworkSettings": {"Networks": {"custom": {}, "backend": {}}}
            },
            {
                "Id": "cccccccccccc2",
                "Names": ["/worker"],
                "Image": "alpine",
                "ImageID": "sha256:img2",
                "State": "exited",
                "Status": "Exited (0)",
                "Created": 1704067000,
                "Labels": {"com.docker.compose.project": "demo"},
                "Ports": [],
                "Mounts": [],
                "NetworkSettings": {"Networks": {}}
            }
        ]);
        let started = BTreeMap::from([(
            "cccccccccccc1".to_string(),
            "2026-01-02T03:04:05Z".to_string(),
        )]);
        let busy = BTreeSet::from(["cccccccccccc2".to_string()]);
        let self_prefixes = BTreeSet::from(["cccccccccccc1".to_string()]);
        let updates = BTreeMap::from([(
            "cccccccccccc1".to_string(),
            UpdateInfo {
                checked: Some(UNIX_EPOCH),
                has_update: true,
                ..UpdateInfo::default()
            },
        )]);
        let views = build_container_views(&containers, &started, &busy, &self_prefixes, &updates);
        assert_eq!(views[0]["name"], "web");
        assert_eq!(views[0]["ports"][0], "8080→80/tcp");
        assert_eq!(views[0]["ports"].as_array().map(Vec::len), Some(1));
        assert_eq!(views[0]["networks"][0], "backend");
        assert_eq!(views[0]["mounts"], 1);
        assert_eq!(views[0]["self"], true);
        assert_eq!(views[0]["update"]["hasUpdate"], true);
        assert_eq!(views[1]["started"], "");
        assert_eq!(views[1]["busy"], true);

        let images = serde_json::json!([
            {"Id": "sha256:img1", "RepoTags": ["<none>:<none>", "nginx:1"], "RepoDigests": ["nginx@sha256:d"], "Size": 10, "Created": 20},
            {"Id": "sha256:img2", "RepoTags": [], "RepoDigests": ["<none>@<none>"], "Size": 5, "Created": 30}
        ]);
        let image_views = build_image_views(&images, &containers);
        assert_eq!(image_views[0]["id"], "sha256:img2");
        assert_eq!(image_views[0]["dangling"], true);
        assert_eq!(image_views[1]["tags"][0], "nginx:1");
        assert_eq!(image_views[1]["containers"], 1);

        let networks = serde_json::json!([
            {
                "Id": "net1", "Name": "custom", "Driver": "bridge", "Scope": "local",
                "Internal": false, "EnableIPv6": true,
                "IPAM": {"Config": [{"Subnet": "172.20.0.0/16", "Gateway": "172.20.0.1"}]}
            },
            {"Id": "bridge", "Name": "bridge", "Driver": "bridge", "Scope": "local", "IPAM": {"Config": []}}
        ]);
        let network_views = build_network_views(&networks, &containers);
        assert_eq!(network_views[0]["name"], "bridge");
        assert_eq!(network_views[0]["builtin"], true);
        assert_eq!(network_views[1]["subnet"], "172.20.0.0/16");
        assert_eq!(network_views[1]["containers"][0]["name"], "web");

        let volumes = serde_json::json!({"Volumes": [
            {"Name": "data", "Driver": "local", "Mountpoint": "/var/lib/docker/volumes/data", "CreatedAt": "2026-01-01T00:00:00Z", "Labels": {}}
        ]});
        let usage = parse_volume_usage(&serde_json::json!({"Volumes": [
            {"Name": "data", "UsageData": {"Size": 1024, "RefCount": 3}}
        ]}));
        let volume_views = build_volume_views(&volumes, &usage, &containers);
        assert_eq!(volume_views[0]["refCount"], 3);
        assert_eq!(volume_views[0]["size"], 1024);

        let unknown_volumes = build_volume_views(&volumes, &BTreeMap::new(), &containers);
        assert_eq!(unknown_volumes[0]["size"], -1);
        assert_eq!(
            unknown_volumes[0]["usedBy"].as_array().map(Vec::len),
            Some(0)
        );

        let raw = serde_json::json!({
            "cpu_stats": {
                "cpu_usage": {"total_usage": 12, "percpu_usage": [1, 2]},
                "system_cpu_usage": 22, "online_cpus": 2
            },
            "precpu_stats": {
                "cpu_usage": {"total_usage": 2}, "system_cpu_usage": 2
            },
            "memory_stats": {"usage": 100, "limit": 200, "stats": {"inactive_file": 20}},
            "networks": {"eth0": {"rx_bytes": 11, "tx_bytes": 7}},
            "blkio_stats": {"io_service_bytes_recursive": [{"op": "Read", "value": 101}]},
            "pids_stats": {"current": 3}
        });
        let stats = compute_stats(&parse_raw_stats(&raw));
        assert_eq!(stats.cpu_percent, 100.0);
        assert_eq!(stats.mem_usage, 80);
        assert_eq!(stats.net_rx, 11);
        assert_eq!(stats.block_read, 101);
        assert_eq!(stats.pids, 3);

        let df = serde_json::json!({
            "LayersSize": 1000,
            "Images": [{"Size": 400, "Containers": 0}],
            "Containers": [{"SizeRw": 15, "State": "exited"}],
            "Volumes": [{"Name": "v", "Labels": {}, "UsageData": {"Size": 50, "RefCount": 0}}],
            "BuildCache": [{"Size": 20, "InUse": false, "Shared": false}]
        });
        let usage = disk_usage_from(&parse_disk_usage_input(&df));
        assert_eq!(usage.images.size, 1000);
        assert_eq!(usage.containers.reclaimable, 15);
        assert_eq!(usage.unused_volumes[0].name, "v");
    }

    #[test]
    fn secret_masking_and_self_detection_match_go_rules() {
        assert_eq!(mask_env("TOKEN=secret"), "TOKEN=********");
        assert_eq!(mask_env("FLAG"), "FLAG");
        assert_eq!(mask_env("EMPTY="), "EMPTY=");
        assert_eq!(
            extract_container_id("upperdir=/containers/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/merged"),
            Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into())
        );
        assert_eq!(
            extract_container_id(
                "路径=/containers/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/merged"
            ),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into())
        );
        assert_eq!(extract_container_id("no id here"), None);

        let mut detail = serde_json::json!({
            "env": ["TOKEN=secret", "FLAG"],
            "command": "sh -c secret",
            "entrypoint": "/entry.sh",
            "args": ["--password=s3cret"],
            "path": "/entry.sh"
        });
        mask_detail_view(&mut detail);
        assert_eq!(detail["env"][0], "TOKEN=********");
        assert_eq!(detail["env"][1], "FLAG");
        assert_eq!(detail["command"], "********");
        assert_eq!(detail["args"][0], "********");
        assert_eq!(detail["path"], "/entry.sh");

        let mut image = serde_json::json!({
            "env": ["TOKEN=secret"],
            "cmd": ["sh", "-c", "secret"],
            "entrypoint": [],
            "layers": [{"createdBy": "RUN echo secret"}]
        });
        mask_image_view(&mut image);
        assert_eq!(image["cmd"][0], "********");
        assert_eq!(image["layers"][0]["createdBy"], "********");
        assert_eq!(image["entrypoint"].as_array().map(Vec::len), Some(0));
    }

    #[test]
    fn stats_and_disk_usage_match_go_assertions() {
        let raw = RawStats {
            cpu_delta: 2,
            system_cpu_delta: 10,
            online_cpus: 1,
            percpu: Vec::new(),
            memory: BTreeMap::from([
                ("usage".to_string(), 100 << 20),
                ("total_inactive_file".to_string(), 20 << 20),
            ]),
            limit: 400 << 20,
            networks: BTreeMap::from([(
                "eth0".to_string(),
                NetCounter {
                    rx_bytes: 11,
                    tx_bytes: 7,
                },
            )]),
            blocks: vec![
                BlockCounter {
                    op: "Read".into(),
                    value: 101,
                },
                BlockCounter {
                    op: "write".into(),
                    value: 50,
                },
                BlockCounter {
                    op: "other".into(),
                    value: 999,
                },
            ],
            pids: 7,
        };
        let stats = compute_stats(&raw);
        assert_eq!(stats.cpu_percent, 20.0);
        assert_eq!(stats.mem_usage, 80 << 20);
        assert_eq!(stats.mem_percent, 20.0);
        assert_eq!(stats.net_rx, 11);
        assert_eq!(stats.net_tx, 7);
        assert_eq!(stats.block_read, 101);
        assert_eq!(stats.block_write, 50);
        assert_eq!(stats.pids, 7);
        assert_eq!(round2(1.006), 1.01);
        assert_eq!(pos(-1), 0);

        let input = DiskUsageInput {
            layers_size: 1000,
            images: vec![
                DfImage {
                    containers: 1,
                    size: 400,
                    layers_size: 0,
                },
                DfImage {
                    containers: 0,
                    size: 300,
                    layers_size: 0,
                },
                DfImage {
                    containers: 0,
                    size: 300,
                    layers_size: 0,
                },
            ],
            containers: vec![
                DfContainer {
                    size_rw: 10,
                    state: "running".into(),
                },
                DfContainer {
                    size_rw: 5,
                    state: "exited".into(),
                },
            ],
            volumes: vec![
                DfVolume {
                    name: "anon".into(),
                    labels: BTreeMap::from([("com.docker.volume.anonymous".into(), "1".into())]),
                    usage: Some(VolumeUsage {
                        size: 70,
                        ref_count: 0,
                    }),
                },
                DfVolume {
                    name: "data".into(),
                    labels: BTreeMap::new(),
                    usage: Some(VolumeUsage {
                        size: 50,
                        ref_count: 0,
                    }),
                },
                DfVolume {
                    name: "used".into(),
                    labels: BTreeMap::new(),
                    usage: Some(VolumeUsage {
                        size: 100,
                        ref_count: 1,
                    }),
                },
            ],
            build_cache: vec![
                DfBuildCache {
                    size: 30,
                    in_use: false,
                    shared: false,
                },
                DfBuildCache {
                    size: 20,
                    in_use: true,
                    shared: false,
                },
                DfBuildCache {
                    size: 999,
                    in_use: false,
                    shared: true,
                },
            ],
        };
        let usage = disk_usage_from(&input);
        assert_eq!(
            usage.images,
            UsageItem {
                count: 3,
                size: 1000,
                reclaimable: 600
            }
        );
        assert_eq!(
            usage.containers,
            UsageItem {
                count: 2,
                size: 15,
                reclaimable: 5
            }
        );
        assert_eq!(
            usage.volumes,
            UsageItem {
                count: 3,
                size: 220,
                reclaimable: 120
            }
        );
        assert_eq!(
            usage.build_cache,
            UsageItem {
                count: 3,
                size: 50,
                reclaimable: 30
            }
        );
        assert_eq!(
            usage.unused_volumes[0],
            UnusedVolume {
                name: "anon".into(),
                size: 70,
                anonymous: true
            }
        );
    }

    #[test]
    fn prune_endpoints_and_route_contract() {
        assert!(prune_endpoint("images", false)
            .unwrap()
            .contains("dangling"));
        assert!(prune_endpoint("images", false).unwrap().contains("true"));
        assert!(prune_endpoint("images", true).unwrap().contains("false"));
        assert!(prune_endpoint("buildcache", true)
            .unwrap()
            .contains("all=1"));
        assert_eq!(prune_endpoint("volumes", false).unwrap(), "/volumes/prune");
        assert_eq!(prune_endpoint("system", false), None);

        let module = Module::new();
        assert_eq!(module.id(), ID);
        assert_eq!(module.title(), TITLE);
        let all = module.routes();
        assert_eq!(all.len(), 65);
        assert_eq!(all[0], Route::new("GET", "tasks"));
        assert!(all.contains(&Route::new("GET", "settings/secrets")));
        assert!(all.contains(&Route::new("POST", "images/upgrade-check")));
        assert!(all.contains(&Route::new("POST", "containers/{id}/{action}")));
        assert!(all.contains(&Route::new("DELETE", "containers/{id}/files")));
        assert!(all.contains(&Route::new("GET", "containers/{id}/exec")));
    }

    #[test]
    fn registry_auth_matches_go_header() {
        let mut settings = Settings::default();
        settings.registries.push(Registry {
            server: "https://index.docker.io/v1/".into(),
            username: "hubuser".into(),
            password: "hubpass".into(),
        });
        settings.registries.push(Registry {
            server: "ghcr.io".into(),
            username: "gh".into(),
            password: "token".into(),
        });
        let header = registry_auth(&settings, "nginx:latest");
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE,
            header.as_bytes(),
        )
        .expect("base64");
        let value: Value = serde_json::from_slice(&decoded).expect("auth json");
        assert_eq!(value["username"], "hubuser");
        assert_eq!(value["password"], "hubpass");
        assert_eq!(value["serveraddress"], "https://index.docker.io/v1/");

        let ghcr = registry_auth(&settings, "ghcr.io/org/app:v1");
        assert!(!ghcr.is_empty());
        assert_eq!(registry_auth(&settings, "quay.io/x/y"), "");
    }

    #[test]
    fn progress_throttle_coalesces_and_flushes() {
        let now = std::cell::Cell::new(1000u64);
        let clock = || SystemTime::UNIX_EPOCH + Duration::from_millis(now.get());
        let lines = std::cell::RefCell::new(Vec::new());
        let mut throttle = ProgressThrottle::with_clock(
            |line| lines.borrow_mut().push(line),
            Duration::from_secs(1),
            clock,
        );
        let downloading = |current| JsonMessage {
            status: "Downloading".into(),
            id: "a".into(),
            progress: ProgressDetail {
                current,
                total: 1_000_000,
            },
            ..JsonMessage::default()
        };
        throttle.add(&downloading(100_000));
        now.set(1200);
        throttle.add(&downloading(200_000));
        throttle.add(&downloading(300_000));
        assert_eq!(lines.borrow().len(), 1);
        throttle.add(&JsonMessage {
            status: "Download complete".into(),
            id: "a".into(),
            ..JsonMessage::default()
        });
        throttle.flush();
        assert_eq!(lines.borrow().len(), 2);
        assert_eq!(lines.borrow()[1], "layer a: Download complete");

        now.set(3200);
        throttle.add(&downloading(900_000));
        throttle.add(&downloading(950_000));
        throttle.flush();
        let snapshot = lines.borrow();
        assert_eq!(
            snapshot.last().map(String::as_str),
            Some("layer a: Downloading 950kB/1MB")
        );
        drop(snapshot);

        let streaming = JsonMessage {
            error_detail: ErrorDetail {
                message: "denied".into(),
            },
            ..JsonMessage::default()
        };
        assert_eq!(streaming.error_text(), "denied");
    }

    #[test]
    fn registry_config_and_inline_context_match_go_shape() {
        let mut settings = Settings::default();
        settings.registries.push(Registry {
            server: "ghcr.io".into(),
            username: "gh".into(),
            password: "token".into(),
        });
        settings.registries.push(Registry {
            server: "".into(),
            username: "ignored".into(),
            password: "ignored".into(),
        });
        let config = registry_config(&settings);
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE,
            config.as_bytes(),
        )
        .expect("base64");
        let value: Value = serde_json::from_slice(&decoded).expect("config json");
        assert_eq!(value["ghcr.io"]["username"], "gh");
        assert_eq!(value["ghcr.io"]["password"], "token");
        assert!(value.get("").is_none());
        assert_eq!(registry_config(&Settings::default()), "");

        let tar = build_inline_context("FROM scratch\n");
        assert_eq!(tar.len(), 512 + 512 + 1024);
        assert_eq!(&tar[0..10], b"Dockerfile");
        assert_eq!(&tar[257..265], b"ustar\x0000");
        assert_eq!(&tar[512..524], b"FROM scratch");
        let octal = |start: usize, len: usize| -> u64 {
            let mut value = 0u64;
            for byte in &tar[start..start + len] {
                match byte {
                    b'0'..=b'7' => value = value * 8 + u64::from(byte - b'0'),
                    _ if *byte == 0 || *byte == b' ' => break,
                    _ => panic!("invalid octal field"),
                }
            }
            value
        };
        assert_eq!(octal(100, 8), 0o644);
        assert_eq!(octal(124, 12), 13);
        let stored_checksum = octal(148, 8);
        let mut header = tar[..512].to_vec();
        header[148..156].fill(b' ');
        let computed: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
        assert_eq!(stored_checksum, computed);
    }
}
