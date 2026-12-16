//! `GET /api/system/storage` 的配置目录占用统计。
//!
//! 对应 Go `internal/app/storage_usage.go`。只统计大小与文件数，不读取文件内容，
//! 符号链接按链接本身计、不跟随。文件数超过 500000 或统计耗时超过 10 秒时提前结束，
//! 并把 `truncated` 置为 true，各项保留已统计到的部分。

use super::{
    absolute_path, demo_enabled, disk_usage, format_rfc3339_utc, log_dir_path, unix_now, App,
    AppHandler, DiskUsage, Response,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Go `storageMaxFiles` / `storageTimeout`。
const STORAGE_MAX_FILES: u64 = 500_000;
const STORAGE_TIMEOUT: Duration = Duration::from_secs(10);
/// Go `storageMu`：同一时间只允许一次目录遍历。
static STORAGE_MU: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy)]
pub(crate) struct StorageLimits {
    pub(crate) max_files: u64,
    pub(crate) timeout: Duration,
}

impl Default for StorageLimits {
    fn default() -> Self {
        Self {
            max_files: STORAGE_MAX_FILES,
            timeout: STORAGE_TIMEOUT,
        }
    }
}

/// 界面按此顺序展示分类；未出现的分类不输出，`other` 始终排最后。
const STORAGE_CATEGORIES: [&str; 16] = [
    "logs",
    "visitors",
    "audit",
    "history",
    "backups",
    "guard",
    "notify",
    "network",
    "iplists",
    "certs",
    "geoip",
    "programs",
    "filebrowser",
    "ntfy",
    "config",
    "other",
];

#[derive(Debug, Default, Clone, Copy)]
struct WalkStats {
    files: u64,
    bytes: u64,
}

#[derive(Debug, Default)]
struct StorageItem {
    key: String,
    paths: Vec<String>,
    files: u64,
    bytes: u64,
}

impl StorageItem {
    fn new(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            ..Self::default()
        }
    }

    fn add(&mut self, path: impl Into<String>, stats: WalkStats) {
        self.paths.push(path.into());
        self.files += stats.files;
        self.bytes += stats.bytes;
    }

    fn to_json(&self) -> Value {
        json!({
            "key": self.key,
            "paths": self.paths,
            "files": self.files,
            "bytes": self.bytes,
        })
    }
}

/// 配置目录顶层条目名到分类的固定映射，覆盖 Go `storageTopLevel`。
fn classify(name: &str, dir: bool) -> &'static str {
    match name {
        "logs" => "logs",
        "visitors" => "visitors",
        "history" => "history",
        "backups" => "backups",
        "guard" => "guard",
        "frp" | "tailscale" | "netbird" | "easytier" | "cloudflared" => "network",
        "iplists" => "iplists",
        "certs" => "certs",
        "geoip" => "geoip",
        "bin" => "programs",
        "notify" => "notify",
        "filebrowser" => "filebrowser",
        "ntfy" => "ntfy",
        "compose" => "config",
        _ if name.starts_with("audit.log") => "audit",
        _ if name.starts_with("crash.log") || name.starts_with("crash-run.") => "logs",
        _ if name.starts_with("backup-") || name.contains(".bak") => "backups",
        _ if !dir && name.ends_with(".json") => "config",
        _ => "other",
    }
}

#[derive(Debug)]
struct WalkContext {
    files: u64,
    truncated: bool,
    max_files: u64,
    deadline: Instant,
}

/// 累加一棵目录树；`skip` 为需要排除的目录（例如已单独统计的嵌套日志目录）。
/// 与 Go `storageWalker.walk` 一致：只在计入文件前检查上限与截止时间，目录本身不计数。
fn walk(path: &Path, skip: Option<&Path>, ctx: &mut WalkContext, stats: &mut WalkStats) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return;
    };
    if !metadata.file_type().is_dir() {
        // 符号链接走这里：按链接本身的长度计，不跟随目标。
        if ctx.files >= ctx.max_files || Instant::now() >= ctx.deadline {
            ctx.truncated = true;
            return;
        }
        ctx.files += 1;
        stats.files += 1;
        stats.bytes += metadata.len();
        return;
    }
    if skip.is_some_and(|skip| skip == path) {
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        walk(&entry.path(), skip, ctx, stats);
    }
}

fn display_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// 组装响应体；`disk` 由 `disk_usage` 提供，测试可直接注入容量值。
pub(crate) fn storage_usage(
    config_dir: &Path,
    log_dir: &Path,
    disk: Option<DiskUsage>,
    demo: bool,
) -> Value {
    storage_usage_with_limits(config_dir, log_dir, disk, demo, StorageLimits::default())
}

/// 带可注入上限的统计入口，便于测试文件数与超时截断。
pub(crate) fn storage_usage_with_limits(
    config_dir: &Path,
    log_dir: &Path,
    disk: Option<DiskUsage>,
    demo: bool,
    limits: StorageLimits,
) -> Value {
    let config_dir = absolute_path(config_dir);
    let log_dir = absolute_path(log_dir);
    let log_inside = log_dir.starts_with(&config_dir) && log_dir != config_dir;
    let mut ctx = WalkContext {
        files: 0,
        truncated: false,
        max_files: limits.max_files,
        deadline: Instant::now() + limits.timeout,
    };

    let mut items: HashMap<String, StorageItem> = HashMap::new();
    let mut add = |key: &str, path: String, stats: WalkStats| {
        items
            .entry(key.to_owned())
            .or_insert_with(|| StorageItem::new(key))
            .add(path, stats);
    };

    if let Ok(entries) = fs::read_dir(&config_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_dir = fs::symlink_metadata(&path)
                .map(|metadata| metadata.file_type().is_dir())
                .unwrap_or(false);
            let mut key = classify(&name, is_dir);
            let mut skip = None;
            if log_inside {
                if path == log_dir {
                    key = "logs";
                } else if log_dir.starts_with(&path) {
                    // 日志目录位于某个顶层子目录下：单独统计，避免重复。
                    skip = Some(log_dir.as_path());
                }
            }
            let mut stats = WalkStats::default();
            walk(&path, skip, &mut ctx, &mut stats);
            add(key, name, stats);
        }
    }

    if log_inside {
        let relative = log_dir.strip_prefix(&config_dir).unwrap_or(&log_dir);
        if relative.components().count() > 1 {
            // 嵌套日志目录不对应顶层条目，单独计入 logs。
            let mut stats = WalkStats::default();
            walk(&log_dir, None, &mut ctx, &mut stats);
            add("logs", display_path(relative), stats);
        }
    } else if log_dir != config_dir {
        // 配置目录之外的日志：只登记绝对路径，大小与文件数不计入配置目录统计，
        // 以保持 total/files 等于各 item 之和。
        add("logs", display_path(&log_dir), WalkStats::default());
    }

    let mut total = 0u64;
    let mut files = 0u64;
    let mut ordered: Vec<Value> = STORAGE_CATEGORIES
        .iter()
        .filter_map(|key| items.get(*key))
        .map(|item| {
            total += item.bytes;
            files += item.files;
            item.to_json()
        })
        .collect();

    let mut config_dir_text = display_path(&config_dir);
    let mut disk = disk.map(|disk| {
        json!({
            "path": config_dir_text.clone(),
            "total": disk.total,
            "used": disk.used,
            "free": disk.free,
        })
    });
    if demo {
        // 演示实例对公众开放：不暴露部署目录（Go storage_usage.go:207-220）。
        config_dir_text = "/data".to_owned();
        if let Some(value) = disk.as_mut() {
            value["path"] = json!("/data");
        }
        for item in &mut ordered {
            if let Some(paths) = item["paths"].as_array_mut() {
                for path in paths.iter_mut() {
                    let text = path.as_str().unwrap_or_default();
                    if Path::new(text).is_absolute() {
                        let name = Path::new(text)
                            .file_name()
                            .map(|name| name.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        *path = json!(format!("/data/{name}"));
                    }
                }
            }
        }
    }

    json!({
        "configDir": config_dir_text,
        "disk": disk,
        "total": total,
        "files": files,
        "items": ordered,
        "truncated": ctx.truncated,
        "time": format_rfc3339_utc(unix_now()),
    })
}

impl AppHandler {
    /// 返回配置目录与日志目录的占用视图。
    pub(crate) fn handle_storage(&self, app: &App) -> Response {
        // Go 用 storageMu 串行化遍历，避免刷新按钮触发并发扫描大目录。
        let _guard = STORAGE_MU.lock().unwrap_or_else(|error| error.into_inner());
        let config_dir = app.config_dir().to_path_buf();
        let log_dir: PathBuf = log_dir_path(app.settings(), &config_dir);
        let disk = disk_usage(&config_dir);
        Response::json(
            200,
            storage_usage(&config_dir, &log_dir, disk, demo_enabled()).to_string(),
        )
    }
}
