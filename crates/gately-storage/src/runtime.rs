//! rclone 挂载状态机：用 gately-proc 的 Supervisor 管理 mount 进程并追踪配置代次。
//! 网络协议与 FUSE 细节沿用 Go 的思路，但由 rclone 自身实现，本模块只负责进程与参数。

use crate::config::{is_win_drive_root, Mount, RCloneOptions};
use gately_proc::{Spec, State, Supervisor};
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RCloneView {
    pub running: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u64>,
    pub restarts: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_exit: String,
    #[serde(skip_serializing_if = "is_zero")]
    pub generation: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub applied_generation: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[derive(Clone, Default)]
pub struct ProcessState {
    pub supervisor: Option<Supervisor>,
    pub error: String,
    pub mount_point: String,
    pub remote_name: String,
}

/// 按挂载点 key 记录进程与配置代次；want 由配置变更递增，applied 在同步完成后写入。
#[derive(Default)]
pub struct MountRuntime {
    pub processes: HashMap<String, ProcessState>,
    pub want: HashMap<String, u64>,
    pub applied: HashMap<String, u64>,
}

impl MountRuntime {
    pub fn mark_want(&mut self, key: &str) -> u64 {
        let generation = self.want.entry(key.to_owned()).or_insert(0);
        *generation += 1;
        *generation
    }

    pub fn mark_applied(&mut self, key: &str) {
        let generation = self.want.get(key).copied().unwrap_or(0);
        self.applied.insert(key.to_owned(), generation);
    }

    pub fn view(&self, key: &str) -> RCloneView {
        let generation = self.want.get(key).copied().unwrap_or(0);
        let applied_generation = self.applied.get(key).copied().unwrap_or(0);
        let process = self.processes.get(key);
        let state: State = process
            .and_then(|entry| entry.supervisor.as_ref())
            .map(Supervisor::state)
            .unwrap_or_default();
        let error = process
            .map(|entry| entry.error.clone())
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| state.error.clone().unwrap_or_default());
        let last_exit = if state.running || state.last_exit.as_deref() == Some("正常退出") {
            String::new()
        } else {
            state.last_exit.clone().unwrap_or_default()
        };
        RCloneView {
            running: state.running,
            pid: state.pid.map(u64::from),
            restarts: state.restarts,
            error,
            last_exit,
            generation,
            applied_generation,
        }
    }

    pub fn record_error(&mut self, key: &str, error: impl Into<String>) {
        let entry = self.processes.entry(key.to_owned()).or_default();
        entry.error = error.into();
        if let Some(supervisor) = entry.supervisor.take() {
            supervisor.stop();
        }
        self.mark_applied(key);
    }

    pub fn stop(&mut self, key: &str) {
        if let Some(entry) = self.processes.remove(key) {
            if let Some(supervisor) = entry.supervisor {
                supervisor.stop();
            }
        }
        self.mark_applied(key);
    }

    pub fn stop_all(&mut self) {
        let keys: Vec<String> = self.processes.keys().cloned().collect();
        for key in keys {
            self.stop(&key);
        }
    }
}

/// 把 rclone 选项转换为命令行参数；留空项由 rclone 自行取默认值。
pub fn option_args(options: &RCloneOptions) -> Vec<String> {
    let mut args = Vec::new();
    macro_rules! value {
        ($flag:literal, $field:expr) => {
            if !$field.is_empty() {
                args.push(format!("--{}", $flag));
                args.push($field.clone());
            }
        };
    }
    macro_rules! boolean {
        ($flag:literal, $field:expr) => {
            if $field {
                args.push(format!("--{}", $flag));
            }
        };
    }
    value!("vfs-cache-mode", options.vfs_cache_mode);
    value!("vfs-cache-max-size", options.vfs_cache_max_size);
    value!("vfs-cache-max-age", options.vfs_cache_max_age);
    value!("vfs-cache-min-free-space", options.vfs_cache_min_free);
    value!("dir-cache-time", options.dir_cache_time);
    value!("poll-interval", options.poll_interval);
    value!("read-chunk-size", options.read_chunk_size);
    value!("read-chunk-size-limit", options.read_chunk_size_max);
    value!("read-chunk-streams", options.read_chunk_streams);
    value!("read-ahead", options.read_ahead);
    value!("vfs-write-wait", options.write_wait);
    value!("vfs-write-back", options.write_back);
    value!("vfs-read-wait", options.read_wait);
    value!("vfs-available-space", options.disk_space_total);
    boolean!("vfs-used-is-size", options.vfs_used_is_size);
    boolean!("links", options.vfs_links);
    value!("uid", options.uid);
    value!("gid", options.gid);
    value!("umask", options.umask);
    value!("dir-perms", options.dir_perms);
    value!("file-perms", options.file_perms);
    value!("link-perms", options.link_perms);
    boolean!("allow-other", options.allow_other);
    boolean!("allow-non-empty", options.allow_non_empty);
    boolean!("allow-root", options.allow_root);
    boolean!("default-permissions", options.default_permissions);
    boolean!("write-back-cache", options.writeback_cache);
    boolean!("direct-io", options.direct_io);
    value!("async-read", options.async_read);
    boolean!("debug-fuse", options.debug_fuse);
    boolean!("case-insensitive", options.case_insensitive);
    value!("max-read-ahead", options.max_readahead);
    value!("volname", options.vol_name);
    value!("devname", options.dev_name);
    value!("fuse-extra-options", options.fuse_extra_options);
    if !options.extra_flags.is_empty() {
        args.push("--fuse-extra-flags".into());
        args.push(options.extra_flags.clone());
    }
    value!("timeout", options.timeout);
    value!("attr-timeout", options.attr_timeout);
    if options.retries > 0 {
        value!("retries", options.retries.to_string());
    }
    boolean!("no-checksum", options.no_checksum);
    boolean!("no-seek", options.no_seek);
    boolean!("no-modtime", options.no_mod_time);
    if !options.extra_args.is_empty() {
        args.extend(options.extra_args.split_whitespace().map(str::to_owned));
    }
    args
}

/// 构造一条 rclone mount 进程规格。凭据通过环境变量注入，避免出现在命令行中。
pub fn rclone_spec(
    binary: &str,
    mount: &Mount,
    remote_name: &str,
    cache_dir: &Path,
    source: &str,
) -> Spec {
    let mut spec = Spec::new(binary)
        .arg("mount")
        .arg(format!("{}:{}", remote_name, mount.options.root_path))
        .arg(&mount.mount_point)
        .arg("--no-config")
        .env("RCLONE_WEBDAV_URL", &mount.url)
        .env("RCLONE_WEBDAV_USER", &mount.username)
        .env("RCLONE_WEBDAV_PASS", &mount.password)
        .env("RCLONE_WEBDAV_VENDOR", &mount.options.vendor)
        .env("RCLONE_CACHE_DIR", cache_dir.to_string_lossy())
        .module("storage")
        .name(if source.is_empty() {
            mount.name.clone()
        } else {
            source.to_owned()
        });
    if mount.skip_verify {
        spec = spec.arg("--no-check-certificate");
    }
    spec.args(option_args(&mount.options))
}

pub fn needs_cleanup(mount_point: &str) -> bool {
    !mount_point.is_empty() && !is_win_drive_root(mount_point)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generation_tracks_applied_state() {
        let mut runtime = MountRuntime::default();
        assert_eq!(runtime.mark_want("a"), 1);
        let view = runtime.view("a");
        assert_eq!(view.generation, 1);
        assert_eq!(view.applied_generation, 0);
        runtime.mark_applied("a");
        assert_eq!(runtime.view("a").applied_generation, 1);
    }

    #[test]
    fn option_args_and_spec_cover_fork_options() {
        let options = RCloneOptions {
            vfs_cache_mode: "writes".into(),
            write_back: "5s".into(),
            allow_other: true,
            direct_io: true,
            retries: 3,
            ..RCloneOptions::default()
        };
        let args = option_args(&options);
        assert!(args.windows(2).any(|w| w == ["--vfs-cache-mode", "writes"]));
        assert!(args.iter().any(|arg| arg == "--allow-other"));
        assert!(args.iter().any(|arg| arg == "--direct-io"));
        let mount = Mount {
            name: "demo".into(),
            typ: "rclone".into(),
            url: "https://dav.example.com".into(),
            mount_point: "/mnt/dav".into(),
            options,
            ..Mount::default()
        };
        let spec = rclone_spec(
            "/usr/bin/rclone",
            &mount,
            "gately1",
            Path::new("/tmp/gately-rclone"),
            "挂载/demo",
        );
        assert_eq!(spec.path, Path::new("/usr/bin/rclone"));
        assert!(spec.args.iter().any(|arg| arg == "gately1:"));
        assert!(spec.env.iter().any(|(key, _)| key == "RCLONE_WEBDAV_URL"));
        assert!(needs_cleanup("/mnt/dav"));
        assert!(!needs_cleanup("X:\\"));
    }
}
