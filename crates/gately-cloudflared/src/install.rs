//! cloudflared 在线安装：GitHub Release 解析、SHA-256 校验、版本备份与回滚。

use flate2::read::GzDecoder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const RELEASE_REPO: &str = "cloudflare/cloudflared";
const MAX_BACKUPS: usize = 3;
const PROGRAM: &str = "cloudflared";

pub type Error = (u16, String);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
    pub proxy: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct State {
    pub running: bool,
    pub stage: String,
    pub version: String,
    pub downloaded: u64,
    pub total: u64,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Installed {
    pub present: bool,
    pub version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub missing: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Backup {
    pub id: String,
    pub version: String,
    pub saved_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Latest {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version: String,
    pub checked_at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub asset_url: String,
    pub has_update: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallView {
    pub state: State,
    pub program: String,
    pub files: Vec<String>,
    pub bin_dir: String,
    pub main_path: String,
    pub installed: Installed,
    pub backups: Vec<Backup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest: Option<Latest>,
    pub proxy: String,
    pub platform: String,
    pub unsupported: bool,
}

pub struct Manager {
    config_dir: PathBuf,
    state: Mutex<State>,
    latest: Mutex<Option<Latest>>,
    busy: AtomicBool,
}

impl Manager {
    pub fn new(config_dir: &Path) -> Self {
        Self {
            config_dir: config_dir.to_path_buf(),
            state: Mutex::new(State::default()),
            latest: Mutex::new(None),
            busy: AtomicBool::new(false),
        }
    }

    fn bin_dir(&self) -> PathBuf {
        self.config_dir.join("bin")
    }

    fn main_path(&self) -> PathBuf {
        let name = if cfg!(windows) {
            format!("{PROGRAM}.exe")
        } else {
            PROGRAM.to_owned()
        };
        self.bin_dir().join(name)
    }

    fn backups_dir(&self) -> PathBuf {
        self.bin_dir().join(".versions").join(PROGRAM)
    }

    fn set_state(&self, update: impl FnOnce(&mut State)) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        update(&mut state);
    }

    fn state(&self) -> State {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn claim(&self) -> Result<(), Error> {
        if self
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return Err((409, "安装任务正在进行中".into()));
        }
        Ok(())
    }

    fn release(&self) {
        self.busy.store(false, Ordering::Release);
    }

    pub fn view(&self, proxy: &str) -> InstallView {
        let path = self.main_path();
        let installed = match probe_version(&path) {
            Ok(version) => Installed {
                present: true,
                version,
                path: path.to_string_lossy().into_owned(),
                missing: String::new(),
            },
            Err(error) => Installed {
                present: false,
                version: String::new(),
                path: String::new(),
                missing: error,
            },
        };
        let latest = self
            .latest
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        InstallView {
            state: self.state(),
            program: PROGRAM.to_owned(),
            files: vec![PROGRAM.to_owned()],
            bin_dir: self.bin_dir().to_string_lossy().into_owned(),
            main_path: path.to_string_lossy().into_owned(),
            installed,
            backups: list_backups(&self.backups_dir()),
            latest,
            proxy: proxy.to_owned(),
            platform: platform(),
            unsupported: asset_name(&platform()).is_err(),
        }
    }

    pub fn check_latest(&self, proxy: &str) -> Result<Latest, Error> {
        self.claim()?;
        let result = self.check_latest_inner(proxy);
        self.release();
        let latest = result?;
        *self
            .latest
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(latest.clone());
        Ok(latest)
    }

    fn check_latest_inner(&self, proxy: &str) -> Result<Latest, Error> {
        let release = fetch_release("", proxy).map_err(|error| (502, error))?;
        let version = release
            .get("tag_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let asset = asset_name(&platform()).map_err(|error| (400, error))?;
        let asset_url = release
            .get("assets")
            .and_then(Value::as_array)
            .and_then(|assets| {
                assets
                    .iter()
                    .find(|item| item.get("name").and_then(Value::as_str) == Some(asset.as_str()))
            })
            .and_then(|item| item.get("browser_download_url").and_then(Value::as_str))
            .unwrap_or_default()
            .to_owned();
        let installed = probe_version(&self.main_path()).unwrap_or_default();
        Ok(Latest {
            version: version.clone(),
            checked_at: utc_stamp(SystemTime::now()),
            error: String::new(),
            asset_url,
            has_update: !same_version(&version, &installed) && version_newer(&version, &installed),
        })
    }

    pub fn install(&self, version: &str, proxy: &str) -> Result<(), Error> {
        self.claim()?;
        let result = self.install_inner(version, proxy);
        self.release();
        result
    }

    fn install_inner(&self, version: &str, proxy: &str) -> Result<(), Error> {
        let asset = match asset_name(&platform()) {
            Ok(asset) => asset,
            Err(error) => {
                self.set_state(|state| {
                    state.running = false;
                    state.stage = "failed".into();
                    state.error = error.clone();
                });
                return Err((400, error));
            }
        };
        self.set_state(|state| {
            *state = State {
                running: true,
                stage: "checking".into(),
                version: version.trim().to_owned(),
                ..State::default()
            };
        });
        let release = match fetch_release(version.trim(), proxy) {
            Ok(release) => release,
            Err(error) => return self.fail(error, 502),
        };
        let tag = release
            .get("tag_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let Some(asset_info) = release
            .get("assets")
            .and_then(Value::as_array)
            .and_then(|assets| {
                assets
                    .iter()
                    .find(|item| item.get("name").and_then(Value::as_str) == Some(asset.as_str()))
            })
        else {
            return self.fail(format!("发布中没有找到 {asset}"), 502);
        };
        let url = asset_info
            .get("browser_download_url")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if url.is_empty() {
            return self.fail(format!("发布中没有找到 {asset} 的下载地址"), 502);
        }
        let expected = match asset_sha256(&release, &asset, asset_info) {
            Some(digest) => digest,
            None => return self.fail(format!("发布中没有找到 {asset} 的 SHA-256 摘要"), 502),
        };
        let total = asset_info.get("size").and_then(Value::as_u64).unwrap_or(0);
        self.set_state(|state| {
            state.stage = "downloading".into();
            state.version = tag.clone();
            state.total = total;
        });
        if let Err(error) = fs::create_dir_all(self.bin_dir()) {
            return self.io_fail(error);
        }
        let tmp = self.bin_dir().join(format!("{PROGRAM}.download"));
        let _ = fs::remove_file(&tmp);
        if let Err(error) = download(url, proxy, &tmp, total) {
            let _ = fs::remove_file(&tmp);
            return self.fail(error, 502);
        }
        let downloaded = fs::metadata(&tmp).map(|meta| meta.len()).unwrap_or(0);
        self.set_state(|state| {
            state.stage = "verifying".into();
            state.downloaded = downloaded;
        });
        let digest = match sha256_file(&tmp) {
            Ok(digest) => digest,
            Err(error) => {
                let _ = fs::remove_file(&tmp);
                return self.io_fail(error);
            }
        };
        if !digest.eq_ignore_ascii_case(&expected) {
            let _ = fs::remove_file(&tmp);
            return self.fail("下载文件的 SHA-256 校验失败".into(), 502);
        }
        let binary = if asset.ends_with(".tgz") || asset.ends_with(".tar.gz") {
            self.set_state(|state| state.stage = "extracting".into());
            let extracted = self.bin_dir().join(format!("{PROGRAM}.extracted"));
            let _ = fs::remove_file(&extracted);
            if let Err(error) = extract_tgz(&tmp, &extracted) {
                let _ = fs::remove_file(&tmp);
                let _ = fs::remove_file(&extracted);
                return self.io_fail(error);
            }
            let _ = fs::remove_file(&tmp);
            extracted
        } else {
            tmp
        };
        let version = match probe_version(&binary) {
            Ok(version) => version,
            Err(error) => {
                let _ = fs::remove_file(&binary);
                return self.fail(format!("安装的程序无法运行: {error}"), 502);
            }
        };
        if let Err(error) = self.swap_installed(&binary) {
            let _ = fs::remove_file(&binary);
            return self.io_fail(error);
        }
        self.set_state(|state| {
            state.running = false;
            state.stage = "done".into();
            state.version = version;
            state.error.clear();
        });
        Ok(())
    }

    fn swap_installed(&self, binary: &Path) -> std::io::Result<()> {
        let main = self.main_path();
        if main.exists() {
            self.save_backup(&main)?;
        }
        if main.exists() {
            let displaced = self.bin_dir().join(format!("{PROGRAM}.displaced"));
            let _ = fs::remove_file(&displaced);
            fs::rename(&main, &displaced)?;
        }
        match fs::rename(binary, &main) {
            Ok(()) => {
                let displaced = self.bin_dir().join(format!("{PROGRAM}.displaced"));
                let _ = fs::remove_file(displaced);
                Ok(())
            }
            Err(error) => {
                let displaced = self.bin_dir().join(format!("{PROGRAM}.displaced"));
                if displaced.exists() {
                    let _ = fs::rename(&displaced, &main);
                }
                Err(error)
            }
        }
    }

    fn save_backup(&self, path: &Path) -> std::io::Result<()> {
        let root = self.backups_dir();
        fs::create_dir_all(&root)?;
        let version = probe_version(path).unwrap_or_default();
        let id = unique_backup_id();
        let dir = root.join(&id);
        fs::create_dir(&dir)?;
        let extension = path
            .extension()
            .and_then(|value| value.to_str())
            .map(|value| format!(".{value}"))
            .unwrap_or_default();
        fs::rename(path, dir.join(format!("{PROGRAM}{extension}")))?;
        let backup = Backup {
            id: id.clone(),
            version,
            saved_at: utc_stamp(SystemTime::now()),
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&backup) {
            let _ = fs::write(dir.join("meta.json"), bytes);
        }
        prune_backups(&root);
        Ok(())
    }

    pub fn rollback(&self, id: &str) -> Result<(), Error> {
        self.claim()?;
        let result = self.rollback_inner(id);
        self.release();
        result
    }

    fn rollback_inner(&self, id: &str) -> Result<(), Error> {
        if !valid_backup_id(id) {
            return Err((400, "无效的备份 ID".into()));
        }
        let dir = self.backups_dir().join(id);
        let main = self.main_path();
        if !dir.is_dir() {
            return Err((404, "备份不存在".into()));
        }
        let extension = main
            .extension()
            .and_then(|value| value.to_str())
            .map(|value| format!(".{value}"))
            .unwrap_or_default();
        let stored = dir.join(format!("{PROGRAM}{extension}"));
        if !stored.is_file() {
            return Err((404, "备份文件不存在".into()));
        }
        if main.exists() {
            self.save_backup(&main)
                .map_err(|error| (500, error.to_string()))?;
        }
        fs::rename(&stored, &main).map_err(|error| (500, error.to_string()))?;
        prune_backups(&self.backups_dir());
        let version = probe_version(&main).unwrap_or_default();
        self.set_state(|state| {
            state.running = false;
            state.stage = "done".into();
            state.version = version;
            state.error.clear();
        });
        Ok(())
    }

    pub fn uninstall(&self) -> Result<(), Error> {
        self.claim()?;
        let main = self.main_path();
        let result = fs::remove_file(&main)
            .or_else(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    Ok(())
                } else {
                    Err(error)
                }
            })
            .and_then(|()| match fs::remove_dir_all(self.backups_dir()) {
                Ok(()) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(error),
            })
            .map_err(|error| (500, error.to_string()));
        self.release();
        self.set_state(|state| *state = State::default());
        result
    }

    pub fn delete_backup(&self, id: &str) -> Result<(), Error> {
        if !valid_backup_id(id) {
            return Err((400, "无效的备份 ID".into()));
        }
        let dir = self.backups_dir().join(id);
        match fs::remove_dir_all(&dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Err((404, "备份不存在".into()))
            }
            Err(error) => Err((500, error.to_string())),
        }
    }

    fn fail<T>(&self, message: String, status: u16) -> Result<T, Error> {
        self.set_state(|state| {
            state.running = false;
            state.stage = "failed".into();
            state.error = message.clone();
        });
        Err((status, message))
    }

    fn io_fail<T>(&self, error: std::io::Error) -> Result<T, Error> {
        self.fail(error.to_string(), 500)
    }
}

pub fn validate_proxy(proxy: &str) -> Result<(), String> {
    if proxy.is_empty() {
        return Ok(());
    }
    let Ok(url) = url::Url::parse(proxy) else {
        return Err("代理地址格式不正确".into());
    };
    if !matches!(url.scheme(), "http" | "https" | "socks5" | "socks5h") {
        return Err("代理仅支持 http、https、socks5 与 socks5h".into());
    }
    Ok(())
}

pub fn platform() -> String {
    format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
}

pub fn asset_name(platform: &str) -> Result<String, String> {
    let result = match platform {
        "linux/amd64" => "cloudflared-linux-amd64",
        "linux/arm64" => "cloudflared-linux-arm64",
        "linux/x86" => "cloudflared-linux-386",
        "linux/arm" => "cloudflared-linux-armhf",
        "macos/x86_64" => "cloudflared-darwin-amd64.tgz",
        "macos/aarch64" => "cloudflared-darwin-arm64.tgz",
        "windows/x86_64" => "cloudflared-windows-amd64.exe",
        "windows/x86" => "cloudflared-windows-386.exe",
        _ => return Err(format!("cloudflared 没有提供 {platform} 的程序")),
    };
    Ok(result.to_owned())
}

fn curl_json(url: &str, proxy: &str, github_token: Option<&str>) -> Result<Value, String> {
    let mut command = Command::new("curl");
    command
        .arg("-fsSL")
        .arg("--max-time")
        .arg("45")
        .arg("-H")
        .arg("Accept: application/vnd.github+json");
    if let Some(token) = github_token.filter(|value| !value.is_empty()) {
        command
            .arg("-H")
            .arg(format!("Authorization: Bearer {token}"));
    }
    if !proxy.is_empty() {
        command.arg("--proxy").arg(proxy);
    }
    let output = command
        .arg(url)
        .output()
        .map_err(|error| format!("无法执行 curl: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(if stderr.is_empty() {
            format!("读取 GitHub Release 失败: {}", output.status)
        } else {
            format!("读取 GitHub Release 失败: {stderr}")
        });
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("解析 GitHub Release 失败: {error}"))
}

fn fetch_release(version: &str, proxy: &str) -> Result<Value, String> {
    let token = std::env::var("GITHUB_TOKEN").ok();
    if version.trim().is_empty() {
        return curl_json(
            &format!("https://api.github.com/repos/{RELEASE_REPO}/releases/latest"),
            proxy,
            token.as_deref(),
        );
    }
    let mut attempted = Vec::new();
    for candidate in [version.trim().to_owned(), alternate_tag(version.trim())] {
        if candidate.is_empty() || attempted.contains(&candidate) {
            continue;
        }
        attempted.push(candidate.clone());
        if let Ok(release) = curl_json(
            &format!("https://api.github.com/repos/{RELEASE_REPO}/releases/tags/{candidate}"),
            proxy,
            token.as_deref(),
        ) {
            return Ok(release);
        }
    }
    Err(format!("找不到版本 {}", version.trim()))
}

fn alternate_tag(version: &str) -> String {
    if let Some(rest) = version.strip_prefix('v') {
        rest.to_owned()
    } else {
        format!("v{version}")
    }
}

fn download(url: &str, proxy: &str, destination: &Path, total: u64) -> Result<(), String> {
    let mut command = Command::new("curl");
    command
        .arg("-fsSL")
        .arg("--max-time")
        .arg("1200")
        .arg("-o")
        .arg(destination);
    if !proxy.is_empty() {
        command.arg("--proxy").arg(proxy);
    }
    let started = Instant::now();
    let output = command
        .arg(url)
        .output()
        .map_err(|error| format!("下载失败: {error}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return Err(format!(
            "下载失败: {}",
            if stderr.is_empty() {
                output.status.to_string()
            } else {
                stderr
            }
        ));
    }
    let size = fs::metadata(destination)
        .map(|meta| meta.len())
        .unwrap_or(0);
    if total > 0 && size < total {
        return Err(format!("下载不完整：{size} / {total}"));
    }
    if started.elapsed() > Duration::from_secs(1200) {
        return Err("下载超时".into());
    }
    Ok(())
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut chunk = [0_u8; 64 * 1024];
    loop {
        let size = file.read(&mut chunk)?;
        if size == 0 {
            break;
        }
        hasher.update(&chunk[..size]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn asset_sha256(release: &Value, asset: &str, asset_info: &Value) -> Option<String> {
    if let Some(digest) = asset_info
        .get("digest")
        .and_then(Value::as_str)
        .and_then(|value| value.strip_prefix("sha256:"))
    {
        if digest.len() == 64 && digest.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Some(digest.to_owned());
        }
    }
    let body = release.get("body").and_then(Value::as_str).unwrap_or("");
    find_checksum(body, asset)
}

/// 从发布说明的 `<sha>  <name>` 或 `<name>: <sha>` 列表中查找摘要。
pub fn find_checksum(body: &str, asset: &str) -> Option<String> {
    for line in body.lines() {
        let line = line.trim();
        let first = line.split_whitespace().next().unwrap_or_default();
        if first.len() == 64
            && first.chars().all(|ch| ch.is_ascii_hexdigit())
            && line.split_whitespace().nth(1) == Some(asset)
        {
            return Some(first.to_owned());
        }
        if let Some((name, digest)) = line.split_once(':') {
            if name.trim() == asset {
                let digest = digest.trim();
                if digest.len() == 64 && digest.chars().all(|ch| ch.is_ascii_hexdigit()) {
                    return Some(digest.to_owned());
                }
            }
        }
    }
    None
}

fn extract_tgz(source: &Path, destination: &Path) -> std::io::Result<()> {
    let file = File::open(source)?;
    let mut archive = GzDecoder::new(file);
    let mut header = [0_u8; 512];
    let expected = if cfg!(windows) {
        format!("{PROGRAM}.exe")
    } else {
        PROGRAM.to_owned()
    };
    loop {
        let mut read = 0;
        while read < 512 {
            let size = archive.read(&mut header[read..])?;
            if size == 0 {
                if read == 0 {
                    return Ok(());
                }
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "tar 头部不完整",
                ));
            }
            read += size;
        }
        if header.iter().all(|byte| *byte == 0) {
            return Ok(());
        }
        let name = tar_string(&header[0..100]);
        let prefix = tar_string(&header[345..500]);
        let full = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let size = parse_octal(&header[124..136])?;
        let kind = header[156];
        let filename = Path::new(&full)
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        let is_target = filename == expected || filename == PROGRAM;
        if is_target && (kind == b'0' || kind == 0) {
            let mut output = File::create(destination)?;
            let mut remaining = size;
            let mut chunk = [0_u8; 8192];
            while remaining > 0 {
                let want = remaining.min(chunk.len() as u64) as usize;
                let read = archive.read(&mut chunk[..want])?;
                if read == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "tar 文件内容不完整",
                    ));
                }
                output.write_all(&chunk[..read])?;
                remaining -= read as u64;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(destination, fs::Permissions::from_mode(0o755));
            }
            return Ok(());
        }
        let padding = size.div_ceil(512) * 512;
        let mut skipped = 0_u64;
        let mut chunk = [0_u8; 8192];
        while skipped < padding {
            let want = (padding - skipped).min(chunk.len() as u64) as usize;
            let read = archive.read(&mut chunk[..want])?;
            if read == 0 {
                break;
            }
            skipped += read as u64;
        }
    }
}

fn tar_string(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn parse_octal(bytes: &[u8]) -> std::io::Result<u64> {
    let text = tar_string(bytes);
    let trimmed = text.trim_matches(|ch: char| ch.is_ascii_whitespace() || ch == '\0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string()))
}

fn probe_version(path: &Path) -> Result<String, String> {
    if !path.is_file() {
        return Err("未安装".into());
    }
    let spec = gately_proc::Spec::new(path).arg("--version");
    let Ok(bytes) = spec.output() else {
        return Err("程序无法运行".into());
    };
    let text = String::from_utf8_lossy(&bytes);
    Ok(version_re()
        .captures(&text)
        .and_then(|captures| captures.get(1))
        .map(|value| value.as_str().to_owned())
        .unwrap_or_default())
}

fn version_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"version (\S+)").expect("固定的正则应能编译"))
}

pub fn same_version(left: &str, right: &str) -> bool {
    normalize_version(left) == normalize_version(right)
}

fn normalize_version(value: &str) -> String {
    value
        .trim()
        .trim_start_matches('v')
        .to_lowercase()
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect()
}

pub fn version_newer(left: &str, right: &str) -> bool {
    let left = leading_numbers(left);
    let right = leading_numbers(right);
    if left.is_empty() || right.is_empty() {
        return false;
    }
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        if a != b {
            return a > b;
        }
    }
    false
}

fn leading_numbers(value: &str) -> Vec<u64> {
    let rest = value.trim().trim_start_matches('v');
    let end = rest
        .char_indices()
        .take_while(|(_, ch)| ch.is_ascii_digit() || *ch == '.')
        .map(|(index, ch)| index + ch.len_utf8())
        .last()
        .unwrap_or(0);
    rest[..end]
        .split('.')
        .filter(|part| !part.is_empty())
        .map(|part| part.parse::<u64>().unwrap_or(0))
        .collect()
}

fn valid_backup_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('.')
        && !id.contains('/')
        && !id.contains('\\')
        && Path::new(id).file_name().and_then(|value| value.to_str()) == Some(id)
}

fn list_backups(root: &Path) -> Vec<Backup> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if !kind.is_dir() {
            continue;
        }
        let id = entry.file_name().to_string_lossy().into_owned();
        if !valid_backup_id(&id) {
            continue;
        }
        let meta: Backup = fs::read(entry.path().join("meta.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or(Backup {
                id: id.clone(),
                version: String::new(),
                saved_at: String::new(),
            });
        out.push(Backup { id, ..meta });
    }
    out.sort_by(|a, b| b.id.cmp(&a.id));
    out
}

fn prune_backups(root: &Path) {
    let mut backups = list_backups(root);
    while backups.len() > MAX_BACKUPS {
        if let Some(old) = backups.pop() {
            let _ = fs::remove_dir_all(root.join(old.id));
        }
    }
}

fn unique_backup_id() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    format!("{}", now)
}

fn utc_stamp(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        day_seconds / 3600,
        (day_seconds % 3600) / 60,
        day_seconds % 60
    )
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_asset_names() {
        assert_eq!(
            asset_name("linux/amd64").unwrap(),
            "cloudflared-linux-amd64"
        );
        assert_eq!(
            asset_name("windows/x86_64").unwrap(),
            "cloudflared-windows-amd64.exe"
        );
        assert!(asset_name("freebsd/amd64").is_err());
    }

    #[test]
    fn parses_release_checksums_and_versions() {
        let body = "abc  cloudflared-linux-amd64\ndef  other\n";
        assert_eq!(find_checksum(body, "cloudflared-linux-amd64"), None);
        let digest = "a".repeat(64);
        let body = format!("{digest}  cloudflared-linux-amd64\n");
        assert_eq!(
            find_checksum(&body, "cloudflared-linux-amd64"),
            Some(digest)
        );
        assert!(same_version("v2024.1.0", "2024.1.0"));
        assert!(version_newer("v2024.2.0", "2024.1.0"));
        assert!(!version_newer("bad", "2024.1.0"));
    }

    #[test]
    fn validates_proxy_schemes() {
        assert!(validate_proxy("").is_ok());
        assert!(validate_proxy("http://127.0.0.1:7890").is_ok());
        assert!(validate_proxy("socks5h://127.0.0.1:1080").is_ok());
        assert!(validate_proxy("ftp://127.0.0.1").is_err());
    }
}
