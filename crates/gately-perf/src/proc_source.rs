#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
//! Linux `/proc` 采样源；解析逻辑写成纯函数，便于用文本夹具测试。
//!
//! 口径对应 Go `internal/sysstat`：CPU 使用率取整机 jiffies 差值，进程 CPU 按
//! USER_HZ=100 与整机核数归一化，内存与 RSS 从 kB 转字节，磁盘用 `stat -f`
//! 取得与 statvfs 等价的块计数。非 Linux 平台返回空快照，不影响运行状态。

use super::{HostSnapshot, HostSource};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

const MIN_INTERVAL: Duration = Duration::from_millis(300);
const CLOCK_TICKS: f64 = 100.0;

#[derive(Debug, Clone)]
struct RawSample {
    at: Instant,
    cpu_total: u64,
    cpu_idle: u64,
    proc_ticks: u64,
    if_bytes: HashMap<String, (u64, u64)>,
}

impl Default for RawSample {
    fn default() -> Self {
        Self {
            at: Instant::now(),
            cpu_total: 0,
            cpu_idle: 0,
            proc_ticks: 0,
            if_bytes: HashMap::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct DiskStat {
    total: u64,
    used: u64,
}

/// 读取宿主机 `/proc` 的真实采样源。
pub struct SystemSource {
    dir: PathBuf,
    prev: Mutex<Option<RawSample>>,
}

impl SystemSource {
    /// `dir` 用于定位配置目录所在分区的磁盘占用。
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            prev: Mutex::new(None),
        }
    }
}

impl HostSource for SystemSource {
    fn snapshot(&self) -> HostSnapshot {
        let first = read_raw();
        let previous = self
            .prev
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        let (previous, current) = match previous {
            None => {
                thread::sleep(MIN_INTERVAL);
                let current = read_raw();
                *self.prev.lock().unwrap_or_else(|error| error.into_inner()) =
                    Some(current.clone());
                (None, current)
            }
            Some(previous)
                if first
                    .at
                    .saturating_duration_since(previous.at)
                    .cmp(&MIN_INTERVAL)
                    .is_lt() =>
            {
                let remaining = MIN_INTERVAL.saturating_sub(first.at - previous.at);
                thread::sleep(remaining);
                let current = read_raw();
                *self.prev.lock().unwrap_or_else(|error| error.into_inner()) =
                    Some(current.clone());
                (Some(previous), current)
            }
            Some(previous) => {
                *self.prev.lock().unwrap_or_else(|error| error.into_inner()) = Some(first.clone());
                (Some(previous), first)
            }
        };

        let seconds = previous
            .as_ref()
            .map(|value| current.at.duration_since(value.at).as_secs_f64())
            .filter(|value| *value > 0.0);
        let cpu_usage = seconds.and_then(|_| {
            let previous = previous.as_ref()?;
            let total = current.cpu_total.saturating_sub(previous.cpu_total);
            let idle = current.cpu_idle.saturating_sub(previous.cpu_idle);
            if total == 0 {
                return None;
            }
            let usage = (total.saturating_sub(idle)) as f64 / total as f64 * 100.0;
            Some(usage.clamp(0.0, 100.0))
        });
        let process_cpu = seconds.and_then(|seconds| {
            let previous = previous.as_ref()?;
            let ticks = current.proc_ticks.saturating_sub(previous.proc_ticks);
            let cores = thread::available_parallelism()
                .map(|value| value.get() as f64)
                .unwrap_or(1.0);
            let usage = ticks as f64 / CLOCK_TICKS / seconds / cores * 100.0;
            Some(usage.clamp(0.0, 100.0))
        });
        let network_bytes = (!current.if_bytes.is_empty()).then(|| {
            current.if_bytes.values().fold(0u64, |sum, (rx, tx)| {
                sum.saturating_add(*rx).saturating_add(*tx)
            })
        });

        let (memory_total, memory_used) = memory_usage();
        let disk = read_disk(&self.dir);
        let (rss, fds) = process_status();

        HostSnapshot {
            hostname: hostname(),
            cpu_usage,
            cpu_load1: load_avg(),
            memory_used: memory_used.unwrap_or_default(),
            memory_total: memory_total.unwrap_or_default(),
            disk_used: disk.map(|value| value.used).unwrap_or_default(),
            disk_total: disk.map(|value| value.total).unwrap_or_default(),
            process_cpu,
            process_rss_bytes: rss,
            process_fds: fds,
            network_bytes,
            ..HostSnapshot::default()
        }
    }
}

/// `/proc/stat` 首行的 cpu 累计时间；iowait 与 idle 都算空闲。
fn parse_cpu_stat(line: &str) -> Option<(u64, u64)> {
    let mut fields = line.split_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    let mut total = 0u64;
    let mut idle = 0u64;
    for (index, value) in fields.enumerate() {
        let position = index + 1;
        if position > 8 {
            break;
        }
        let number = value.parse::<u64>().unwrap_or(0);
        total = total.saturating_add(number);
        if position == 4 || position == 5 {
            idle = idle.saturating_add(number);
        }
    }
    Some((total, idle))
}

/// `/proc/self/stat` 的 utime+stime；进程名可能含空格，从最后一个 `)` 后解析。
fn parse_self_stat(text: &str) -> Option<u64> {
    let end = text.rfind(')')?;
    let fields: Vec<&str> = text[end + 1..].split_whitespace().collect();
    if fields.len() <= 12 {
        return None;
    }
    let utime = fields[11].parse::<u64>().unwrap_or(0);
    let stime = fields[12].parse::<u64>().unwrap_or(0);
    Some(utime.saturating_add(stime))
}

/// `/proc/meminfo`：kB 转字节，老内核用 MemFree+Buffers+Cached 近似可用内存。
fn parse_meminfo(text: &str) -> Option<(u64, u64)> {
    let mut values = HashMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let Some(number) = value.split_whitespace().next() else {
            continue;
        };
        if let Ok(kb) = number.parse::<u64>() {
            values.insert(key.to_owned(), kb.saturating_mul(1024));
        }
    }
    let total = *values.get("MemTotal")?;
    if total == 0 {
        return None;
    }
    let available = values.get("MemAvailable").copied().unwrap_or_else(|| {
        values.get("MemFree").copied().unwrap_or_default()
            + values.get("Buffers").copied().unwrap_or_default()
            + values.get("Cached").copied().unwrap_or_default()
    });
    Some((total, available.min(total)))
}

fn parse_loadavg(text: &str) -> Option<f64> {
    text.split_whitespace()
        .next()?
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
}

/// `/proc/self/status` 的 VmRSS（kB→字节）与 Threads。
fn parse_status(text: &str) -> (u64, u64) {
    let mut rss = 0;
    let mut threads = 0;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let Some(number) = value.split_whitespace().next() else {
            continue;
        };
        match key {
            "VmRSS" => {
                rss = number.parse::<u64>().unwrap_or(0).saturating_mul(1024);
            }
            "Threads" => threads = number.parse::<u64>().unwrap_or(0),
            _ => {}
        }
    }
    (rss, threads)
}

/// `/proc/net/dev`：v[0] 为接收字节，v[8] 为发送字节。
fn parse_net_dev(text: &str) -> HashMap<String, (u64, u64)> {
    let mut result = HashMap::new();
    for line in text.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.len() < 9 {
            continue;
        }
        let rx = fields[0].parse::<u64>().unwrap_or(0);
        let tx = fields[8].parse::<u64>().unwrap_or(0);
        result.insert(name.trim().to_owned(), (rx, tx));
    }
    result
}

/// `stat -f -c '%S %b %f %a'` 的输出：块大小、总块数、整卷空闲块、可用块。
fn parse_disk_stat(text: &str) -> Option<DiskStat> {
    let mut fields = text.split_whitespace();
    let block_size = fields.next()?.parse::<u128>().ok()?;
    let blocks = fields.next()?.parse::<u128>().ok()?;
    let bfree = fields.next()?.parse::<u128>().ok()?;
    let _bavail = fields.next()?.parse::<u128>().ok()?;
    let total = block_size.checked_mul(blocks)?;
    if total == 0 || total > u64::MAX as u128 {
        return None;
    }
    let used = total.saturating_sub(block_size.saturating_mul(bfree));
    Some(DiskStat {
        total: total as u64,
        used: used as u64,
    })
}

#[cfg(target_os = "linux")]
fn read_disk(dir: &Path) -> Option<DiskStat> {
    let output = std::process::Command::new("stat")
        .args(["-f", "-c", "%S %b %f %a"])
        .arg(dir)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_disk_stat(&String::from_utf8_lossy(&output.stdout))
}

#[cfg(not(target_os = "linux"))]
fn read_disk(_dir: &Path) -> Option<DiskStat> {
    None
}

#[cfg(target_os = "linux")]
fn read_raw() -> RawSample {
    let mut sample = RawSample {
        at: Instant::now(),
        ..RawSample::default()
    };
    if let Ok(text) = std::fs::read_to_string("/proc/stat") {
        if let Some(line) = text.lines().next() {
            if let Some((total, idle)) = parse_cpu_stat(line) {
                sample.cpu_total = total;
                sample.cpu_idle = idle;
            }
        }
    }
    if let Ok(text) = std::fs::read_to_string("/proc/self/stat") {
        sample.proc_ticks = parse_self_stat(&text).unwrap_or_default();
    }
    if let Ok(text) = std::fs::read_to_string("/proc/net/dev") {
        sample.if_bytes = parse_net_dev(&text);
    }
    sample
}

#[cfg(not(target_os = "linux"))]
fn read_raw() -> RawSample {
    RawSample {
        at: Instant::now(),
        ..RawSample::default()
    }
}

#[cfg(target_os = "linux")]
fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .map(|text| text.trim().to_owned())
        .ok()
        .filter(|text| !text.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "gately".to_owned())
}

#[cfg(not(target_os = "linux"))]
fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "gately".to_owned())
}

#[cfg(target_os = "linux")]
fn memory_usage() -> (Option<u64>, Option<u64>) {
    match std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| parse_meminfo(&text))
    {
        Some((total, available)) => (Some(total), Some(total.saturating_sub(available))),
        None => (None, None),
    }
}

#[cfg(not(target_os = "linux"))]
fn memory_usage() -> (Option<u64>, Option<u64>) {
    (None, None)
}

#[cfg(target_os = "linux")]
fn load_avg() -> Option<f64> {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|text| parse_loadavg(&text))
}

#[cfg(not(target_os = "linux"))]
fn load_avg() -> Option<f64> {
    None
}

#[cfg(target_os = "linux")]
fn process_status() -> (u64, u64) {
    let rss = std::fs::read_to_string("/proc/self/status")
        .map(|text| parse_status(&text).0)
        .unwrap_or_default();
    let fds = std::fs::read_dir("/proc/self/fd")
        .map(|entries| entries.count() as u64)
        .unwrap_or_default();
    (rss, fds)
}

#[cfg(not(target_os = "linux"))]
fn process_status() -> (u64, u64) {
    (0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cpu_stat_with_iowait_as_idle() {
        let (total, idle) = parse_cpu_stat("cpu  10 2 3 40 5 6 7 8").unwrap();
        assert_eq!(total, 81);
        assert_eq!(idle, 45);
        assert!(parse_cpu_stat("cpu0 10 2 3 40 5 6 7 8").is_none());
    }

    #[test]
    fn parses_process_ticks_after_final_paren() {
        let text = "1 (gately test) S 0 0 0 0 0 0 0 0 0 0 7 9 0";
        assert_eq!(parse_self_stat(text), Some(16));
        assert_eq!(parse_self_stat("1 (gately) S"), None);
    }

    #[test]
    fn parses_loadavg_first_value() {
        assert_eq!(parse_loadavg(" 1.25 0.90 0.40 2/100 12345"), Some(1.25));
        assert_eq!(parse_loadavg("bad 0.90 0.40"), None);
    }

    #[test]
    fn parses_meminfo_and_status_units() {
        let meminfo =
            "MemTotal:        1000 kB\nMemFree: 200 kB\nBuffers: 100 kB\nCached: 300 kB\n";
        assert_eq!(parse_meminfo(meminfo), Some((1_024_000, 614_400)));
        let meminfo = "MemTotal: 1000 kB\nMemAvailable: 400 kB\n";
        assert_eq!(parse_meminfo(meminfo), Some((1_024_000, 409_600)));
        assert_eq!(
            parse_status("VmRSS:  2048 kB\nThreads: 7\n"),
            (2_097_152, 7)
        );
    }

    #[test]
    fn parses_network_and_disk_counters() {
        let net = "Inter-| Receive\n eth0: 100 0 0 0 0 0 0 0 200\n";
        let parsed = parse_net_dev(net);
        assert_eq!(parsed.get("eth0"), Some(&(100, 200)));
        let disk = parse_disk_stat("4096 1000 200 800").unwrap();
        assert_eq!(disk.total, 4_096_000);
        assert_eq!(disk.used, 3_276_800);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn system_source_reports_linux_fields() {
        let source = SystemSource::new("/tmp");
        let snapshot = source.snapshot();
        assert!(!snapshot.hostname.is_empty());
        assert!(snapshot.memory_total > 0);
        assert!(snapshot.process_fds > 0);
        assert!(snapshot.cpu_load1.is_some());
    }
}
