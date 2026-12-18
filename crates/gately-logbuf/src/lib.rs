use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 一条日志。`seq` 由缓冲分配并单调递增，前端用它做增量拉取；`time` 为 Unix 毫秒时间戳。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    #[serde(
        serialize_with = "serialize_time",
        deserialize_with = "deserialize_time"
    )]
    pub time: i64,
    pub level: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub fields: HashMap<String, String>,
}

const DEFAULT_FILE_BYTES: u64 = 2 << 20;
const DEFAULT_KEEP_BYTES: u64 = 32 << 20;
const MIN_ARCHIVE_FILE_BYTES: u64 = 1 << 20;
const MAX_ARCHIVE_FILE_BYTES: u64 = 16 << 20;
const MAX_SOURCES: usize = 1000;
const DAY_MS: i64 = 86_400_000;

/// 对应 Go 的 `logbuf.PersistOptions`。普通模式只留一份 `.1`，归档模式按天与大小切分并压缩。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistOptions {
    pub file_bytes: u64,
    pub archive: bool,
    pub keep_days: u32,
    pub keep_bytes: u64,
}

impl PersistOptions {
    pub fn plain(file_bytes: u64) -> Self {
        Self {
            file_bytes,
            archive: false,
            keep_days: 0,
            keep_bytes: 0,
        }
    }

    pub fn archived(keep_days: u32, keep_bytes: u64) -> Self {
        Self {
            file_bytes: 0,
            archive: true,
            keep_days,
            keep_bytes,
        }
    }

    fn normalized(self) -> Self {
        if !self.archive {
            return Self {
                file_bytes: if self.file_bytes == 0 {
                    DEFAULT_FILE_BYTES
                } else {
                    self.file_bytes
                },
                archive: false,
                keep_days: 0,
                keep_bytes: 0,
            };
        }
        let keep_bytes = if self.keep_bytes == 0 {
            DEFAULT_KEEP_BYTES
        } else {
            self.keep_bytes
        };
        let file_bytes = if self.file_bytes == 0 {
            (keep_bytes / 4).clamp(MIN_ARCHIVE_FILE_BYTES, MAX_ARCHIVE_FILE_BYTES)
        } else {
            self.file_bytes
        };
        Self {
            file_bytes,
            archive: true,
            keep_days: self.keep_days,
            keep_bytes,
        }
    }
}

#[derive(Debug, Clone)]
struct ArchiveFile {
    start_ms: i64,
    plain: Option<PathBuf>,
    gz: Option<PathBuf>,
}

impl ArchiveFile {
    fn paths(&self) -> Vec<PathBuf> {
        [self.plain.clone(), self.gz.clone()]
            .into_iter()
            .flatten()
            .collect()
    }
}

#[derive(Debug)]
struct PersistState {
    path: PathBuf,
    opt: PersistOptions,
    writer: Option<BufWriter<File>>,
    size: u64,
    start_ms: i64,
}

impl PersistState {
    fn backup_path(&self) -> PathBuf {
        with_suffix(&self.path, ".1")
    }

    fn sources_path(&self) -> PathBuf {
        sources_path(&self.path)
    }

    fn archive_name(&self, start_ms: i64) -> PathBuf {
        let stem = self.path.with_extension("");
        let base = stem
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "gately".to_owned());
        let stamp = format_archive_stamp(start_ms);
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        for index in 0..u32::MAX {
            let suffix = if index == 0 {
                String::new()
            } else {
                format!("-{index}")
            };
            let plain = parent.join(format!("{base}.{stamp}{suffix}.log"));
            let gz = parent.join(format!("{base}.{stamp}{suffix}.log.gz"));
            if !plain.exists() && !gz.exists() {
                return plain;
            }
        }
        parent.join(format!("{base}.{stamp}.log"))
    }

    fn reopen(&mut self) -> std::io::Result<()> {
        self.writer = Some(BufWriter::new(open_append(&self.path)?));
        Ok(())
    }

    fn close(&mut self) {
        if let Some(writer) = self.writer.take() {
            drop(writer);
        }
    }

    fn maintain(&mut self) {
        if !self.opt.archive {
            return;
        }
        remove_temp_files(&self.path);
        for archive in list_archives(&self.path) {
            let plain = archive.plain.clone();
            let gz = archive.gz.clone();
            if let Some(path) = plain {
                if gz.is_some() {
                    let _ = fs::remove_file(path);
                } else {
                    let _ = compress_file(&path);
                }
            }
        }
        self.prune();
    }

    fn prune(&self) {
        if !self.opt.archive {
            return;
        }
        let mut items: Vec<(Vec<PathBuf>, u64, i64)> = Vec::new();
        let backup = self.backup_path();
        if let Ok(meta) = fs::metadata(&backup) {
            items.push((
                vec![backup],
                meta.len(),
                meta.modified().map(file_time_ms).unwrap_or(0),
            ));
        }
        let archives = list_archives(&self.path);
        for (index, archive) in archives.iter().enumerate() {
            let mut end_ms = if index + 1 < archives.len() {
                archives[index + 1].start_ms
            } else {
                self.start_ms
            };
            if end_ms <= 0 {
                end_ms = now_ms();
            }
            let mut size: u64 = 0;
            let mut modified = 0;
            for path in archive.paths() {
                if let Ok(meta) = fs::metadata(&path) {
                    size = size.saturating_add(meta.len());
                    let mtime = meta.modified().map(file_time_ms).unwrap_or(0);
                    if modified == 0 || (mtime > 0 && mtime < modified) {
                        modified = mtime;
                    }
                }
            }
            if modified > 0 && modified < end_ms {
                end_ms = modified;
            }
            items.push((archive.paths(), size, end_ms));
        }
        let mut total = self.size;
        for (_, size, _) in &items {
            total = total.saturating_add(*size);
        }
        let cutoff = if self.opt.keep_days > 0 {
            now_ms().saturating_sub(i64::from(self.opt.keep_days) * DAY_MS)
        } else {
            0
        };
        for (paths, size, end_ms) in items {
            let expired = cutoff > 0 && end_ms < cutoff;
            if !expired && total <= self.opt.keep_bytes {
                break;
            }
            for path in paths {
                let _ = fs::remove_file(path);
            }
            total = total.saturating_sub(size);
        }
    }

    fn rotate(&mut self, _time_ms: i64) -> bool {
        self.close();
        let backup = self.backup_path();
        if !self.opt.archive {
            let _ = fs::remove_file(&backup);
            match fs::rename(&self.path, &backup) {
                Ok(()) => {
                    self.size = 0;
                    self.start_ms = 0;
                    return true;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    self.size = 0;
                    self.start_ms = 0;
                    return true;
                }
                Err(_) => return false,
            }
        }
        let start = if self.start_ms > 0 {
            self.start_ms
        } else {
            fs::metadata(&self.path)
                .and_then(|meta| meta.modified())
                .map(file_time_ms)
                .unwrap_or_else(|_| now_ms())
        };
        let archive = self.archive_name(start);
        match fs::rename(&self.path, &archive) {
            Ok(()) => {
                self.size = 0;
                self.start_ms = 0;
                self.maintain();
                true
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.size = 0;
                self.start_ms = 0;
                true
            }
            Err(_) => false,
        }
    }

    fn write(&mut self, line: &str, time_ms: i64) -> std::io::Result<()> {
        let incoming = u64::try_from(line.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let too_large = self.size.saturating_add(incoming) > self.opt.file_bytes;
        let new_day =
            self.opt.archive && self.start_ms > 0 && utc_day(self.start_ms) != utc_day(time_ms);
        if (too_large || new_day) && !self.rotate(time_ms) {
            // 轮转失败时继续追加，避免每条日志都重试改名。
        }
        if self.writer.is_none() {
            self.reopen()?;
        }
        if self.size == 0 {
            self.start_ms = time_ms;
        }
        let writer = self.writer.as_mut().expect("写入前已打开日志文件");
        writer.write_all(line.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        self.size = self.size.saturating_add(incoming);
        Ok(())
    }
}

#[derive(Debug)]
struct LogState {
    capacity: usize,
    next_seq: u64,
    entries: VecDeque<LogEntry>,
    modules: HashMap<String, VecDeque<LogEntry>>,
    sources: BTreeSet<String>,
    persist: Option<PersistState>,
}

#[derive(Debug)]
pub struct LogBuffer {
    state: Mutex<LogState>,
}

impl LogBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(LogState {
                capacity,
                // Go 版从 1 开始编号，0 用作“没有游标”。
                next_seq: 1,
                entries: VecDeque::with_capacity(capacity),
                modules: HashMap::new(),
                sources: BTreeSet::new(),
                persist: None,
            }),
        }
    }

    /// 打开 JSONL 日志：恢复当前文件、`.1` 备份和归档，并按配置持久化后续写入。
    pub fn open(
        capacity: usize,
        path: impl AsRef<Path>,
        options: PersistOptions,
    ) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let options = options.normalized();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let size = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        let start_ms = first_entry_time(&path).unwrap_or(0);
        let mut persist = PersistState {
            path: path.clone(),
            opt: options,
            writer: None,
            size,
            start_ms,
        };
        if options.archive {
            persist.maintain();
        }
        let mut history = Vec::new();
        for entry_path in history_paths(&path, options) {
            history.extend(read_entries(&entry_path));
        }
        history.sort_by_key(|entry| entry.seq);
        let next_seq = history
            .last()
            .map(|entry| entry.seq.saturating_add(1))
            .unwrap_or(1);
        let mut sources: BTreeSet<String> =
            read_sources(&sources_path(&path)).into_iter().collect();
        for entry in &history {
            if !entry.source.is_empty() && sources.len() < MAX_SOURCES {
                sources.insert(entry.source.clone());
            }
        }
        let mut entries = VecDeque::with_capacity(capacity);
        let modules = if capacity == 0 {
            HashMap::new()
        } else {
            let mut modules: HashMap<String, VecDeque<LogEntry>> = HashMap::new();
            for entry in history.into_iter().rev().take(capacity) {
                if !entry.source.is_empty() {
                    let lines = modules.entry(entry.source.clone()).or_default();
                    push_bounded(lines, entry.clone(), capacity);
                }
                push_bounded(&mut entries, entry, capacity);
            }
            modules
        };
        persist.reopen()?;
        Ok(Self {
            state: Mutex::new(LogState {
                capacity,
                next_seq,
                entries,
                modules,
                sources,
                persist: Some(persist),
            }),
        })
    }

    /// 运行时更新落盘设置：路径不变时只更新轮转与保留参数，路径变化时切换到新文件。
    pub fn configure_persist(
        &self,
        path: impl AsRef<Path>,
        options: PersistOptions,
    ) -> std::io::Result<()> {
        let path = path.as_ref().to_path_buf();
        let options = options.normalized();
        let mut state = self.lock();
        if let Some(persist) = state.persist.as_mut() {
            if persist.path == path {
                persist.opt = options;
                persist.maintain();
                return Ok(());
            }
            persist.close();
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let size = fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        let start_ms = first_entry_time(&path).unwrap_or(0);
        let mut persist = PersistState {
            path,
            opt: options,
            writer: None,
            size,
            start_ms,
        };
        if options.archive {
            persist.maintain();
        }
        persist.reopen()?;
        state.persist = Some(persist);
        Ok(())
    }

    /// 停止落盘，未写出的日志仍保留在内存缓冲。
    pub fn close_persist(&self) {
        let mut state = self.lock();
        if let Some(persist) = state.persist.as_mut() {
            persist.close();
        }
        state.persist = None;
    }

    fn lock(&self) -> MutexGuard<'_, LogState> {
        // 日志写入不能因为某个持有锁的线程 panic 而永久失效。
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub fn push(&self, level: &str, source: &str, message: impl Into<String>) {
        self.push_fields(level, source, message, Fields::new());
    }

    pub fn push_fields(
        &self,
        level: &str,
        source: &str,
        message: impl Into<String>,
        fields: Fields,
    ) {
        let mut entry = LogEntry {
            seq: 0,
            time: now_ms(),
            level: level.to_string(),
            source: source.to_string(),
            message: message.into(),
            fields,
        };
        let mut state = self.lock();
        // 序号用普通整数在锁内分配：Mutex 在 32 位 MIPS 上可用，AtomicU64 不可用。
        entry.seq = state.next_seq;
        state.next_seq = state.next_seq.saturating_add(1);
        let mut source_added = false;
        if !entry.source.is_empty() && state.sources.len() < MAX_SOURCES {
            source_added = state.sources.insert(entry.source.clone());
        }
        let capacity = state.capacity;
        push_bounded(&mut state.entries, entry.clone(), capacity);
        if !entry.source.is_empty() {
            let lines = state.modules.entry(entry.source.clone()).or_default();
            push_bounded(lines, entry.clone(), capacity);
        }
        let sources_to_save = if source_added {
            state.persist.as_ref().map(|persist| {
                (
                    persist.sources_path(),
                    state.sources.iter().cloned().collect::<Vec<_>>(),
                )
            })
        } else {
            None
        };
        if let Some(persist) = state.persist.as_mut() {
            if let Ok(line) = serde_json::to_string(&entry) {
                let _ = persist.write(&line, entry.time);
            }
        }
        if let Some((path, sources)) = sources_to_save {
            let _ = write_sources(&path, &sources);
        }
    }

    pub fn lines(&self, limit: usize) -> Vec<LogEntry> {
        self.lock()
            .entries
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn module_lines(&self, source: &str, limit: usize) -> Vec<LogEntry> {
        self.lock()
            .modules
            .get(source)
            .map(|lines| lines.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    /// 按序号区间与自定义条件查询日志；`limit` 为 0 表示不限，结果按序号升序。
    pub fn query<F>(&self, after: u64, before: u64, limit: usize, predicate: F) -> Vec<LogEntry>
    where
        F: Fn(&LogEntry) -> bool,
    {
        let snapshot: VecDeque<LogEntry> = self.lock().entries.iter().cloned().collect();
        query_lines(&snapshot, after, before, limit, predicate)
    }

    /// 查询内存日志；需要更早的日志时继续读取当前文件、`.1` 与全部归档，结果按序号升序。
    pub fn query_with_history<F>(
        &self,
        after: u64,
        before: u64,
        limit: usize,
        predicate: F,
    ) -> Vec<LogEntry>
    where
        F: Fn(&LogEntry) -> bool,
    {
        let mut out = self.query(after, before, limit, &predicate);
        let (oldest, paths) = {
            let state = self.lock();
            let Some(persist) = state.persist.as_ref() else {
                return out;
            };
            let oldest = state
                .entries
                .front()
                .map(|entry| entry.seq)
                .unwrap_or(state.next_seq);
            (oldest, history_paths(&persist.path, persist.opt))
        };
        // 内存已经覆盖到游标处时，不需要扫描文件；limit 为 0（导出）时始终读取全部历史。
        if limit > 0 && after.saturating_add(1) >= oldest {
            return out;
        }
        let mut seen = out.iter().map(|entry| entry.seq).collect::<HashSet<_>>();
        for path in paths {
            for entry in read_entries(&path) {
                if !seen.insert(entry.seq) {
                    continue;
                }
                if entry.seq <= after || (before > 0 && entry.seq >= before) {
                    continue;
                }
                if predicate(&entry) {
                    out.push(entry);
                }
            }
        }
        out.sort_by_key(|entry| entry.seq);
        if limit > 0 && out.len() > limit {
            let start = out.len() - limit;
            out.drain(..start);
        }
        out
    }

    /// 与 `query` 相同，但只查询指定来源的日志。
    pub fn query_source<F>(
        &self,
        source: &str,
        after: u64,
        before: u64,
        limit: usize,
        predicate: F,
    ) -> Vec<LogEntry>
    where
        F: Fn(&LogEntry) -> bool,
    {
        let snapshot: VecDeque<LogEntry> = self
            .lock()
            .modules
            .get(source)
            .map(|lines| lines.iter().cloned().collect())
            .unwrap_or_default();
        query_lines(&snapshot, after, before, limit, predicate)
    }

    /// 返回出现过的全部非空来源，按名称排序。
    pub fn sources(&self) -> Vec<String> {
        self.lock().sources.iter().cloned().collect()
    }

    pub fn clear_module(&self, source: &str) {
        self.lock().modules.remove(source);
    }

    /// 清空全部日志与来源（含当前文件、`.1`、全部归档与来源记录）；序号继续递增。
    pub fn clear(&self) {
        let mut state = self.lock();
        state.entries.clear();
        state.modules.clear();
        state.sources.clear();
        if let Some(persist) = state.persist.as_mut() {
            let mut paths = vec![
                persist.path.clone(),
                persist.backup_path(),
                persist.sources_path(),
            ];
            let archived = persist.opt.archive;
            if archived {
                for archive in list_archives(&persist.path) {
                    paths.extend(archive.paths());
                }
            }
            persist.close();
            for path in paths {
                let _ = fs::remove_file(path);
            }
            if archived {
                remove_temp_files(&persist.path);
            }
            persist.size = 0;
            persist.start_ms = 0;
            let _ = persist.reopen();
        }
    }

    pub fn set_capacity(&self, capacity: usize) {
        let mut state = self.lock();
        state.capacity = capacity;
        while state.entries.len() > capacity {
            state.entries.pop_front();
        }
        for lines in state.modules.values_mut() {
            while lines.len() > capacity {
                lines.pop_front();
            }
        }
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path
        .file_name()
        .map(OsString::from)
        .unwrap_or_else(|| OsString::from("gately.log"));
    name.push(suffix);
    path.with_file_name(name)
}

fn sources_path(path: &Path) -> PathBuf {
    with_suffix(&path.with_extension(""), ".sources")
}

fn history_paths(path: &Path, options: PersistOptions) -> Vec<PathBuf> {
    let mut paths = vec![path.to_path_buf()];
    if options.archive {
        let mut archives = list_archives(path);
        archives.reverse();
        for archive in archives {
            let mut found = archive.paths();
            found.reverse();
            paths.extend(found);
        }
    }
    paths.push(with_suffix(path, ".1"));
    paths
}

fn list_archives(path: &Path) -> Vec<ArchiveFile> {
    let Some(parent) = path.parent() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let stem = path.with_extension("");
    let Some(base) = stem
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
    else {
        return Vec::new();
    };
    let prefix = format!("{base}.");
    let mut by_key: BTreeMap<(i64, u32), ArchiveFile> = BTreeMap::new();
    for entry in entries.flatten() {
        if !entry
            .file_type()
            .map(|kind| kind.is_file())
            .unwrap_or(false)
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(rest) = name.strip_prefix(prefix.as_str()) else {
            continue;
        };
        let Some(dot) = rest.find(".log") else {
            continue;
        };
        let (head, extension) = rest.split_at(dot);
        if extension != ".log" && extension != ".log.gz" {
            continue;
        }
        let bytes = head.as_bytes();
        if bytes.len() < 16 {
            continue;
        }
        let n = if bytes.len() == 16 {
            0
        } else if bytes[16] == b'-' {
            let Some(value) = head.get(17..).and_then(|value| value.parse::<u32>().ok()) else {
                continue;
            };
            value
        } else {
            continue;
        };
        let Some(start_ms) = parse_archive_stamp(&head[..16]) else {
            continue;
        };
        let archive = by_key.entry((start_ms, n)).or_insert_with(|| ArchiveFile {
            start_ms,
            plain: None,
            gz: None,
        });
        let target = parent.join(&name);
        if extension == ".log.gz" {
            archive.gz = Some(target);
        } else {
            archive.plain = Some(target);
        }
    }
    by_key.into_values().collect()
}

fn remove_temp_files(path: &Path) {
    let Some(parent) = path.parent() else {
        return;
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    let stem = path.with_extension("");
    let Some(base) = stem
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
    else {
        return;
    };
    let prefix = format!("{base}.");
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry
            .file_type()
            .map(|kind| kind.is_file())
            .unwrap_or(false)
            && name.starts_with(&prefix)
            && name.ends_with(".log.gz.tmp")
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn open_append(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn open_new(path: &Path) -> std::io::Result<File> {
    let _ = fs::remove_file(path);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn compress_file(path: &Path) -> std::io::Result<()> {
    let mut input = File::open(path)?;
    let meta = input.metadata()?;
    let tmp = with_suffix(path, ".gz.tmp");
    let output = open_new(&tmp)?;
    let mut encoder = GzEncoder::new(BufWriter::new(output), Compression::default());
    std::io::copy(&mut input, &mut encoder)?;
    let mut writer = encoder.finish()?;
    writer.flush()?;
    let archive = with_suffix(path, ".gz");
    if let Err(error) = fs::rename(&tmp, &archive) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    if let Ok(modified) = meta.modified() {
        if let Ok(file) = File::open(&archive) {
            let _ = file.set_modified(modified);
        }
    }
    fs::remove_file(path)
}

fn file_time_ms(time: SystemTime) -> i64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_millis()).unwrap_or(i64::MAX),
        Err(error) => -i64::try_from(error.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TimeValue {
    Number(i64),
    Text(String),
}

fn serialize_time<S>(time: &i64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&format_rfc3339_ms(*time))
}

fn deserialize_time<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    match TimeValue::deserialize(deserializer)? {
        TimeValue::Number(value) => Ok(value),
        TimeValue::Text(value) => {
            parse_rfc3339_ms(&value).ok_or_else(|| serde::de::Error::custom("invalid log time"))
        }
    }
}

fn format_rfc3339_ms(time: i64) -> String {
    let seconds = time.div_euclid(1000);
    let millis = time.rem_euclid(1000);
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        day_seconds / 3600,
        (day_seconds % 3600) / 60,
        day_seconds % 60
    )
}

fn parse_rfc3339_ms(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = value.get(0..4)?.parse().ok()?;
    let month: u32 = value.get(5..7)?.parse().ok()?;
    let day: u32 = value.get(8..10)?.parse().ok()?;
    let hour: i64 = value.get(11..13)?.parse().ok()?;
    let minute: i64 = value.get(14..16)?.parse().ok()?;
    let second: i64 = value.get(17..19)?.parse().ok()?;
    let mut index = 19;
    let mut millis = 0i64;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        let fraction = value.get(start..index)?;
        if fraction.is_empty() {
            return None;
        }
        let digits = &fraction[..fraction.len().min(3)];
        millis = digits.parse::<i64>().ok()? * 10_i64.pow((3 - digits.len()) as u32);
    }
    let offset = match value.get(index..)? {
        "Z" => 0,
        rest if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) => {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            let hours: i64 = rest.get(1..3)?.parse().ok()?;
            let minutes: i64 = rest.get(4..6)?.parse().ok()?;
            sign * (hours * 3600 + minutes * 60)
        }
        _ => return None,
    };
    let days = days_from_civil(year, month, day);
    Some((days * 86_400 + hour * 3600 + minute * 60 + second - offset) * 1000 + millis)
}

fn format_archive_stamp(time: i64) -> String {
    let seconds = time.div_euclid(1000);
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

fn parse_archive_stamp(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() != 16 || bytes[8] != b'T' || bytes[15] != b'Z' {
        return None;
    }
    let year: i64 = value.get(0..4)?.parse().ok()?;
    let month: u32 = value.get(4..6)?.parse().ok()?;
    let day: u32 = value.get(6..8)?.parse().ok()?;
    let hour: i64 = value.get(9..11)?.parse().ok()?;
    let minute: i64 = value.get(11..13)?.parse().ok()?;
    let second: i64 = value.get(13..15)?.parse().ok()?;
    Some((days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second) * 1000)
}

fn utc_day(time: i64) -> i64 {
    time.div_euclid(DAY_MS)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let adjusted_year = year - i64::from(month <= 2);
    let era = if adjusted_year >= 0 {
        adjusted_year
    } else {
        adjusted_year - 399
    } / 400;
    let year_of_era = adjusted_year - era * 400;
    let month_prime = i64::from(month) + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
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

fn first_entry_time(path: &Path) -> Option<i64> {
    read_entries(path).first().map(|entry| entry.time)
}

fn read_entries(path: &Path) -> Vec<LogEntry> {
    let bytes = if path.extension().and_then(|ext| ext.to_str()) == Some("gz") {
        let Ok(file) = File::open(path) else {
            return Vec::new();
        };
        let mut decoder = GzDecoder::new(file);
        let mut data = Vec::new();
        if decoder.read_to_end(&mut data).is_err() {
            return Vec::new();
        }
        data
    } else {
        let Ok(data) = fs::read(path) else {
            return Vec::new();
        };
        data
    };
    String::from_utf8_lossy(&bytes)
        .lines()
        .filter_map(|line| serde_json::from_str::<LogEntry>(line).ok())
        .filter(|entry| entry.seq > 0)
        .collect()
}

fn read_sources(path: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(values) = serde_json::from_str::<Vec<String>>(&text) else {
        return Vec::new();
    };
    values
        .into_iter()
        .filter(|value| !value.is_empty())
        .collect()
}

fn write_sources(path: &Path, sources: &[String]) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(sources).unwrap_or_else(|_| b"[]".to_vec());
    let tmp = with_suffix(path, ".tmp");
    fs::write(&tmp, bytes)?;
    let _ = fs::remove_file(path);
    if let Err(error) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    Ok(())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn query_lines<F>(
    lines: &VecDeque<LogEntry>,
    after: u64,
    before: u64,
    limit: usize,
    predicate: F,
) -> Vec<LogEntry>
where
    F: Fn(&LogEntry) -> bool,
{
    let mut out = Vec::new();
    for entry in lines.iter().rev() {
        if before > 0 && entry.seq >= before {
            continue;
        }
        if entry.seq <= after || !predicate(entry) {
            continue;
        }
        out.push(entry.clone());
        if limit > 0 && out.len() >= limit {
            break;
        }
    }
    out.reverse();
    out
}

fn push_bounded(lines: &mut VecDeque<LogEntry>, entry: LogEntry, capacity: usize) {
    if capacity == 0 {
        return;
    }
    lines.push_back(entry);
    while lines.len() > capacity {
        lines.pop_front();
    }
}

pub const LEVEL_DEBUG: &str = "debug";
pub const LEVEL_INFO: &str = "info";
pub const LEVEL_WARN: &str = "warn";
pub const LEVEL_ERROR: &str = "error";
pub const FIELD_IP: &str = "ip";
pub const FIELD_HOST: &str = "host";
pub const FIELD_SITE: &str = "site";
pub const FIELD_STATUS: &str = "status";
pub const FIELD_LISTENER: &str = "listener";
pub const FIELD_DENY: &str = "deny";
pub const FIELD_ADMIN: &str = "admin";
pub const DENY_BAN: &str = "ban";

pub type Fields = HashMap<String, String>;
pub type NoiseFn = Arc<dyn Fn(&str) -> bool + Send + Sync + 'static>;
pub type TlsHookFn = Arc<dyn Fn(&str, &str) + Send + Sync + 'static>;

pub type HideIpFn = Arc<dyn Fn(&str) -> bool + Send + Sync + 'static>;

/// 按字段隐藏日志的条件：value 为空表示字段存在且非空即命中。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FieldCond {
    pub key: String,
    pub value: String,
}

impl FieldCond {
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
        }
    }

    fn hit(&self, entry: &LogEntry) -> bool {
        let value = entry
            .fields
            .get(&self.key)
            .map(String::as_str)
            .unwrap_or("");
        if self.value.is_empty() {
            !value.is_empty()
        } else {
            value == self.value
        }
    }
}

/// 状态码闭区间。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusRange {
    pub min: i32,
    pub max: i32,
}

#[derive(Debug, Default, Clone)]
struct IpSet {
    prefixes: Vec<(IpAddr, u8)>,
    texts: Vec<String>,
}

impl IpSet {
    fn is_empty(&self) -> bool {
        self.prefixes.is_empty() && self.texts.is_empty()
    }

    fn add(&mut self, item: &str) {
        let item = item.trim();
        if item.is_empty() {
            return;
        }
        if let Some((addr, bits)) = parse_prefix(item) {
            self.prefixes.push((unmap_addr(addr), bits));
        } else if let Some(addr) = parse_addr_value(item) {
            let addr = unmap_addr(addr);
            let bits = if addr.is_ipv4() { 32 } else { 128 };
            self.prefixes.push((addr, bits));
        } else {
            self.texts.push(item.to_lowercase());
        }
    }

    fn matches(&self, value: &str) -> bool {
        if let Some(addr) = parse_addr_value(value) {
            let addr = unmap_addr(addr);
            for (prefix, bits) in &self.prefixes {
                if prefix_contains(*prefix, *bits, addr) {
                    return true;
                }
            }
        }
        let text = value.to_lowercase();
        self.texts.iter().any(|item| text.contains(item))
    }
}

/// 客户端地址条件：命中任意包含项且未命中排除项时通过。
#[derive(Debug, Default, Clone)]
pub struct IpMatcher {
    include: IpSet,
    exclude: IpSet,
}

impl IpMatcher {
    /// 解析逗号/空格分隔的地址条件，前缀 `!` 或 `-` 表示排除；无有效项时返回 None。
    pub fn parse(value: &str) -> Option<Self> {
        let mut matcher = Self::default();
        for item in split_list(value) {
            let (item, exclude) = if let Some(rest) = item.strip_prefix('!') {
                (rest, true)
            } else if let Some(rest) = item.strip_prefix('-') {
                (rest, true)
            } else {
                (item, false)
            };
            if item.is_empty() {
                continue;
            }
            if exclude {
                matcher.exclude.add(item);
            } else {
                matcher.include.add(item);
            }
        }
        (!matcher.include.is_empty() || !matcher.exclude.is_empty()).then_some(matcher)
    }

    pub fn matches_entry(&self, entry: &LogEntry) -> bool {
        let addrs = if let Some(ip) = entry.fields.get(FIELD_IP) {
            vec![ip.clone()]
        } else {
            addr_tokens(&entry.message)
        };
        if !self.exclude.is_empty() && addrs.iter().any(|item| self.exclude.matches(item)) {
            return false;
        }
        self.include.is_empty() || addrs.iter().any(|item| self.include.matches(item))
    }
}

/// 日志过滤条件；各条件之间为“且”的关系。
#[derive(Default, Clone)]
pub struct Filter {
    pub min_level: String,
    pub source: String,
    pub terms: Vec<String>,
    pub excludes: Vec<String>,
    pub ip: Option<IpMatcher>,
    pub host: String,
    pub site: String,
    pub listener: String,
    pub status: Vec<StatusRange>,
    pub hide: Vec<FieldCond>,
    pub hide_ip: Option<HideIpFn>,
    /// 日志时间为 Unix 毫秒，含两端。
    pub from: Option<i64>,
    pub to: Option<i64>,
}

impl Filter {
    pub fn is_empty(&self) -> bool {
        self.min_level.is_empty()
            && self.source.is_empty()
            && self.terms.is_empty()
            && self.excludes.is_empty()
            && self.ip.is_none()
            && self.host.is_empty()
            && self.site.is_empty()
            && self.listener.is_empty()
            && self.status.is_empty()
            && self.hide.is_empty()
            && self.hide_ip.is_none()
            && self.from.is_none()
            && self.to.is_none()
    }

    pub fn matches(&self, entry: &LogEntry) -> bool {
        if self.is_empty() {
            return true;
        }
        if !self.min_level.is_empty() && level_rank(&entry.level) < level_rank(&self.min_level) {
            return false;
        }
        if !self.source.is_empty() && !entry.source.eq_ignore_ascii_case(&self.source) {
            return false;
        }
        if self.from.is_some_and(|from| entry.time < from) {
            return false;
        }
        if self.to.is_some_and(|to| entry.time > to) {
            return false;
        }
        if self.hide.iter().any(|cond| cond.hit(entry)) {
            return false;
        }
        if let Some(hide_ip) = &self.hide_ip {
            if let Some(ip) = entry.fields.get(FIELD_IP) {
                if hide_ip(ip) {
                    return false;
                }
            }
        }
        if !self.status.is_empty() && !self.match_status(entry) {
            return false;
        }
        if !self.host.is_empty() && !self.match_host(entry) {
            return false;
        }
        if !self.site.is_empty()
            && !entry
                .fields
                .get(FIELD_SITE)
                .is_some_and(|value| value.eq_ignore_ascii_case(&self.site))
        {
            return false;
        }
        if !self.listener.is_empty()
            && entry.fields.get(FIELD_LISTENER).map(String::as_str) != Some(self.listener.as_str())
        {
            return false;
        }
        if self.ip.as_ref().is_some_and(|ip| !ip.matches_entry(entry)) {
            return false;
        }
        if !self.terms.is_empty() || !self.excludes.is_empty() {
            let text = self.search_text(entry);
            if self.terms.iter().any(|term| !text.contains(term)) {
                return false;
            }
            if self.excludes.iter().any(|term| text.contains(term)) {
                return false;
            }
        }
        true
    }

    fn match_status(&self, entry: &LogEntry) -> bool {
        let Ok(code) = entry
            .fields
            .get(FIELD_STATUS)
            .map(String::as_str)
            .unwrap_or("")
            .parse::<i32>()
        else {
            return false;
        };
        self.status
            .iter()
            .any(|range| code >= range.min && code <= range.max)
    }

    fn match_host(&self, entry: &LogEntry) -> bool {
        let host = entry.fields.get(FIELD_HOST);
        let site = entry.fields.get(FIELD_SITE);
        if host.is_none() && site.is_none() {
            return entry.message.to_lowercase().contains(&self.host);
        }
        host.is_some_and(|value| value.to_lowercase().contains(&self.host))
            || site.is_some_and(|value| value.to_lowercase().contains(&self.host))
    }

    fn search_text(&self, entry: &LogEntry) -> String {
        let mut text = String::with_capacity(entry.source.len() + entry.message.len() + 32);
        text.push_str(&entry.source);
        text.push('\n');
        text.push_str(&entry.message);
        for (key, value) in &entry.fields {
            if key == FIELD_LISTENER {
                continue;
            }
            text.push('\n');
            text.push_str(value);
        }
        text.to_lowercase()
    }
}

fn level_rank(level: &str) -> i32 {
    match level {
        LEVEL_DEBUG => 0,
        LEVEL_INFO => 1,
        LEVEL_WARN => 2,
        LEVEL_ERROR => 3,
        _ => -1,
    }
}

pub fn valid_level(level: &str) -> bool {
    matches!(level, LEVEL_DEBUG | LEVEL_INFO | LEVEL_WARN | LEVEL_ERROR)
}

/// 解析状态码条件：`404`、`4xx`、`500-599`，多项以逗号或空格分隔。
pub fn parse_status(value: &str) -> Option<Vec<StatusRange>> {
    let mut out = Vec::new();
    for item in split_list(value) {
        let item = item.to_lowercase();
        let bytes = item.as_bytes();
        let range = if bytes.len() == 3 && &bytes[1..] == b"xx" && (b'1'..=b'5').contains(&bytes[0])
        {
            let min = i32::from(bytes[0] - b'0') * 100;
            StatusRange { min, max: min + 99 }
        } else if let Some((lo, hi)) = item.split_once('-') {
            let min = lo.parse::<i32>().ok()?;
            let max = hi.parse::<i32>().ok()?;
            if min > max {
                return None;
            }
            StatusRange { min, max }
        } else {
            let code = item.parse::<i32>().ok()?;
            StatusRange {
                min: code,
                max: code,
            }
        };
        if range.min < 100 || range.max > 599 {
            return None;
        }
        out.push(range);
    }
    Some(out)
}

/// 把关键词拆成包含词与排除词；双引号包住短语，词首 `-` 表示排除。
pub fn parse_keywords(value: &str) -> (Vec<String>, Vec<String>) {
    fn emit(
        current: &mut String,
        negative: bool,
        has: bool,
        terms: &mut Vec<String>,
        excludes: &mut Vec<String>,
    ) {
        if has && !current.is_empty() {
            let word = current.to_lowercase();
            if negative {
                excludes.push(word);
            } else {
                terms.push(word);
            }
        }
        current.clear();
    }

    let (mut terms, mut excludes) = (Vec::new(), Vec::new());
    let (mut current, mut quoted, mut negative, mut has) = (String::new(), false, false, false);
    for ch in value.chars() {
        match ch {
            '"' if quoted => {
                emit(&mut current, negative, has, &mut terms, &mut excludes);
                quoted = false;
                negative = false;
                has = false;
            }
            '"' => {
                quoted = true;
                has = true;
            }
            c if !quoted && matches!(c, ' ' | '\t' | '　') => {
                emit(&mut current, negative, has, &mut terms, &mut excludes);
                quoted = false;
                negative = false;
                has = false;
            }
            '-' if !quoted && !has => {
                negative = true;
                has = true;
            }
            c => {
                current.push(c);
                has = true;
            }
        }
    }
    emit(&mut current, negative, has, &mut terms, &mut excludes);
    (terms, excludes)
}

fn split_list(value: &str) -> Vec<&str> {
    value
        .split([',', '，', ' ', '\t', ';'])
        .filter(|item| !item.is_empty())
        .collect()
}

fn parse_prefix(value: &str) -> Option<(IpAddr, u8)> {
    let (addr, bits) = value.split_once('/')?;
    let addr = parse_addr_value(addr)?;
    let bits = bits.parse::<u8>().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (bits <= max).then_some((addr, bits))
}

fn parse_addr_value(value: &str) -> Option<IpAddr> {
    let value = value.trim();
    if let Ok(addr) = value.parse::<IpAddr>() {
        return Some(addr);
    }
    value.parse::<SocketAddr>().ok().map(|addr| addr.ip())
}

fn unmap_addr(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(value) => value
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(value)),
        addr => addr,
    }
}

fn prefix_contains(prefix: IpAddr, bits: u8, target: IpAddr) -> bool {
    match (unmap_addr(prefix), unmap_addr(target)) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

fn addr_tokens(message: &str) -> Vec<String> {
    fn is_addr_char(ch: char) -> bool {
        ch.is_ascii_hexdigit() || matches!(ch, '.' | ':' | '[' | ']')
    }
    let mut out = Vec::new();
    let mut start = None;
    for (index, ch) in message.char_indices() {
        if is_addr_char(ch) {
            if start.is_none() {
                start = Some(index);
            }
            continue;
        }
        if let Some(begin) = start.take() {
            let token = message[begin..index].trim_matches(|c| c == '.' || c == ':');
            let token = if token.starts_with('[') && token.ends_with(']') && token.len() >= 2 {
                &token[1..token.len() - 1]
            } else {
                token
            };
            if token.contains('.') || token.contains(':') {
                out.push(token.to_owned());
            }
        }
    }
    if let Some(begin) = start {
        let token = message[begin..].trim_matches(|c| c == '.' || c == ':');
        let token = if token.starts_with('[') && token.ends_with(']') && token.len() >= 2 {
            &token[1..token.len() - 1]
        } else {
            token
        };
        if token.contains('.') || token.contains(':') {
            out.push(token.to_owned());
        }
    }
    out
}

/// 绑定来源标签与结构化字段的日志写入器。
#[derive(Debug, Clone)]
pub struct Logger {
    buffer: Arc<LogBuffer>,
    source: String,
    fields: Fields,
}

impl Logger {
    pub fn new(buffer: Arc<LogBuffer>, source: impl Into<String>) -> Self {
        Self {
            buffer,
            source: source.into(),
            fields: Fields::new(),
        }
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn push(&self, level: &str, message: impl Into<String>) {
        self.buffer
            .push_fields(level, &self.source, message, self.fields.clone());
    }

    pub fn debug(&self, message: impl Into<String>) {
        self.push(LEVEL_DEBUG, message);
    }

    pub fn info(&self, message: impl Into<String>) {
        self.push(LEVEL_INFO, message);
    }

    pub fn warn(&self, message: impl Into<String>) {
        self.push(LEVEL_WARN, message);
    }

    pub fn error(&self, message: impl Into<String>) {
        self.push(LEVEL_ERROR, message);
    }

    /// 返回附带结构化字段的写入器；空值字段被忽略。
    pub fn with(&self, fields: Fields) -> Self {
        let mut merged = self.fields.clone();
        for (key, value) in fields {
            if !value.is_empty() {
                merged.insert(key, value);
            }
        }
        Self {
            buffer: Arc::clone(&self.buffer),
            source: self.source.clone(),
            fields: merged,
        }
    }

    pub fn server_error_log(&self) -> ServerErrorLog {
        ServerErrorLog {
            buffer: Arc::clone(&self.buffer),
            source: self.source.clone(),
            fields: self.fields.clone(),
            is_noise: None,
            on_tls: None,
            throttle: Duration::from_secs(60),
            seen: Mutex::new(HashMap::new()),
        }
    }

    pub fn server_error_log_with(&self, is_noise: NoiseFn) -> ServerErrorLog {
        self.server_error_log_hook(Some(is_noise), None)
    }

    /// 每次 TLS 握手失败都在记录日志之前同步调用 `on_tls`，不受节流影响。
    pub fn server_error_log_hook(
        &self,
        is_noise: Option<NoiseFn>,
        on_tls: Option<TlsHookFn>,
    ) -> ServerErrorLog {
        ServerErrorLog {
            is_noise,
            on_tls,
            ..self.server_error_log()
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ThrottleState {
    last: Instant,
    suppressed: usize,
}

/// 可设置为 `http.Server` 错误日志输出端的写入器。
pub struct ServerErrorLog {
    buffer: Arc<LogBuffer>,
    source: String,
    fields: Fields,
    is_noise: Option<NoiseFn>,
    on_tls: Option<TlsHookFn>,
    throttle: Duration,
    seen: Mutex<HashMap<String, ThrottleState>>,
}

const SERVER_LOG_MAX_KEYS: usize = 256;
const TLS_LOG_PREFIX: &str = "http: TLS handshake error from ";

impl ServerErrorLog {
    pub fn with_throttle(mut self, throttle: Duration) -> Self {
        self.throttle = throttle;
        self
    }

    pub fn set_throttle(&mut self, throttle: Duration) {
        self.throttle = throttle;
    }

    /// 写入一条已经格式化的错误日志，返回写入的字节数。
    pub fn log(&self, msg: impl AsRef<str>) -> usize {
        let msg = msg.as_ref();
        let trimmed = msg.trim();

        if let Some(hook) = &self.on_tls {
            if let Some((addr, reason)) = parse_tls_failure(trimmed) {
                hook(&addr, &reason);
            }
        }

        let (mut level, mut text, key) = classify_server_log(trimmed);
        let mut key = key;
        if level == LEVEL_WARN {
            if let Some(is_noise) = &self.is_noise {
                let caller_noise = key
                    .strip_prefix("tls:")
                    .is_some_and(|reason| is_noise(reason));
                if caller_noise {
                    level = LEVEL_DEBUG;
                    key = "tls-noise:caller".to_owned();
                }
            }
        }

        if level == LEVEL_DEBUG && key.is_empty() {
            self.buffer
                .push_fields(level, &self.source, text, self.fields.clone());
            return msg.len();
        }

        let mut seen = self.seen.lock().unwrap_or_else(|error| error.into_inner());
        let now = Instant::now();
        if let Some(state) = seen.get_mut(&key) {
            if now.duration_since(state.last) < self.throttle {
                state.suppressed += 1;
                return msg.len();
            }
        }
        if !seen.contains_key(&key) && seen.len() >= SERVER_LOG_MAX_KEYS {
            seen.clear();
        }
        let state = seen.entry(key).or_insert(ThrottleState {
            last: now,
            suppressed: 0,
        });
        let suppressed = state.suppressed;
        state.last = now;
        state.suppressed = 0;
        drop(seen);

        if suppressed > 0 {
            text.push_str(&format!(
                "（此前 {} 内同类错误另有 {} 次）",
                format_duration(self.throttle),
                suppressed
            ));
        }
        self.buffer
            .push_fields(level, &self.source, text, self.fields.clone());
        msg.len()
    }
}

/// 取出 net/http 握手失败日志中的来源地址与原因。
pub fn parse_tls_failure(msg: &str) -> Option<(String, String)> {
    let rest = msg.strip_prefix(TLS_LOG_PREFIX)?;
    let (addr, reason) = rest.split_once(": ")?;
    Some((addr.to_owned(), reason.to_owned()))
}

/// 解析 net/http 错误日志，返回级别、展示文本与节流键。
pub fn classify_server_log(msg: &str) -> (&'static str, String, String) {
    let Some(rest) = msg.strip_prefix(TLS_LOG_PREFIX) else {
        return (LEVEL_WARN, msg.to_owned(), msg.to_owned());
    };
    let Some((addr, reason)) = rest.split_once(": ") else {
        return (LEVEL_WARN, format!("TLS 握手失败: {rest}"), rest.to_owned());
    };
    let text = format!("TLS 握手失败（来自 {addr}）: {reason}");
    let lower = reason.to_lowercase();
    if lower == "eof"
        || lower.contains("connection reset")
        || lower.contains("i/o timeout")
        || lower.contains("broken pipe")
    {
        return (LEVEL_DEBUG, text, String::new());
    }
    if is_client_tls_noise(&lower) {
        let key = lower.split(';').next().unwrap_or("");
        return (LEVEL_DEBUG, text, format!("tls-noise:{key}"));
    }
    (LEVEL_WARN, text, format!("tls:{reason}"))
}

/// 访客能力或行为导致、与服务端配置无关的握手失败原因（小写）。
const CLIENT_TLS_NOISE: &[&str] = &[
    "client offered only unsupported versions",
    "remote error: tls: protocol version not supported",
    "unsupported sslv2 handshake received",
    "no cipher suite supported by both client and server",
    "no key exchanges supported by both client and server",
    "no supported elliptic curves offered",
    "client requested unsupported application protocols",
    "client sent an http request to an https server",
    "first record does not look like a tls handshake",
    "oversized record received",
    "unexpected eof",
];

pub fn is_client_tls_noise(lower: &str) -> bool {
    CLIENT_TLS_NOISE.iter().any(|s| lower.contains(s))
}

fn format_duration(duration: Duration) -> String {
    if duration.is_zero() {
        return "0s".to_owned();
    }
    let secs = duration.as_secs();
    if secs >= 60 && duration.subsec_nanos() == 0 {
        let minutes = secs / 60;
        let rest = secs % 60;
        if rest == 0 {
            return format!("{minutes}m0s");
        }
        return format!("{minutes}m{rest}s");
    }
    format!("{duration:?}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ordered(buf: &LogBuffer) -> Vec<LogEntry> {
        let mut entries = buf.lines(usize::MAX);
        entries.reverse();
        entries
    }

    #[test]
    fn keeps_global_and_module_logs() {
        let buf = LogBuffer::new(2);
        buf.push("info", "frp", "one");
        buf.push("warn", "frp", "two");
        buf.push("error", "ssl", "three");
        assert_eq!(buf.lines(10).len(), 2);
        assert_eq!(buf.module_lines("frp", 10)[0].message, "two");
        assert_eq!(buf.module_lines("ssl", 10)[0].message, "three");
        buf.clear_module("ssl");
        assert!(buf.module_lines("ssl", 10).is_empty());
    }

    #[test]
    fn server_error_log_throttles_and_reports_suppressed() {
        let buf = Arc::new(LogBuffer::new(100));
        let mut lg = Logger::new(Arc::clone(&buf), "site").server_error_log();
        for i in 0..5 {
            lg.log(format!(
                "http: TLS handshake error from [240e::1]:5268{i}: 没有匹配 \"nas.example.com\" 的证书"
            ));
        }
        lg.log("http: TLS handshake error from 1.2.3.4:5: EOF");
        lg.log("http: panic serving 1.2.3.4:5: boom");

        let entries = ordered(&buf);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].level, LEVEL_WARN);
        assert_eq!(entries[0].source, "site");
        assert!(entries[0].message.contains("nas.example.com"));
        assert_eq!(entries[1].level, LEVEL_DEBUG);
        assert_eq!(entries[2].level, LEVEL_WARN);

        lg.set_throttle(Duration::ZERO);
        lg.log("http: TLS handshake error from [240e::1]:1: 没有匹配 \"nas.example.com\" 的证书");
        let last = &buf.lines(1)[0];
        assert!(last.message.contains("另有 4 次"), "{}", last.message);
    }

    #[test]
    fn client_noise_levels_and_throttling() {
        let noise = [
            "tls: client offered only unsupported versions: [302 301]",
            "remote error: tls: protocol version not supported",
            "tls: unsupported SSLv2 handshake received",
            "tls: no cipher suite supported by both client and server; client offered: [16 33 67]",
            "tls: no key exchanges supported by both client and server",
            "tls: no supported elliptic curves offered",
            "tls: client requested unsupported application protocols ([\"spdy/3\" \"h2c\"])",
            "client sent an HTTP request to an HTTPS server",
            "tls: first record does not look like a TLS handshake",
            "unexpected EOF",
        ];
        for reason in noise {
            let (level, _, _) = classify_server_log(&format!(
                "http: TLS handshake error from 1.2.3.4:5: {reason}"
            ));
            assert_eq!(level, LEVEL_DEBUG, "{reason}");
        }
        for reason in [
            "remote error: tls: bad certificate",
            "没有匹配 \"a.test\" 的证书",
        ] {
            let (level, _, _) = classify_server_log(&format!(
                "http: TLS handshake error from 1.2.3.4:5: {reason}"
            ));
            assert_eq!(level, LEVEL_WARN, "{reason}");
        }

        let buf = Arc::new(LogBuffer::new(100));
        let lg = Logger::new(Arc::clone(&buf), "site").server_error_log();
        for i in 0..5 {
            lg.log(format!(
                "http: TLS handshake error from 1.2.3.{i}:5: tls: unsupported SSLv2 handshake received"
            ));
        }
        let entries = buf.lines(10);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].level, LEVEL_DEBUG);
    }

    #[test]
    fn caller_noise_shares_throttle_key() {
        let buf = Arc::new(LogBuffer::new(100));
        let is_noise: NoiseFn = Arc::new(|reason| !reason.contains("mine.test"));
        let lg = Logger::new(Arc::clone(&buf), "site").server_error_log_with(is_noise);
        for i in 0..5 {
            lg.log(format!(
                "http: TLS handshake error from 1.2.3.4:5: 没有匹配 \"scan{i}.example\" 的证书"
            ));
        }
        lg.log("http: TLS handshake error from 1.2.3.4:5: 没有匹配 \"mine.test\" 的证书");
        let entries = ordered(&buf);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].level, LEVEL_DEBUG);
        assert_eq!(entries[1].level, LEVEL_WARN);
        assert!(entries[1].message.contains("mine.test"));
    }

    #[test]
    fn keeps_fields_and_filters_by_listener() {
        let buf = Arc::new(LogBuffer::new(100));
        let mut fields = Fields::new();
        fields.insert(FIELD_LISTENER.to_owned(), "v6key".to_owned());
        let lg = Logger::new(Arc::clone(&buf), "HTTPS")
            .with(fields)
            .server_error_log();
        lg.log("http: TLS handshake error from [240e::1]:5: 没有匹配 \"a.test\" 的证书");
        lg.log("http: TLS handshake error from [240e::1]:6: EOF");

        let filter = Filter {
            listener: "v4key".to_owned(),
            ..Filter::default()
        };
        for entry in ordered(&buf) {
            assert_eq!(
                entry.fields.get(FIELD_LISTENER).map(String::as_str),
                Some("v6key")
            );
            assert!(!filter.matches(&entry));
        }
    }

    #[test]
    fn filter_helpers_match_go_syntax() {
        assert_eq!(
            parse_status("404, 4xx, 500-599").unwrap(),
            vec![
                StatusRange { min: 404, max: 404 },
                StatusRange { min: 400, max: 499 },
                StatusRange { min: 500, max: 599 },
            ]
        );
        assert!(parse_status("700").is_none());
        assert!(parse_status("599-500").is_none());
        assert!(valid_level(LEVEL_WARN));
        assert!(!valid_level("trace"));

        let (terms, excludes) = parse_keywords("alpha \"beta gamma\" -delta");
        assert_eq!(terms, vec!["alpha", "beta gamma"]);
        assert_eq!(excludes, vec!["delta"]);

        let matcher = IpMatcher::parse("192.0.2.0/24,!192.0.2.9").unwrap();
        let entry = LogEntry {
            seq: 1,
            time: 0,
            level: LEVEL_INFO.to_owned(),
            source: "web".to_owned(),
            message: String::new(),
            fields: HashMap::from([(FIELD_IP.to_owned(), "192.0.2.1".to_owned())]),
        };
        assert!(matcher.matches_entry(&entry));
        let excluded = LogEntry {
            fields: HashMap::from([(FIELD_IP.to_owned(), "192.0.2.9".to_owned())]),
            ..entry.clone()
        };
        assert!(!matcher.matches_entry(&excluded));

        let filter = Filter {
            min_level: LEVEL_WARN.to_owned(),
            hide: vec![FieldCond::new(FIELD_DENY, DENY_BAN)],
            ..Filter::default()
        };
        let denied = LogEntry {
            level: LEVEL_ERROR.to_owned(),
            fields: HashMap::from([(FIELD_DENY.to_owned(), DENY_BAN.to_owned())]),
            ..entry
        };
        assert!(!filter.matches(&denied));
    }

    #[test]
    fn parse_tls_failure_cases() {
        let cases = [
            (
                "http: TLS handshake error from 1.2.3.4:5678: EOF",
                Some(("1.2.3.4:5678", "EOF")),
            ),
            (
                "http: TLS handshake error from [2001:db8::1]:443: tls: no cipher suite supported by both client and server",
                Some((
                    "[2001:db8::1]:443",
                    "tls: no cipher suite supported by both client and server",
                )),
            ),
            (
                "http: TLS handshake error from 1.2.3.4:5: read tcp 10.0.0.1:443->1.2.3.4:5: i/o timeout",
                Some((
                    "1.2.3.4:5",
                    "read tcp 10.0.0.1:443->1.2.3.4:5: i/o timeout",
                )),
            ),
            ("http: Accept error: too many open files", None),
            ("http: TLS handshake error from nocolon", None),
        ];
        for (msg, want) in cases {
            let got = parse_tls_failure(msg);
            assert_eq!(
                got.as_ref()
                    .map(|(addr, reason)| (addr.as_str(), reason.as_str())),
                want
            );
        }
    }

    #[test]
    fn tls_hook_runs_before_throttle() {
        let buf = Arc::new(LogBuffer::new(100));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&calls);
        let hook: TlsHookFn = Arc::new(move |addr, reason| {
            sink.lock().unwrap().push(format!("{addr}|{reason}"));
        });
        let lg = Logger::new(Arc::clone(&buf), "t").server_error_log_hook(None, Some(hook));
        for _ in 0..5 {
            lg.log("http: TLS handshake error from 1.2.3.4:9: EOF");
        }
        lg.log("http: Accept error: boom");
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 5);
        assert_eq!(calls[0], "1.2.3.4:9|EOF");
    }

    #[test]
    fn assigns_sequence_and_millisecond_time() {
        let buf = LogBuffer::new(10);
        let before = now_ms();
        buf.push(LEVEL_INFO, "cron", "one");
        buf.push(LEVEL_WARN, "cron", "two");
        buf.push(LEVEL_INFO, "", "no source");
        let entries = buf.query(0, 0, 0, |_| true);
        assert_eq!(
            entries.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert!(entries.windows(2).all(|pair| pair[0].time <= pair[1].time));
        assert!(entries[0].time >= before);
        assert!(entries[0].time <= now_ms());
        assert_eq!(entries[2].source, "");
    }

    #[test]
    fn tracks_sorted_sources_and_keeps_sequence_after_clear() {
        let buf = LogBuffer::new(10);
        buf.push(LEVEL_INFO, "beta", "one");
        buf.push(LEVEL_INFO, "alpha", "two");
        buf.push(LEVEL_INFO, "beta", "three");
        buf.push(LEVEL_INFO, "", "four");
        assert_eq!(buf.sources(), vec!["alpha", "beta"]);
        assert_eq!(buf.module_lines("", 10).len(), 0);

        buf.clear();
        assert!(buf.sources().is_empty());
        assert!(buf.lines(10).is_empty());
        buf.push(LEVEL_INFO, "alpha", "five");
        assert_eq!(buf.query(0, 0, 0, |_| true)[0].seq, 5);
        assert_eq!(buf.sources(), vec!["alpha"]);
    }

    #[test]
    fn query_supports_range_limit_predicate_and_source() {
        let buf = LogBuffer::new(10);
        for (level, source, message) in [
            (LEVEL_INFO, "cron", "one"),
            (LEVEL_WARN, "cron", "two"),
            (LEVEL_ERROR, "ssl", "three"),
            (LEVEL_INFO, "cron", "four"),
        ] {
            buf.push(level, source, message);
        }
        let seqs = |entries: Vec<LogEntry>| entries.into_iter().map(|e| e.seq).collect::<Vec<_>>();
        assert_eq!(seqs(buf.query(0, 0, 0, |_| true)), vec![1, 2, 3, 4]);
        assert_eq!(seqs(buf.query(1, 4, 0, |_| true)), vec![2, 3]);
        assert_eq!(seqs(buf.query(0, 0, 2, |_| true)), vec![3, 4]);
        assert_eq!(
            seqs(buf.query(0, 0, 0, |e| e.level == LEVEL_INFO)),
            vec![1, 4]
        );
        assert_eq!(
            seqs(buf.query_source("cron", 0, 0, 0, |e| e.level != LEVEL_ERROR)),
            vec![1, 2, 4]
        );
    }

    #[test]
    fn set_capacity_affects_existing_and_future_entries() {
        let buf = LogBuffer::new(10);
        buf.push(LEVEL_INFO, "cron", "one");
        buf.push(LEVEL_INFO, "cron", "two");
        buf.set_capacity(1);
        assert_eq!(buf.lines(10).len(), 1);
        buf.push(LEVEL_INFO, "cron", "three");
        assert_eq!(buf.lines(10).len(), 1);
        assert_eq!(buf.lines(10)[0].message, "three");
        assert_eq!(buf.module_lines("cron", 10)[0].message, "three");
    }

    #[test]
    fn persists_restores_rotates_and_clears_history() {
        let dir = std::env::temp_dir().join(format!(
            "gately-logbuf-persist-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let path = dir.join("cron.log");
        {
            let buf = LogBuffer::open(2, &path, PersistOptions::plain(600)).unwrap();
            for index in 0..6 {
                buf.push(
                    LEVEL_INFO,
                    if index % 2 == 0 { "alpha" } else { "beta" },
                    format!("message-{index}-with-enough-length-to-rotate-file"),
                );
            }
        }
        assert!(path.exists());
        assert!(with_suffix(&path, ".1").exists());
        let sources: Vec<String> =
            serde_json::from_slice(&std::fs::read(sources_path(&path)).unwrap()).unwrap();
        assert_eq!(sources, vec!["alpha", "beta"]);

        let restored = LogBuffer::open(2, &path, PersistOptions::plain(600)).unwrap();
        assert_eq!(restored.sources(), vec!["alpha", "beta"]);
        assert_eq!(restored.lines(10).len(), 2);
        let all = restored.query_with_history(0, 0, 0, |_| true);
        assert_eq!(
            all.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6]
        );
        let older = restored.query_with_history(0, 6, 0, |_| true);
        assert_eq!(
            older.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5]
        );

        restored.clear();
        assert!(!with_suffix(&path, ".1").exists());
        assert!(!sources_path(&path).exists());
        assert!(restored.query_with_history(0, 0, 0, |_| true).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn archives_compresses_and_clears_history() {
        let dir = std::env::temp_dir().join(format!(
            "gately-logbuf-archive-{}-{}",
            std::process::id(),
            now_ms()
        ));
        let path = dir.join("webservice.log");
        let options = PersistOptions {
            file_bytes: 180,
            archive: true,
            keep_days: 0,
            keep_bytes: 1 << 20,
        };
        {
            let buf = LogBuffer::open(2, &path, options).unwrap();
            for index in 0..8 {
                buf.push(
                    LEVEL_INFO,
                    "HTTPS",
                    format!("message-{index}-with-enough-length-to-rotate-file"),
                );
            }
        }
        let archives = list_archives(&path);
        assert!(archives.len() >= 2);
        assert!(
            archives
                .iter()
                .all(|archive| archive.plain.is_none() && archive.gz.is_some()),
            "归档应全部压缩: {archives:?}"
        );
        let restored = LogBuffer::open(2, &path, options).unwrap();
        let all = restored.query_with_history(0, 0, 0, |_| true);
        assert_eq!(
            all.iter().map(|entry| entry.seq).collect::<Vec<_>>(),
            (1..=8).collect::<Vec<_>>()
        );
        restored.clear();
        assert!(list_archives(&path).is_empty());
        assert!(restored.query_with_history(0, 0, 0, |_| true).is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn reads_and_writes_go_compatible_rfc3339_time() {
        let raw = r#"{"seq":9,"time":"2026-11-01T11:00:00.123Z","level":"info","message":"go"}"#;
        let entry: LogEntry = serde_json::from_str(raw).unwrap();
        assert_eq!(
            entry.time,
            parse_rfc3339_ms("2026-11-01T11:00:00.123Z").unwrap()
        );
        assert!(entry.source.is_empty());
        assert!(entry.fields.is_empty());
        let encoded = serde_json::to_string(&entry).unwrap();
        assert!(encoded.contains("\"time\":\"2026-11-01T11:00:00.123Z\""));
        assert!(!encoded.contains("\"source\""));
        assert!(!encoded.contains("\"fields\""));
    }
}
