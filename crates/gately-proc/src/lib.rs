//! 对应 Go `internal/proc`：查找外部程序、托管长驻进程、收集输出并在异常退出后重启。

use gately_events::{publish_notice, Notice};
use gately_logbuf::{Logger, LEVEL_DEBUG, LEVEL_ERROR, LEVEL_INFO, LEVEL_WARN};
use serde::{Deserialize, Serialize};
use std::env;
use std::ffi::OsString;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const STOP_GRACE: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
const STABLE_RUN: Duration = Duration::from_secs(30);
const POLL_INTERVAL: Duration = Duration::from_millis(20);
const MAX_LINE_BUFFER: usize = 64 * 1024;
const MAX_TAIL_CHARS: usize = 240;

pub type LineCallback = Arc<dyn Fn(&str) + Send + Sync + 'static>;
pub type VoidCallback = Arc<dyn Fn() + Send + Sync + 'static>;
pub type RewriteCallback = Arc<dyn Fn(&str) -> String + Send + Sync + 'static>;

/// 描述要运行的进程，字段与 Go `proc.Spec` 对齐。
#[derive(Clone)]
pub struct Spec {
    pub path: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub dir: Option<PathBuf>,
    pub on_line: Option<LineCallback>,
    pub on_start: Option<VoidCallback>,
    pub stop_grace: Option<Duration>,
    pub before: Option<VoidCallback>,
    pub log_line: Option<RewriteCallback>,
    pub module: String,
    pub name: String,
}

impl Spec {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            args: Vec::new(),
            env: Vec::new(),
            dir: None,
            on_line: None,
            on_start: None,
            stop_grace: None,
            before: None,
            log_line: None,
            module: String::new(),
            name: String::new(),
        }
    }

    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn envs<I, K, V>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.env.extend(
            values
                .into_iter()
                .map(|(key, value)| (key.into(), value.into())),
        );
        self
    }

    pub fn dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.dir = Some(dir.into());
        self
    }

    pub fn on_line<F>(mut self, callback: F) -> Self
    where
        F: Fn(&str) + Send + Sync + 'static,
    {
        self.on_line = Some(Arc::new(callback));
        self
    }

    pub fn on_start<F>(mut self, callback: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.on_start = Some(Arc::new(callback));
        self
    }

    pub fn before<F>(mut self, callback: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.before = Some(Arc::new(callback));
        self
    }

    pub fn log_line<F>(mut self, callback: F) -> Self
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        self.log_line = Some(Arc::new(callback));
        self
    }

    pub fn stop_grace(mut self, grace: Duration) -> Self {
        self.stop_grace = Some(grace);
        self
    }

    pub fn module(mut self, module: impl Into<String>) -> Self {
        self.module = module.into();
        self
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    pub fn output(&self) -> Result<Vec<u8>, ProcError> {
        output(Duration::from_secs(3), self)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub running: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
    #[serde(skip)]
    pub since_ms: Option<i64>,
    #[serde(default)]
    pub restarts: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_exit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Managed {
    pub module: String,
    pub name: String,
    pub program: String,
    pub pid: u32,
    pub since: String,
    #[serde(skip)]
    pub since_ms: Option<i64>,
    pub restarts: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcError {
    Start(String),
    Exit(String),
    Timeout(Duration),
    Cancelled,
}

impl fmt::Display for ProcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Start(message) => write!(f, "{message}"),
            Self::Exit(message) => write!(f, "{message}"),
            Self::Timeout(timeout) => write!(f, "执行超时（{}）", format_duration(*timeout)),
            Self::Cancelled => write!(f, "进程已取消"),
        }
    }
}

impl std::error::Error for ProcError {}

enum ExecResult {
    Cancelled,
    Exited(Result<(), String>),
}

#[derive(Clone)]
struct Cancellation {
    flag: Arc<AtomicBool>,
}

impl Cancellation {
    fn new() -> Self {
        Self {
            flag: Arc::new(AtomicBool::new(false)),
        }
    }

    fn cancel(&self) {
        self.flag.store(true, Ordering::Release);
    }

    fn cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }
}

#[derive(Clone)]
struct Done {
    inner: Arc<(Mutex<bool>, Condvar)>,
}

impl Done {
    fn new() -> Self {
        Self {
            inner: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn finish(&self) {
        let (lock, condvar) = &*self.inner;
        let mut done = lock.lock().unwrap_or_else(|error| error.into_inner());
        *done = true;
        condvar.notify_all();
    }

    fn wait(&self) {
        let (lock, condvar) = &*self.inner;
        let mut done = lock.lock().unwrap_or_else(|error| error.into_inner());
        while !*done {
            done = condvar
                .wait(done)
                .unwrap_or_else(|error| error.into_inner());
        }
    }
}

#[derive(Clone, Default)]
struct Identity {
    module: String,
    name: String,
    program: String,
}

#[derive(Default)]
struct Control {
    cancellation: Option<Cancellation>,
    done: Option<Done>,
    identity: Identity,
}

struct Inner {
    log: Logger,
    state: Arc<Mutex<State>>,
    control: Mutex<Control>,
}

/// 托管一个长期运行的进程；克隆出的实例共享同一份运行状态。
#[derive(Clone)]
pub struct Supervisor {
    inner: Arc<Inner>,
}

static REGISTRY: OnceLock<Mutex<Vec<Weak<Inner>>>> = OnceLock::new();

fn registry() -> &'static Mutex<Vec<Weak<Inner>>> {
    REGISTRY.get_or_init(|| Mutex::new(Vec::new()))
}

impl Supervisor {
    pub fn new(log: Logger) -> Self {
        Self {
            inner: Arc::new(Inner {
                log,
                state: Arc::new(Mutex::new(State::default())),
                control: Mutex::new(Control::default()),
            }),
        }
    }

    pub fn state(&self) -> State {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// 启动进程；已在运行时先停止旧进程。
    pub fn start(&self, spec: Spec) {
        self.stop();
        {
            let mut state = self
                .inner
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            *state = State::default();
        }
        let cancellation = Cancellation::new();
        let done = Done::new();
        let name = if spec.name.is_empty() {
            self.inner.log.source().to_owned()
        } else {
            spec.name.clone()
        };
        let program = Path::new(&spec.path)
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default();
        {
            let mut control = self
                .inner
                .control
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            control.cancellation = Some(cancellation.clone());
            control.done = Some(done.clone());
            control.identity = Identity {
                module: spec.module.clone(),
                name,
                program,
            };
        }
        registry()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(Arc::downgrade(&self.inner));
        let inner = Arc::clone(&self.inner);
        thread::spawn(move || inner.supervise(spec, cancellation, done));
    }

    /// 停止进程并等待托管循环退出；未运行时无操作。
    pub fn stop(&self) {
        let (cancellation, done) = {
            let mut control = self
                .inner
                .control
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            (control.cancellation.take(), control.done.take())
        };
        if let Some(cancellation) = cancellation {
            cancellation.cancel();
            if let Some(done) = done {
                done.wait();
            }
        }
        registry()
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .retain(|weak| match weak.upgrade() {
                Some(inner) => !Arc::ptr_eq(&inner, &self.inner),
                None => false,
            });
    }
}

impl Inner {
    fn supervise(self: Arc<Self>, spec: Spec, cancellation: Cancellation, done: Done) {
        let mut backoff = Duration::from_secs(1);
        loop {
            let started = Instant::now();
            if let Some(before) = spec.before.as_ref() {
                before();
                if cancellation.cancelled() {
                    break;
                }
            }
            let state = Arc::clone(&self.state);
            let on_started = move |pid: u32| {
                let now = now_ms();
                let mut current = state.lock().unwrap_or_else(|error| error.into_inner());
                current.running = true;
                current.pid = Some(pid);
                current.since = Some(format_rfc3339_ms(now));
                current.since_ms = Some(now);
                current.error = None;
            };
            let state = Arc::clone(&self.state);
            let on_exited = move || {
                let mut current = state.lock().unwrap_or_else(|error| error.into_inner());
                current.running = false;
                current.pid = None;
            };
            match exec_once(
                &spec,
                &self.log,
                &cancellation,
                Some(&on_started),
                Some(&on_exited),
            ) {
                Ok(ExecResult::Cancelled) | Err(_) if cancellation.cancelled() => break,
                Ok(ExecResult::Cancelled) => break,
                Err(start_error) => {
                    let mut current = self.state.lock().unwrap_or_else(|error| error.into_inner());
                    current.error = Some(start_error.clone());
                    drop(current);
                    self.log.error(format!("启动失败: {start_error}"));
                    break;
                }
                Ok(ExecResult::Exited(result)) => {
                    let reason = match result {
                        Ok(()) => "正常退出".to_owned(),
                        Err(error) => error,
                    };
                    {
                        let mut current =
                            self.state.lock().unwrap_or_else(|error| error.into_inner());
                        current.last_exit = Some(reason.clone());
                        current.restarts = current.restarts.saturating_add(1);
                    }
                    if started.elapsed() > STABLE_RUN {
                        backoff = Duration::from_secs(1);
                    }
                    self.log.warn(format!(
                        "进程已退出（{reason}），{} 后重启",
                        format_duration(backoff)
                    ));
                    let source = self.log.source().to_owned();
                    let _ = publish_notice(Notice {
                        typ: "process.exited".to_owned(),
                        source: source.clone(),
                        level: "error".to_owned(),
                        title: format!("{source} 进程异常退出"),
                        message: format!("退出原因：{reason}，将自动重启。"),
                        fields: std::collections::HashMap::new(),
                        time: format_rfc3339_ms(now_ms()),
                    });
                    if !sleep_cancelled(&cancellation, backoff) {
                        break;
                    }
                    backoff = if backoff >= MAX_BACKOFF / 2 {
                        MAX_BACKOFF
                    } else {
                        backoff * 2
                    };
                }
            }
        }
        {
            let mut current = self.state.lock().unwrap_or_else(|error| error.into_inner());
            current.running = false;
            current.pid = None;
        }
        done.finish();
    }
}

/// 返回当前正在运行、已调用 `start` 且尚未 `stop` 的托管进程，排序稳定。
pub fn running() -> Vec<Managed> {
    let weak_supervisors = registry()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    let mut out = Vec::new();
    for weak in weak_supervisors {
        let Some(inner) = weak.upgrade() else {
            continue;
        };
        let identity = inner
            .control
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .identity
            .clone();
        let state = inner
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone();
        if !state.running || state.pid.unwrap_or(0) == 0 {
            continue;
        }
        let (Some(pid), Some(since), Some(since_ms)) = (state.pid, state.since, state.since_ms)
        else {
            continue;
        };
        out.push(Managed {
            module: identity.module,
            name: identity.name,
            program: identity.program,
            pid,
            since,
            since_ms: Some(since_ms),
            restarts: state.restarts,
        });
    }
    out.sort_by(|a, b| {
        (&a.module, &a.name, &a.program, a.pid).cmp(&(&b.module, &b.name, &b.program, b.pid))
    });
    out
}

/// 运行一次命令并把输出写入日志。
pub fn run(spec: &Spec, log: &Logger) -> Result<(), ProcError> {
    let cancellation = Cancellation::new();
    match exec_once(spec, log, &cancellation, None, None) {
        Err(error) => Err(ProcError::Start(error)),
        Ok(ExecResult::Cancelled) => Err(ProcError::Cancelled),
        Ok(ExecResult::Exited(result)) => result.map_err(ProcError::Exit),
    }
}

/// 执行命令并返回合并后的输出；超时后强制结束。
pub fn output(timeout: Duration, spec: &Spec) -> Result<Vec<u8>, ProcError> {
    let mut command = Command::new(&spec.path);
    command.args(&spec.args);
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    if let Some(dir) = &spec.dir {
        command.current_dir(dir);
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| ProcError::Start(error.to_string()))?;
    let collected = Arc::new(Mutex::new(Vec::new()));
    let handles = [
        spawn_collector(
            child.stdout.take().expect("stdout 已重定向"),
            Arc::clone(&collected),
        ),
        spawn_collector(
            child.stderr.take().expect("stderr 已重定向"),
            Arc::clone(&collected),
        ),
    ];
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .map_err(|error| ProcError::Start(error.to_string()))?
        {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            for handle in handles {
                let _ = handle.join();
            }
            return Err(ProcError::Timeout(timeout));
        }
        thread::sleep(POLL_INTERVAL);
    };
    for handle in handles {
        let _ = handle.join();
    }
    let bytes = collected
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone();
    if status.success() {
        Ok(bytes)
    } else {
        Err(ProcError::Exit(format!(
            "exit status {}",
            status.code().unwrap_or(-1)
        )))
    }
}

/// 返回 `<path> <args...>` 输出的第一行，失败或超时时返回空串。
pub fn version(path: &Path, args: &[String]) -> String {
    let spec = Spec::new(path).args(args.iter().cloned());
    let Ok(bytes) = output(Duration::from_secs(3), &spec) else {
        return String::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        return line.chars().take(120).collect();
    }
    String::new()
}

/// 查找顺序：显式路径 → `<配置目录>/bin/<name>` → PATH，返回绝对路径。
pub fn resolve(configured: &str, config_dir: &Path, names: &[&str]) -> io::Result<PathBuf> {
    let configured = configured.trim();
    if !configured.is_empty() {
        let path = PathBuf::from(configured);
        if path_like(configured) {
            if !path.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("指定的可执行文件不存在: {configured}"),
                ));
            }
            return absolute(path);
        }
        if let Some(found) = find_in_path(configured) {
            return absolute(found);
        }
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("在 PATH 中找不到 {configured}"),
        ));
    }
    for name in names {
        let bundled = config_dir.join("bin").join(executable_name(name));
        if bundled.is_file() {
            return absolute(bundled);
        }
        if let Some(found) = find_in_path(name) {
            return absolute(found);
        }
    }
    let first = names.first().copied().unwrap_or("");
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("未找到 {first}，请点击“下载安装”，或在设置中填写可执行文件路径"),
    ))
}

fn path_like(value: &str) -> bool {
    value.contains(std::path::MAIN_SEPARATOR) || (cfg!(windows) && value.contains('/'))
}

fn executable_name(name: &str) -> OsString {
    #[cfg(windows)]
    {
        OsString::from(format!("{name}.exe"))
    }
    #[cfg(not(windows))]
    {
        OsString::from(name)
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let paths = env::var_os("PATH")?;
    for dir in env::split_paths(&paths) {
        let candidate = dir.join(executable_name(name));
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let with_extension = dir.join(format!("{name}.exe"));
            if with_extension.is_file() {
                return Some(with_extension);
            }
        }
    }
    None
}

fn absolute(path: PathBuf) -> io::Result<PathBuf> {
    if path.is_absolute() {
        return Ok(clean_path(path));
    }
    Ok(clean_path(env::current_dir()?.join(path)))
}

fn clean_path(path: PathBuf) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

/// supervisor 的稳定签名：内容/参数不变则不重启。
pub fn signature(spec: &Spec) -> String {
    let mut parts = vec![spec.path.to_string_lossy().into_owned()];
    parts.extend(spec.args.iter().cloned());
    let mut env: Vec<String> = spec
        .env
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect();
    env.sort();
    parts.extend(env);
    parts.join("\u{1f}")
}

fn spawn_collector<R>(mut reader: R, out: Arc<Mutex<Vec<u8>>>) -> JoinHandle<()>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut chunk = [0_u8; 8192];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(size) => out
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .extend_from_slice(&chunk[..size]),
            }
        }
    })
}

fn exec_once(
    spec: &Spec,
    log: &Logger,
    cancellation: &Cancellation,
    on_started: Option<&dyn Fn(u32)>,
    on_exited: Option<&dyn Fn()>,
) -> Result<ExecResult, String> {
    if cancellation.cancelled() {
        return Ok(ExecResult::Cancelled);
    }
    let mut command = Command::new(&spec.path);
    command.args(&spec.args);
    for (key, value) in &spec.env {
        command.env(key, value);
    }
    if let Some(dir) = &spec.dir {
        command.current_dir(dir);
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    let stdout = child.stdout.take().expect("stdout 已重定向");
    let stderr = child.stderr.take().expect("stderr 已重定向");
    if let Some(callback) = on_started {
        callback(child.id());
    }
    let program = Path::new(&spec.path)
        .file_name()
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_default();
    log.info(format!("已启动 {}（PID {}）", program, child.id()));
    if let Some(callback) = &spec.on_start {
        callback();
    }
    let output = Arc::new(OutputState::new(
        log.clone(),
        spec.log_line.clone(),
        spec.on_line.clone(),
    ));
    let stdout_handle = spawn_reader(stdout, Arc::clone(&output));
    let stderr_handle = spawn_reader(stderr, Arc::clone(&output));
    let grace = spec.stop_grace.unwrap_or(STOP_GRACE);
    let mut cancelled = false;
    let status = 'wait: loop {
        match child.try_wait().map_err(|error| error.to_string())? {
            Some(status) => break status,
            None => {
                if !cancellation.cancelled() {
                    thread::sleep(POLL_INTERVAL);
                    continue;
                }
                cancelled = true;
                terminate_child(&mut child);
                let deadline = Instant::now() + grace;
                loop {
                    if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
                        break 'wait status;
                    }
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        break 'wait child.wait().map_err(|error| error.to_string())?;
                    }
                    thread::sleep(POLL_INTERVAL);
                }
            }
        }
    };
    let _ = stdout_handle.join();
    let _ = stderr_handle.join();
    output.flush();
    if let Some(callback) = on_exited {
        callback();
    }
    if cancelled {
        return Ok(ExecResult::Cancelled);
    }
    if status.success() {
        return Ok(ExecResult::Exited(Ok(())));
    }
    let reason = match status.code() {
        Some(code) => format!("exit status {code}"),
        None => format!("exit status ({status})"),
    };
    let tail = output.tail_text();
    let message = if tail.is_empty() {
        reason
    } else {
        format!("{reason}：{tail}")
    };
    Ok(ExecResult::Exited(Err(message)))
}

fn spawn_reader<R>(reader: R, out: Arc<OutputState>) -> JoinHandle<()>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        let mut chunk = Vec::new();
        loop {
            chunk.clear();
            match reader.read_until(b'\n', &mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(_) => out.push(&chunk),
            }
        }
    })
}

fn terminate_child(child: &mut Child) {
    #[cfg(unix)]
    {
        // SAFETY: PID 来自刚启动的子进程，SIGTERM 只会作用于该进程。
        unsafe {
            libc::kill(child.id() as i32, libc::SIGTERM);
        }
    }
    #[cfg(windows)]
    {
        let _ = child.kill();
    }
}

fn sleep_cancelled(cancellation: &Cancellation, duration: Duration) -> bool {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        if cancellation.cancelled() {
            return false;
        }
        thread::sleep(POLL_INTERVAL.min(deadline.saturating_duration_since(Instant::now())));
    }
    !cancellation.cancelled()
}

struct OutputState {
    log: Logger,
    decoder: Mutex<LineDecoder>,
    tail: Mutex<Vec<String>>,
    rewrite: Option<RewriteCallback>,
    on_line: Option<LineCallback>,
}

impl OutputState {
    fn new(log: Logger, rewrite: Option<RewriteCallback>, on_line: Option<LineCallback>) -> Self {
        Self {
            log,
            decoder: Mutex::new(LineDecoder::default()),
            tail: Mutex::new(Vec::new()),
            rewrite,
            on_line,
        }
    }

    fn push(&self, bytes: &[u8]) {
        let lines = self
            .decoder
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(bytes);
        for line in lines {
            self.handle(line);
        }
    }

    fn flush(&self) {
        let lines = self
            .decoder
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .flush();
        for line in lines {
            self.handle(line);
        }
    }

    fn handle(&self, line: String) {
        let line = clean(&line);
        if line.is_empty() {
            return;
        }
        let logged = match &self.rewrite {
            Some(rewrite) => rewrite(&line),
            None => line.clone(),
        };
        self.log.push(classify(&logged), logged.clone());
        let shortened: String = logged.chars().take(MAX_TAIL_CHARS).collect();
        let tail = self.tail.lock().unwrap_or_else(|error| error.into_inner());
        let mut owned = tail.clone();
        drop(tail);
        owned.push(shortened);
        if owned.len() > 2 {
            owned.drain(..owned.len() - 2);
        }
        *self.tail.lock().unwrap_or_else(|error| error.into_inner()) = owned;
        if let Some(callback) = &self.on_line {
            callback(&line);
        }
    }

    fn tail_text(&self) -> String {
        self.tail
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .join(" ")
    }
}

#[derive(Default)]
struct LineDecoder {
    buffer: Vec<u8>,
}

impl LineDecoder {
    fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        self.buffer.extend_from_slice(bytes);
        let mut lines = Vec::new();
        while let Some(index) = self.buffer.iter().position(|byte| *byte == b'\n') {
            let raw: Vec<u8> = self.buffer.drain(..=index).collect();
            lines.push(String::from_utf8_lossy(&raw[..raw.len() - 1]).into_owned());
        }
        if self.buffer.len() > MAX_LINE_BUFFER {
            let raw = std::mem::take(&mut self.buffer);
            lines.push(String::from_utf8_lossy(&raw).into_owned());
        }
        lines
    }

    fn flush(&mut self) -> Vec<String> {
        if self.buffer.is_empty() {
            return Vec::new();
        }
        let raw = std::mem::take(&mut self.buffer);
        vec![String::from_utf8_lossy(&raw).into_owned()]
    }
}

/// 去掉颜色码、回车与行首时间戳。
pub fn clean(line: &str) -> String {
    let stripped = strip_ansi(line);
    let stripped = stripped.replace('\r', "");
    let trimmed = stripped.trim();
    strip_leading_timestamp(trimmed).trim().to_owned()
}

fn strip_ansi(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == 0x1b && bytes.get(index + 1) == Some(&b'[') {
            let mut cursor = index + 2;
            while cursor < bytes.len() && (bytes[cursor].is_ascii_digit() || bytes[cursor] == b';')
            {
                cursor += 1;
            }
            if cursor < bytes.len() && bytes[cursor].is_ascii_alphabetic() {
                index = cursor + 1;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_leading_timestamp(line: &str) -> &str {
    let bytes = line.as_bytes();
    if bytes.len() < 19
        || !bytes[..4].iter().all(u8::is_ascii_digit)
        || (bytes[4] != b'-' && bytes[4] != b'/')
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || (bytes[7] != b'-' && bytes[7] != b'/')
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
        || (bytes[10] != b'T' && bytes[10] != b' ')
        || !bytes[11..13].iter().all(u8::is_ascii_digit)
        || bytes[13] != b':'
        || !bytes[14..16].iter().all(u8::is_ascii_digit)
        || bytes[16] != b':'
        || !bytes[17..19].iter().all(u8::is_ascii_digit)
    {
        return line;
    }
    let mut index = 19;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == start {
            return line;
        }
    }
    if bytes.get(index) == Some(&b'Z') {
        index += 1;
    } else if matches!(bytes.get(index), Some(b'+') | Some(b'-')) {
        let sign = index;
        index += 1;
        let digits = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index - digits != 2 {
            return line;
        }
        if bytes.get(index) == Some(&b':') {
            index += 1;
        }
        let minutes = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index - minutes != 2 {
            return line;
        }
        // 防止把普通文本误判为时区。
        let _ = sign;
    }
    while bytes.get(index).is_some_and(u8::is_ascii_whitespace) {
        index += 1;
    }
    &line[index..]
}

/// 按 frp（`[I] [W] [E]`）与 cloudflared（`INF WRN ERR`）格式判断日志级别。
pub fn classify(line: &str) -> &'static str {
    if line.contains("[E]")
        || contains_word(line, "ERR")
        || contains_word(line, "ERRO")
        || contains_word(line, "ERROR")
        || line.contains("level=error")
        || contains_word(line, "FATAL")
        || contains_word(line, "FATA")
        || contains_word(line, "PANI")
    {
        LEVEL_ERROR
    } else if line.contains("[W]")
        || contains_word(line, "WRN")
        || contains_word(line, "WARNING")
        || contains_word(line, "WARN")
        || line.contains("level=warn")
    {
        LEVEL_WARN
    } else if line.contains("[D]")
        || contains_word(line, "DBG")
        || contains_word(line, "DEBUG")
        || contains_word(line, "DEBU")
        || contains_word(line, "TRAC")
    {
        LEVEL_DEBUG
    } else {
        LEVEL_INFO
    }
}

fn contains_word(line: &str, word: &str) -> bool {
    let bytes = line.as_bytes();
    let needle = word.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return false;
    }
    for start in 0..=bytes.len() - needle.len() {
        if &bytes[start..start + needle.len()] != needle {
            continue;
        }
        let before = start == 0 || !is_word_byte(bytes[start - 1]);
        let after =
            start + needle.len() == bytes.len() || !is_word_byte(bytes[start + needle.len()]);
        if before && after {
            return true;
        }
    }
    false
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// 将网址路径与查询部分替换为 `********`，只保留协议与主机。
pub fn mask_url_paths(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let scheme = if bytes[index..].starts_with(b"https://") {
            b"https://".len()
        } else if bytes[index..].starts_with(b"http://") {
            b"http://".len()
        } else {
            out.push(bytes[index]);
            index += 1;
            continue;
        };
        let mut host_end = index + scheme;
        while host_end < bytes.len()
            && bytes[host_end] != b'/'
            && !bytes[host_end].is_ascii_whitespace()
        {
            host_end += 1;
        }
        if host_end >= bytes.len() || bytes[host_end] != b'/' {
            out.extend_from_slice(&bytes[index..host_end]);
            index = host_end;
            continue;
        }
        let mut path_end = host_end + 1;
        while path_end < bytes.len() && !bytes[path_end].is_ascii_whitespace() {
            path_end += 1;
        }
        if path_end == host_end + 1 {
            out.extend_from_slice(&bytes[index..path_end]);
        } else {
            out.extend_from_slice(&bytes[index..host_end]);
            out.extend_from_slice(b"/********");
        }
        index = path_end;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn format_duration(duration: Duration) -> String {
    let seconds = duration.as_secs();
    if seconds >= 60 && duration.subsec_nanos() == 0 {
        let minutes = seconds / 60;
        let rest = seconds % 60;
        if rest == 0 {
            return format!("{minutes}m0s");
        }
        return format!("{minutes}m{rest}s");
    }
    format!("{duration:?}")
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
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
    #[cfg(unix)]
    use gately_logbuf::LogBuffer;
    use std::fs;
    #[cfg(unix)]
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn clean_strips_ansi_carriage_return_and_timestamps() {
        let cases = [
            ("2026-01-02T03:04:05Z INF connected", "INF connected"),
            ("2026/01/02 03:04:05 hello", "hello"),
            ("2026-01-02 03:04:05.123 [I] start", "[I] start"),
            ("\u{1b}[31mred\u{1b}[0m\r", "red"),
            ("2026-01-02T03:04:05+08:00  ok", "ok"),
        ];
        for (input, expected) in cases {
            assert_eq!(clean(input), expected, "input: {input:?}");
        }
    }

    #[test]
    fn classify_matches_go_patterns() {
        let cases = [
            ("[E] login failed", LEVEL_ERROR),
            ("ERR connection lost", LEVEL_ERROR),
            ("ERRO client/iface/netstack/tun.go:65: error", LEVEL_ERROR),
            ("FATA failed to start daemon", LEVEL_ERROR),
            ("FATAL boom", LEVEL_ERROR),
            ("PANI runtime error", LEVEL_ERROR),
            ("[W] retry", LEVEL_WARN),
            ("WRN slow", LEVEL_WARN),
            ("WARNING failed", LEVEL_WARN),
            ("level=warn msg", LEVEL_WARN),
            ("DEBU client/internal/peer/conn.go:1: x", LEVEL_DEBUG),
            ("DEBUG verbose", LEVEL_DEBUG),
            ("TRAC client/internal/engine.go:1: x", LEVEL_DEBUG),
            ("[I] ok", LEVEL_INFO),
            ("plain line", LEVEL_INFO),
        ];
        for (input, expected) in cases {
            assert_eq!(classify(input), expected, "input: {input:?}");
        }
    }

    #[test]
    fn mask_url_paths_keeps_host_only() {
        let cases = [
            (
                "To authenticate, visit: https://login.tailscale.com/a/1a2b3c4d5e6f",
                "To authenticate, visit: https://login.tailscale.com/********",
            ),
            (
                "https://hs.example.com:8080/register/nodekey:abc?x=1 now",
                "https://hs.example.com:8080/******** now",
            ),
            (
                "see https://example.com/ or http://example.com",
                "see https://example.com/ or http://example.com",
            ),
            ("no url here", "no url here"),
        ];
        for (input, expected) in cases {
            assert_eq!(mask_url_paths(input), expected);
        }
    }

    #[test]
    fn line_decoder_splits_and_flushes_long_output() {
        let mut decoder = LineDecoder::default();
        assert_eq!(decoder.push(b"one\ntw"), vec!["one"]);
        assert_eq!(decoder.flush(), vec!["tw"]);
        let long = vec![b'x'; MAX_LINE_BUFFER + 1];
        assert_eq!(decoder.push(&long).len(), 1);
        assert!(decoder.buffer.is_empty());
    }

    #[test]
    fn signature_includes_env_in_stable_order() {
        let spec = Spec::new("frpc").arg("-c").env("B", "2").env("A", "1");
        assert_eq!(signature(&spec), "frpc\u{1f}-c\u{1f}A=1\u{1f}B=2");
    }

    #[test]
    fn resolve_prefers_configured_then_bundled_then_path() {
        let dir = std::env::temp_dir().join(format!("gately-proc-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        let binary = dir.join("bin").join(executable_name("demo"));
        fs::write(&binary, b"binary").unwrap();
        let bundled = resolve("", &dir, &["demo"]).unwrap();
        assert_eq!(bundled, binary);
        assert!(resolve("missing", &dir, &["demo"]).is_err());
        assert!(resolve("", &dir, &["gately-no-such-binary"]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    fn new_log() -> (Arc<LogBuffer>, Logger) {
        let buffer = Arc::new(LogBuffer::new(200));
        let logger = Logger::new(Arc::clone(&buffer), "t");
        (buffer, logger)
    }

    #[cfg(unix)]
    fn wait_for(condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if condition() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("等待条件超时");
    }

    #[cfg(unix)]
    fn log_has(buffer: &LogBuffer, level: &str, fragment: &str) -> bool {
        buffer
            .lines(200)
            .into_iter()
            .any(|entry| entry.level == level && entry.message.contains(fragment))
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_logs_output_and_restarts() {
        let (buffer, log) = new_log();
        let lines = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&lines);
        let supervisor = Supervisor::new(log);
        supervisor.start(
            Spec::new("sh")
                .arg("-c")
                .arg("echo '[E] boom'; exit 3")
                .on_line(move |_| {
                    counter.fetch_add(1, Ordering::Relaxed);
                })
                .stop_grace(Duration::from_millis(200)),
        );
        wait_for(|| supervisor.state().restarts >= 1);
        assert!(log_has(&buffer, LEVEL_ERROR, "boom"));
        assert!(lines.load(Ordering::Relaxed) > 0);
        assert!(supervisor
            .state()
            .last_exit
            .as_deref()
            .is_some_and(|s| s.contains('3')));
        supervisor.stop();
    }

    #[cfg(unix)]
    #[test]
    fn run_includes_tail_on_failure() {
        let (_buffer, log) = new_log();
        let error = run(
            &Spec::new("sh").arg("-c").arg("echo boom >&2; exit 3"),
            &log,
        )
        .unwrap_err();
        let message = error.to_string();
        assert!(message.contains("boom"), "{message}");
        assert!(message.contains('3'), "{message}");
    }

    #[cfg(unix)]
    #[test]
    fn run_calls_on_start_before_lines() {
        let (_buffer, log) = new_log();
        let order = Arc::new(Mutex::new(Vec::new()));
        let started = Arc::clone(&order);
        let line = Arc::clone(&order);
        run(
            &Spec::new("sh")
                .arg("-c")
                .arg("echo first")
                .on_start(move || started.lock().unwrap().push("start".to_owned()))
                .on_line(move |value| line.lock().unwrap().push(format!("line:{value}"))),
            &log,
        )
        .unwrap();
        assert_eq!(*order.lock().unwrap(), vec!["start", "line:first"]);
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_log_line_only_rewrites_logs() {
        let (buffer, log) = new_log();
        let raw = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&raw);
        run(
            &Spec::new("sh")
                .arg("-c")
                .arg("echo https://login.example.com/a/secret")
                .log_line(mask_url_paths)
                .on_line(move |value| *sink.lock().unwrap() = value.to_owned()),
            &log,
        )
        .unwrap();
        assert!(log_has(
            &buffer,
            LEVEL_INFO,
            "https://login.example.com/********"
        ));
        assert!(!log_has(&buffer, LEVEL_INFO, "secret"));
        assert!(raw.lock().unwrap().contains("/a/secret"));
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_stops_promptly() {
        let (_buffer, log) = new_log();
        let supervisor = Supervisor::new(log);
        supervisor.start(Spec::new("sleep").arg("60"));
        wait_for(|| supervisor.state().running);
        let started = Instant::now();
        supervisor.stop();
        assert!(started.elapsed() < Duration::from_secs(4));
        assert!(!supervisor.state().running);
    }

    #[cfg(unix)]
    #[test]
    fn missing_binary_does_not_restart() {
        let (buffer, log) = new_log();
        let supervisor = Supervisor::new(log);
        supervisor.start(Spec::new("/nonexistent/gately-test-bin"));
        wait_for(|| supervisor.state().error.is_some());
        assert_eq!(supervisor.state().restarts, 0);
        assert!(log_has(&buffer, LEVEL_ERROR, "启动失败"));
        supervisor.stop();
    }

    #[cfg(unix)]
    #[test]
    fn running_registry_tracks_only_live_processes() {
        let (_buffer, log) = new_log();
        let supervisor = Supervisor::new(log);
        supervisor.start(
            Spec::new("sleep")
                .arg("60")
                .env("GATELY_TEST_SECRET", "hunter2")
                .module("frp")
                .name("家里"),
        );
        wait_for(|| supervisor.state().running);
        let pid = supervisor.state().pid.unwrap();
        let managed = running().into_iter().find(|item| item.pid == pid).unwrap();
        assert_eq!(managed.module, "frp");
        assert_eq!(managed.name, "家里");
        assert_eq!(managed.program, "sleep");
        assert!(!managed.since.is_empty());
        supervisor.stop();
        assert!(!running().iter().any(|item| item.pid == pid));
    }

    #[cfg(unix)]
    #[test]
    fn before_runs_on_every_start() {
        let (_buffer, log) = new_log();
        let count = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&count);
        let supervisor = Supervisor::new(log);
        supervisor.start(
            Spec::new("sh")
                .arg("-c")
                .arg("exit 1")
                .before(move || {
                    counter.fetch_add(1, Ordering::Relaxed);
                })
                .stop_grace(Duration::from_millis(200)),
        );
        wait_for(|| supervisor.state().restarts >= 2);
        assert!(count.load(Ordering::Relaxed) >= supervisor.state().restarts);
        supervisor.stop();
    }

    #[cfg(unix)]
    #[test]
    fn stop_waits_for_grace_period() {
        let (_buffer, log) = new_log();
        let supervisor = Supervisor::new(log);
        supervisor.start(
            Spec::new("sh")
                .arg("-c")
                .arg("trap '' TERM; while :; do sleep 0.1; done")
                .stop_grace(Duration::from_millis(400)),
        );
        wait_for(|| supervisor.state().running);
        thread::sleep(Duration::from_millis(100));
        let started = Instant::now();
        supervisor.stop();
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    }

    #[cfg(unix)]
    #[test]
    fn stop_during_before_does_not_start_process() {
        let (buffer, log) = new_log();
        let dir = std::env::temp_dir().join(format!(
            "gately-proc-before-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("started");
        let entered = Arc::new(AtomicBool::new(false));
        let release = Arc::new(AtomicBool::new(false));
        let entered_flag = Arc::clone(&entered);
        let release_flag = Arc::clone(&release);
        let supervisor = Supervisor::new(log);
        supervisor.start(
            Spec::new("sh")
                .arg("-c")
                .arg(format!("touch {}; sleep 30", marker.display()))
                .before(move || {
                    entered_flag.store(true, Ordering::Release);
                    while !release_flag.load(Ordering::Acquire) {
                        thread::sleep(Duration::from_millis(10));
                    }
                }),
        );
        wait_for(|| entered.load(Ordering::Acquire));
        let stopped = Arc::new((Mutex::new(false), Condvar::new()));
        let stopped_flag = Arc::clone(&stopped);
        let handle = thread::spawn(move || {
            supervisor.stop();
            let (lock, condvar) = &*stopped_flag;
            *lock.lock().unwrap() = true;
            condvar.notify_all();
        });
        thread::sleep(Duration::from_millis(100));
        release.store(true, Ordering::Release);
        let (lock, condvar) = &*stopped;
        let mut done = lock.lock().unwrap();
        while !*done {
            done = condvar.wait(done).unwrap();
        }
        drop(done);
        handle.join().unwrap();
        assert!(!marker.exists());
        assert!(!buffer
            .lines(20)
            .iter()
            .any(|entry| entry.message.contains("已启动")));
        let _ = fs::remove_dir_all(&dir);
    }
}
