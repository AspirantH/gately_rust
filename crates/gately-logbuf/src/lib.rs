use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub level: String,
    pub source: String,
    pub message: String,
    pub fields: HashMap<String, String>,
}

#[derive(Debug)]
pub struct LogBuffer {
    capacity: usize,
    entries: Mutex<VecDeque<LogEntry>>,
    modules: Mutex<HashMap<String, VecDeque<LogEntry>>>,
}

impl LogBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Mutex::new(VecDeque::with_capacity(capacity)),
            modules: Mutex::new(HashMap::new()),
        }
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
        let entry = LogEntry {
            level: level.to_string(),
            source: source.to_string(),
            message: message.into(),
            fields,
        };
        if let Ok(mut all) = self.entries.lock() {
            push_bounded(&mut all, entry.clone(), self.capacity);
        }
        if !source.is_empty() {
            if let Ok(mut modules) = self.modules.lock() {
                let lines = modules.entry(source.to_string()).or_default();
                push_bounded(lines, entry, self.capacity);
            }
        }
    }

    pub fn lines(&self, limit: usize) -> Vec<LogEntry> {
        match self.entries.lock() {
            Ok(all) => all.iter().rev().take(limit).cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn module_lines(&self, source: &str, limit: usize) -> Vec<LogEntry> {
        match self.modules.lock() {
            Ok(modules) => modules
                .get(source)
                .map(|lines| lines.iter().rev().take(limit).cloned().collect())
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    pub fn clear_module(&self, source: &str) {
        if let Ok(mut modules) = self.modules.lock() {
            modules.remove(source);
        }
    }

    pub fn set_capacity(&self, capacity: usize) {
        if let Ok(mut all) = self.entries.lock() {
            while all.len() > capacity {
                all.pop_front();
            }
        }
        if let Ok(mut modules) = self.modules.lock() {
            for lines in modules.values_mut() {
                while lines.len() > capacity {
                    lines.pop_front();
                }
            }
        }
    }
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
pub const FIELD_LISTENER: &str = "listener";

pub type Fields = HashMap<String, String>;
pub type NoiseFn = Arc<dyn Fn(&str) -> bool + Send + Sync + 'static>;
pub type TlsHookFn = Arc<dyn Fn(&str, &str) + Send + Sync + 'static>;

/// 日志过滤条件；目前实现监听器字段条件，其余条件留给后续网络层。
#[derive(Debug, Default, Clone)]
pub struct Filter {
    pub listener: String,
}

impl Filter {
    pub fn matches(&self, entry: &LogEntry) -> bool {
        self.listener.is_empty()
            || entry
                .fields
                .get(FIELD_LISTENER)
                .is_some_and(|value| value == &self.listener)
    }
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

        let mut seen = self.seen.lock().unwrap();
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
}
