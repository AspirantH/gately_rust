use crate::ProviderError;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// 与 Go `*http.Client` 对应的同步请求描述。
#[derive(Debug, Clone, Default)]
pub struct Request {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub timeout: Option<Duration>,
}

impl Request {
    pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout: None,
        }
    }

    pub fn header(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((key.into(), value.into()));
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub fn json(mut self, value: &serde_json::Value) -> Self {
        self.body = serde_json::to_vec(value).unwrap_or_default();
        self.header("Content-Type", "application/json")
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }
}

/// 服务商 HTTP 客户端抽象，测试可用本地 fake 替换。
pub trait Client: Send + Sync {
    fn execute(&self, request: &Request) -> Result<Response, ProviderError>;
}

/// 生产 HTTP 客户端，通过系统 curl 支持 HTTP/HTTPS、代理与超时。
///
/// 选择 curl 而不是在 crate 内绑定 TLS 实现，是为了保持交叉编译不需要 C 工具链；
/// 这与 DDNS 模块获取公网 IP 与调用 webhook 的传输方式一致。
pub struct Http {
    proxy: Option<String>,
    timeout: Duration,
}

impl Http {
    pub fn new(proxy: Option<&str>, timeout: Duration) -> Result<Self, ProviderError> {
        let proxy = proxy
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        Ok(Self { proxy, timeout })
    }
}

impl Client for Http {
    fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
        validate_request(request)?;
        let header_path = temp_header_path();
        let result = (|| -> Result<Response, ProviderError> {
            let mut command = Command::new("curl");
            command
                .arg("-sS")
                .arg("-L")
                .arg("--max-redirs")
                .arg("10")
                .arg("-D")
                .arg(&header_path)
                .arg("--max-time")
                .arg(timeout_seconds(request.timeout.unwrap_or(self.timeout)).to_string())
                .arg("-X")
                .arg(&request.method);
            for (key, value) in &request.headers {
                command.arg("-H").arg(format!("{key}: {value}"));
            }
            match self.proxy.as_deref() {
                None => {}
                Some("direct") | Some("update") => {
                    command.arg("--noproxy").arg("*");
                }
                Some(proxy) => {
                    command.arg("--proxy").arg(proxy);
                }
            }
            if request.body.is_empty() {
                command.arg(&request.url).stdin(Stdio::null());
            } else {
                command.arg(&request.url).stdin(Stdio::piped());
            }
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = command
                .spawn()
                .map_err(|error| ProviderError::Transport(format!("无法执行 curl: {error}")))?;
            if !request.body.is_empty() {
                let mut stdin = child
                    .stdin
                    .take()
                    .ok_or_else(|| ProviderError::Transport("无法写入 curl 请求体".to_owned()))?;
                stdin.write_all(&request.body).map_err(|error| {
                    ProviderError::Transport(format!("写入请求体失败: {error}"))
                })?;
            }
            let output = child
                .wait_with_output()
                .map_err(|error| ProviderError::Transport(format!("curl 请求失败: {error}")))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                return Err(ProviderError::Transport(if stderr.is_empty() {
                    format!("curl 退出码 {}", output.status.code().unwrap_or(-1))
                } else {
                    stderr
                }));
            }
            let headers = fs::read(&header_path).map_err(|error| {
                ProviderError::Transport(format!("读取 curl 响应头失败: {error}"))
            })?;
            Ok(Response {
                status: parse_status(&headers)?,
                body: output.stdout,
            })
        })();
        let _ = fs::remove_file(&header_path);
        result
    }
}

fn timeout_seconds(timeout: Duration) -> u64 {
    timeout.as_secs().clamp(1, u32::MAX as u64)
}

fn temp_header_path() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "gately-dnsprovider-headers-{}-{stamp}-{sequence}",
        std::process::id()
    ))
}

fn valid_header_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn validate_request(request: &Request) -> Result<(), ProviderError> {
    if !valid_header_token(&request.method) {
        return Err(ProviderError::Transport("HTTP 方法含非法字符".to_owned()));
    }
    if request.url.is_empty() || request.url.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(ProviderError::Transport("请求地址含非法字符".to_owned()));
    }
    for (key, value) in &request.headers {
        if !valid_header_token(key) {
            return Err(ProviderError::Transport(format!("请求头名称 {key:?} 非法")));
        }
        if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err(ProviderError::Transport(format!(
                "请求头 {key} 的值含非法字符"
            )));
        }
    }
    Ok(())
}

/// curl `-D` 会写入所有响应头；跟随重定向或 CONNECT 时取最后一条最终状态行。
fn parse_status(headers: &[u8]) -> Result<u16, ProviderError> {
    let text = String::from_utf8_lossy(headers);
    let mut status = None;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if !line.starts_with("HTTP/") {
            continue;
        }
        if let Some(code) = line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
        {
            status = Some(code);
        }
    }
    status.ok_or_else(|| ProviderError::Transport("curl 响应缺少状态行".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_final_status_after_redirect() {
        let headers = b"HTTP/1.1 302 Found\r\nLocation: /next\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
        assert_eq!(parse_status(headers).unwrap(), 200);
    }

    #[test]
    fn rejects_header_injection() {
        let request =
            Request::new("GET", "https://example.com").header("X-Test", "a\r\nInjected: 1");
        assert!(validate_request(&request).is_err());
        let bad_key = Request::new("GET", "https://example.com").header("X: Bad", "1");
        assert!(validate_request(&bad_key).is_err());
    }

    #[test]
    fn accepts_normal_headers() {
        let request = Request::new("GET", "https://example.com")
            .header("Authorization", "Bearer token")
            .header("X-Test", "a b");
        assert!(validate_request(&request).is_ok());
    }
}
