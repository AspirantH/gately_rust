//! Docker Engine API 的最小 HTTP 客户端。
//!
//! 支持 `tcp://`、`http://` 与（Unix 平台）`unix://`；首次请求先协商 API 版本，
//! 后续请求使用 `/v<version>` 前缀。日志接口返回原始 body，由调用方复用 `demux` 处理。

use crate::{
    compare_version, negotiate_version, normalize_docker_host, ApiError, DockerError, JsonMessage,
    DEFAULT_API_VERSION,
};
use serde_json::Value;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

const MAX_RESPONSE: usize = 8 * 1024 * 1024;

type ResponseHeaders = Vec<(String, String)>;
type ResponseWithHeaders = (Vec<u8>, ResponseHeaders);
type RawResponse = (u16, ResponseHeaders, Vec<u8>);

#[derive(Debug)]
enum Target {
    Tcp {
        addr: String,
        host: String,
    },
    #[cfg(unix)]
    Unix(std::path::PathBuf),
}

#[derive(Debug)]
enum Socket {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixStream),
}

impl Socket {
    fn set_timeouts(&self, timeout: Duration) {
        match self {
            Self::Tcp(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
            }
            #[cfg(unix)]
            Self::Unix(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
            }
        }
    }
}

impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf),
            #[cfg(unix)]
            Self::Unix(stream) => stream.read(buf),
        }
    }
}

impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buf),
            #[cfg(unix)]
            Self::Unix(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            #[cfg(unix)]
            Self::Unix(stream) => stream.flush(),
        }
    }
}

/// Go `docker.Client` 的 Rust 等价物；版本协商结果按 client 实例缓存。
#[derive(Debug)]
pub struct Client {
    host: String,
    base: Mutex<Option<String>>,
}

impl Client {
    pub fn new(host: &str) -> Result<Self, DockerError> {
        let host = normalize_docker_host(host)?;
        let _ = Self::target_for(&host)?;
        Ok(Self {
            host,
            base: Mutex::new(None),
        })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn version(&self) -> String {
        let base = self.base.lock().unwrap_or_else(|error| error.into_inner());
        base.clone()
            .and_then(|value| value.strip_prefix("/v").map(str::to_string))
            .unwrap_or_else(|| DEFAULT_API_VERSION.to_string())
    }

    pub fn get_json(&self, path: &str) -> Result<Value, ApiError> {
        let body = self.request("GET", path, None)?;
        serde_json::from_slice(&body).map_err(|error| ApiError::new(error.to_string()))
    }

    pub fn get_bytes(&self, path: &str) -> Result<Vec<u8>, ApiError> {
        self.request("GET", path, None)
    }

    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>, ApiError> {
        let full_path = self.full_path(path)?;
        self.raw_request(method, &full_path, body, &[])
    }

    /// 发起请求并返回响应头，供 HEAD archive 的路径统计等多路复用头使用。
    pub fn request_with_headers(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> Result<ResponseWithHeaders, ApiError> {
        let full_path = self.full_path(path)?;
        self.raw_request_inner(method, &full_path, body, headers)
    }

    /// 消费 Docker 的换行分隔 JSON 流；`error` / `errorDetail.message` 会转成任务错误。
    pub fn request_stream<F>(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&[u8]>,
        mut on_message: F,
    ) -> Result<(), ApiError>
    where
        F: FnMut(JsonMessage) -> Result<(), ApiError>,
    {
        let full_path = self.full_path(path)?;
        let data = self.raw_request(method, &full_path, body, headers)?;
        for line in data.split(|byte| *byte == b'\n') {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let message: JsonMessage = serde_json::from_slice(line)
                .map_err(|error| ApiError::new(format!("解析 Docker JSON 流失败: {error}")))?;
            let error = message.error_text();
            if !error.is_empty() {
                return Err(ApiError::new(error));
            }
            on_message(message)?;
        }
        Ok(())
    }

    /// 消费长时间打开的 Docker 事件流（如 `/events`），逐行回调。
    ///
    /// `cancel` 为真时循环立即退出：读取超时与回调之间都会检查停止信号，
    /// 因此 watcher 可以在重连或停止时及时唤醒，而不阻塞调用线程。
    pub fn stream_events<F>(
        &self,
        path: &str,
        cancel: &AtomicBool,
        poll: Duration,
        mut on_line: F,
    ) -> Result<(), ApiError>
    where
        F: FnMut(&str) -> Result<(), ApiError>,
    {
        let endpoint = self.endpoint()?;
        let full_path = format!("{endpoint}{path}");
        let target = self.target().map_err(ApiError::from)?;
        let host_header = match &target {
            Target::Tcp { host, .. } => host.clone(),
            #[cfg(unix)]
            Target::Unix(_) => "docker".to_string(),
        };
        let request = format!(
            "GET {full_path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n"
        );
        let mut socket = connect(&target).map_err(ApiError::from)?;
        socket.set_timeouts(poll);
        socket
            .write_all(request.as_bytes())
            .and_then(|()| socket.flush())
            .map_err(|error| ApiError::new(format!("写入 Docker 事件请求失败: {error}")))?;

        let status_line = read_stream_line(&mut socket, cancel)?
            .ok_or_else(|| ApiError::new("Docker 事件流在建连时关闭"))?;
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|value| value.parse::<u16>().ok())
            .ok_or_else(|| ApiError::new(format!("无效 Docker 状态行: {status_line}")))?;
        if !(200..300).contains(&status) {
            return Err(api_error(status, "无法订阅事件".as_bytes()));
        }
        loop {
            let line = read_stream_line(&mut socket, cancel)?
                .ok_or_else(|| ApiError::new("Docker 事件流在响应头处关闭"))?;
            if line.is_empty() {
                break;
            }
        }

        loop {
            let Some(line) = read_stream_line(&mut socket, cancel)? else {
                if cancel.load(Ordering::SeqCst) {
                    return Ok(());
                }
                return Err(ApiError::new("事件流已关闭"));
            };
            let text = line.trim();
            if text.is_empty() {
                continue;
            }
            // 无法解析的噪声行直接忽略，保持与 Go `json.Unmarshal` 失败即跳过一致。
            if serde_json::from_str::<Value>(text).is_ok_and(|value| value.is_object()) {
                on_line(text)?;
            }
        }
    }

    fn full_path(&self, path: &str) -> Result<String, ApiError> {
        let endpoint = self.endpoint()?;
        let versioned = path
            .strip_prefix("/v")
            .and_then(|rest| rest.chars().next())
            .is_some_and(|ch| ch.is_ascii_digit());
        if versioned || path.starts_with("/_") {
            Ok(path.to_string())
        } else {
            Ok(format!("{endpoint}{path}"))
        }
    }

    fn endpoint(&self) -> Result<String, ApiError> {
        if let Some(base) = self
            .base
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
        {
            return Ok(base);
        }
        let response = self.raw_request("GET", "/version", None, &[])?;
        let value: Value =
            serde_json::from_slice(&response).map_err(|error| ApiError::new(error.to_string()))?;
        let max = value
            .get("ApiVersion")
            .or_else(|| value.get("APIVersion"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let min = value
            .get("MinAPIVersion")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let version = negotiate_version(max, min);
        if compare_version(&version, max) > 0 {
            return Err(ApiError::new(format!(
                "Docker API 版本 {version} 高于 daemon 支持的 {max}"
            )));
        }
        let base = format!("/v{version}");
        *self.base.lock().unwrap_or_else(|error| error.into_inner()) = Some(base.clone());
        Ok(base)
    }

    fn target(&self) -> Result<Target, DockerError> {
        Self::target_for(&self.host)
    }

    fn target_for(host: &str) -> Result<Target, DockerError> {
        let (scheme, rest) = host
            .split_once("://")
            .ok_or_else(|| DockerError::new(format!("不支持的 Docker 地址 {host:?}")))?;
        match scheme {
            "unix" => {
                #[cfg(unix)]
                {
                    let path = rest.trim_start_matches('/');
                    let path = format!("/{path}");
                    Ok(Target::Unix(std::path::PathBuf::from(path)))
                }
                #[cfg(not(unix))]
                {
                    let _ = rest;
                    Err(DockerError::new("当前平台不支持 unix socket".to_string()))
                }
            }
            "tcp" | "http" => {
                let host_header = rest.to_string();
                let addr = if rest.contains(':') {
                    rest.to_string()
                } else {
                    format!("{rest}:2375")
                };
                Ok(Target::Tcp {
                    addr,
                    host: host_header,
                })
            }
            _ => Err(DockerError::new(format!("不支持的 Docker 地址 {host:?}"))),
        }
    }

    fn raw_request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        headers: &[(&str, &str)],
    ) -> Result<Vec<u8>, ApiError> {
        self.raw_request_inner(method, path, body, headers)
            .map(|(data, _)| data)
    }

    fn raw_request_inner(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        headers: &[(&str, &str)],
    ) -> Result<ResponseWithHeaders, ApiError> {
        let target = self.target().map_err(ApiError::from)?;
        let host_header = match &target {
            Target::Tcp { host, .. } => host.clone(),
            #[cfg(unix)]
            Target::Unix(_) => "docker".to_string(),
        };
        let body = body.unwrap_or_default();
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n"
        );
        let content_type_set = headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        if !body.is_empty() {
            if !content_type_set {
                request.push_str("Content-Type: application/json\r\n");
            }
            request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        request.push_str("\r\n");

        let mut socket = connect(&target).map_err(ApiError::from)?;
        socket.set_timeouts(Duration::from_secs(30));
        socket
            .write_all(request.as_bytes())
            .and_then(|()| socket.write_all(body))
            .and_then(|()| socket.flush())
            .map_err(|error| ApiError::new(format!("写入 Docker 请求失败: {error}")))?;
        let (status, response_headers, data) =
            read_response(&mut socket).map_err(ApiError::from)?;
        if !(200..300).contains(&status) {
            return Err(api_error(status, &data));
        }
        Ok((data, response_headers))
    }
}

fn connect(target: &Target) -> Result<Socket, DockerError> {
    match target {
        Target::Tcp { addr, .. } => TcpStream::connect(addr)
            .map(Socket::Tcp)
            .map_err(|error| DockerError::new(format!("连接 Docker 失败: {error}"))),
        #[cfg(unix)]
        Target::Unix(path) => std::os::unix::net::UnixStream::connect(path)
            .map(Socket::Unix)
            .map_err(|error| DockerError::new(format!("连接 Docker 失败: {error}"))),
    }
}

fn api_error(status: u16, data: &[u8]) -> ApiError {
    let message = serde_json::from_slice::<Value>(data)
        .ok()
        .and_then(|value| {
            value
                .get("message")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| String::from_utf8_lossy(data).trim().to_string());
    if message.is_empty() {
        ApiError::from_status(status, format!("Docker API 返回 {status}"))
    } else {
        ApiError::from_status(status, message)
    }
}

fn read_line(stream: &mut impl Read) -> Result<String, DockerError> {
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        stream
            .read_exact(&mut byte)
            .map_err(|error| DockerError::new(format!("读取 Docker 响应失败: {error}")))?;
        if byte[0] == b'\n' {
            break;
        }
        if byte[0] != b'\r' {
            bytes.push(byte[0]);
        }
        if bytes.len() > MAX_RESPONSE {
            return Err(DockerError::new("Docker 响应头过大"));
        }
    }
    String::from_utf8(bytes).map_err(|error| DockerError::new(error.to_string()))
}

/// 逐字节读取一行，读取超时时检查停止信号；`Ok(None)` 表示 EOF 或收到停止信号。
fn read_stream_line(
    stream: &mut impl Read,
    cancel: &AtomicBool,
) -> Result<Option<String>, DockerError> {
    let mut bytes = Vec::new();
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Ok(None);
        }
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(0) => return Ok(None),
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] != b'\r' {
                    bytes.push(byte[0]);
                }
                if bytes.len() > MAX_RESPONSE {
                    return Err(DockerError::new("Docker 事件行过大"));
                }
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                continue;
            }
            Err(error) => {
                return Err(DockerError::new(format!("读取 Docker 事件流失败: {error}")));
            }
        }
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|error| DockerError::new(error.to_string()))
}

fn read_response(stream: &mut impl Read) -> Result<RawResponse, DockerError> {
    let status_line = read_line(stream)?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| DockerError::new(format!("无效 Docker 状态行: {status_line}")))?;
    let mut headers = Vec::new();
    loop {
        let line = read_line(stream)?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    if headers
        .iter()
        .any(|(name, value)| name == "transfer-encoding" && value.contains("chunked"))
    {
        return Ok((status, headers, read_chunked(stream)?));
    }
    if let Some(length) = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
    {
        if length > MAX_RESPONSE {
            return Err(DockerError::new("Docker 响应体过大"));
        }
        let mut body = vec![0u8; length];
        stream
            .read_exact(&mut body)
            .map_err(|error| DockerError::new(format!("读取 Docker 响应失败: {error}")))?;
        return Ok((status, headers, body));
    }
    let mut body = Vec::new();
    stream
        .take(MAX_RESPONSE as u64)
        .read_to_end(&mut body)
        .map_err(|error| DockerError::new(format!("读取 Docker 响应失败: {error}")))?;
    Ok((status, headers, body))
}

fn read_chunked(stream: &mut impl Read) -> Result<Vec<u8>, DockerError> {
    let mut out = Vec::new();
    loop {
        let size_line = read_line(stream)?;
        let size = usize::from_str_radix(size_line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| DockerError::new(format!("无效 chunk 长度: {size_line}")))?;
        if size == 0 {
            loop {
                let line = read_line(stream)?;
                if line.is_empty() {
                    break;
                }
            }
            break;
        }
        if out.len() + size > MAX_RESPONSE {
            return Err(DockerError::new("Docker 响应体过大"));
        }
        let mut chunk = vec![0u8; size];
        stream
            .read_exact(&mut chunk)
            .map_err(|error| DockerError::new(format!("读取 Docker chunk 失败: {error}")))?;
        out.extend_from_slice(&chunk);
        let _ = read_line(stream)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn fake_daemon(
        handler: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        thread::spawn(move || {
            for stream in listener.incoming().take(4) {
                let Ok(mut stream) = stream else { continue };
                let mut raw = Vec::new();
                let mut byte = [0u8; 1];
                while !raw.ends_with(b"\r\n\r\n") {
                    if stream.read_exact(&mut byte).is_err() {
                        break;
                    }
                    raw.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&raw).into_owned();
                seen.lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(text.clone());
                let response = handler(&text);
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        });
        (format!("tcp://{addr}"), requests)
    }

    fn http_response(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    #[test]
    fn negotiates_version_and_reuses_base_path() {
        let (host, requests) = fake_daemon(|request| {
            if request.contains("/version ") {
                http_response("200 OK", r#"{"ApiVersion":"1.43","MinAPIVersion":"1.24"}"#)
            } else {
                http_response("200 OK", r#"[{"Id":"abc"}]"#)
            }
        });
        let client = Client::new(&host).expect("client");
        let containers = client
            .get_json("/containers/json?all=1")
            .expect("containers");
        assert_eq!(containers[0]["Id"], "abc");
        assert_eq!(client.version(), DEFAULT_API_VERSION);
        client.get_json("/images/json").expect("images");
        client.get_json("/volumes").expect("volumes");
        let seen = requests.lock().expect("requests");
        assert!(seen[0].contains("GET /version HTTP/1.1"));
        assert!(seen[1].contains("GET /v1.41/containers/json?all=1 HTTP/1.1"));
        assert!(seen[2].contains("GET /v1.41/images/json HTTP/1.1"));
        assert!(seen[3].contains("GET /v1.41/volumes HTTP/1.1"));
    }

    #[test]
    fn uses_daemon_minimum_and_reports_api_errors() {
        let (host, _) = fake_daemon(|request| {
            if request.contains("/version ") {
                http_response("200 OK", r#"{"ApiVersion":"1.60","MinAPIVersion":"1.44"}"#)
            } else {
                http_response("500 Internal Server Error", r#"{"message":"daemon boom"}"#)
            }
        });
        let client = Client::new(&host).expect("client");
        let error = client.get_json("/containers/json").expect_err("error");
        assert!(error.message.contains("daemon boom"));
        assert_eq!(client.version(), "1.44");
    }

    #[test]
    fn decodes_chunked_logs() {
        let (host, _) = fake_daemon(|request| {
            if request.contains("/version ") {
                http_response("200 OK", r#"{"ApiVersion":"1.41","MinAPIVersion":"1.24"}"#)
            } else {
                let body = "3\r\nabc\r\n0\r\n\r\n";
                format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{body}")
            }
        });
        let client = Client::new(&host).expect("client");
        assert_eq!(
            client.get_bytes("/containers/x/logs").expect("logs"),
            b"abc"
        );
    }

    #[test]
    fn streams_json_messages_and_reports_stream_errors() {
        let (host, requests) = fake_daemon(|request| {
            if request.contains("/version ") {
                return http_response("200 OK", r#"{"ApiVersion":"1.41","MinAPIVersion":"1.24"}"#);
            }
            let body = concat!(
                "{\"status\":\"Pulling from library/nginx\",\"id\":\"latest\"}\n",
                "{\"errorDetail\":{\"message\":\"denied\"}}\n"
            );
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
        });
        let client = Client::new(&host).expect("client");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let collected = Arc::clone(&seen);
        let error = client
            .request_stream(
                "POST",
                "/images/create?fromImage=nginx&tag=latest",
                &[("X-Registry-Auth", "e30=")],
                None,
                |message| {
                    collected
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .push(message.status);
                    Ok(())
                },
            )
            .expect_err("stream error");
        assert_eq!(error.message, "denied");
        assert_eq!(
            seen.lock()
                .unwrap_or_else(|error| error.into_inner())
                .as_slice(),
            &["Pulling from library/nginx"]
        );
        let requests = requests.lock().unwrap_or_else(|error| error.into_inner());
        assert!(requests[1].contains("X-Registry-Auth: e30="));
    }
}
