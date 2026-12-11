//! Go 版管理端 HTTP 传输层的 Rust 等价实现。
//!
//! 这里只固定协议边界：请求解析、响应编码、路径匹配与监听循环。
//! 认证和业务处理器由上层注入，避免 HTTP crate 反向依赖 app。

use gately_core::Settings;
pub use gately_i18n::Lang;
pub use gately_module::{Info, Request, Response, Route, Runtime};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// 输出边界翻译入口，后续接 i18n 中间件。
pub fn translate(lang: Lang, source: &str) -> String {
    gately_i18n::tr(lang, source)
}

pub fn module_info(id: &'static str, title: &'static str) -> Info {
    Info { id, title }
}

/// 外部到内部的中间件顺序；与 Go 版 app.Handler() 保持一致。
pub const MIDDLEWARE_ORDER: &[&str] = &[
    "limit_body_read",
    "security_headers",
    "http_compress",
    "i18n",
    "access_control",
    "same_origin",
    "api_security_headers",
    "auth",
    "demo_guard",
    "role_guard",
    "default_password_guard",
    "redact_read_only",
    "audit",
    "demo_overlay",
    "confirm_guard",
];

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const ACCEPT_RETRY: Duration = Duration::from_millis(20);
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseError {
    BadRequest,
    PayloadTooLarge,
}

/// 解析一条 HTTP/1.x 请求。`Ok(None)` 表示数据尚未收齐。
pub fn parse_request(input: &[u8]) -> Result<Option<Request>, ParseError> {
    let split = match input.windows(4).position(|part| part == b"\r\n\r\n") {
        Some(index) => index,
        None => {
            return if input.len() > MAX_HEADER_BYTES {
                Err(ParseError::PayloadTooLarge)
            } else {
                Ok(None)
            }
        }
    };
    if split > MAX_HEADER_BYTES {
        return Err(ParseError::PayloadTooLarge);
    }
    let head = std::str::from_utf8(&input[..split]).map_err(|_| ParseError::BadRequest)?;
    let mut lines = head.split("\r\n");
    let request_line = lines.next().ok_or(ParseError::BadRequest)?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(ParseError::BadRequest)?;
    let target = parts.next().ok_or(ParseError::BadRequest)?;
    let version = parts.next().unwrap_or("HTTP/1.1");
    if parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return Err(ParseError::BadRequest);
    }

    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(ParseError::BadRequest)?;
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() {
            return Err(ParseError::BadRequest);
        }
        headers.push((name.to_owned(), value.to_owned()));
    }

    let content_length = match header_value(&headers, "content-length") {
        Some(value) => {
            let length: usize = value.parse().map_err(|_| ParseError::BadRequest)?;
            if length > MAX_BODY_BYTES {
                return Err(ParseError::PayloadTooLarge);
            }
            length
        }
        None => 0,
    };
    if header_value(&headers, "transfer-encoding").is_some() {
        return Err(ParseError::BadRequest);
    }
    let body_start = split + 4;
    if input.len() < body_start + content_length {
        return Ok(None);
    }

    let (raw_path, query) = match target.split_once('?') {
        Some((path, query)) => (path, query),
        None => (target, ""),
    };
    let path = percent_decode(raw_path)?;
    if !path.starts_with('/') {
        return Err(ParseError::BadRequest);
    }

    Ok(Some(Request {
        method: method.to_owned(),
        path,
        query: query.to_owned(),
        version: version.to_owned(),
        headers,
        body: input[body_start..body_start + content_length].to_vec(),
        params: Vec::new(),
        identity: None,
    }))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn percent_decode(input: &str) -> Result<String, ParseError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = bytes
                .get(index + 1..index + 3)
                .ok_or(ParseError::BadRequest)?;
            let text = std::str::from_utf8(hex).map_err(|_| ParseError::BadRequest)?;
            let value = u8::from_str_radix(text, 16).map_err(|_| ParseError::BadRequest)?;
            out.push(value);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ParseError::BadRequest)
}

/// 把响应编码为 HTTP/1.1 字节流；HEAD 响应保留长度但不写正文。
pub fn encode_response(response: &Response, method: &str) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason_phrase(response.status)
    )
    .into_bytes();
    let mut has_length = false;
    let mut has_connection = false;
    for (name, value) in &response.headers {
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
        has_length |= name.eq_ignore_ascii_case("content-length");
        has_connection |= name.eq_ignore_ascii_case("connection");
    }
    if !has_length {
        out.extend_from_slice(format!("content-length: {}\r\n", response.body.len()).as_bytes());
    }
    if !has_connection {
        out.extend_from_slice(b"connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    if !method.eq_ignore_ascii_case("HEAD") {
        out.extend_from_slice(&response.body);
    }
    out
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "Status",
    }
}

/// 把 `{name}` 路径模板与真实路径匹配，返回具名参数。
pub fn match_path(pattern: &str, path: &str) -> Option<Vec<(String, String)>> {
    let wanted: Vec<&str> = pattern
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let actual: Vec<&str> = path
        .trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if wanted.len() != actual.len() {
        return None;
    }
    let mut params = Vec::new();
    for (expected, value) in wanted.into_iter().zip(actual) {
        if expected.starts_with('{') && expected.ends_with('}') && expected.len() > 2 {
            params.push((expected[1..expected.len() - 1].to_owned(), value.to_owned()));
        } else if expected != value {
            return None;
        }
    }
    Some(params)
}

pub trait Handler: Send + Sync {
    fn handle(&self, request: &Request) -> Response;
}

impl<F> Handler for F
where
    F: Fn(&Request) -> Response + Send + Sync,
{
    fn handle(&self, request: &Request) -> Response {
        self(request)
    }
}

pub struct Server {
    settings: Settings,
    listener: TcpListener,
    handler: Arc<dyn Handler>,
}

impl Server {
    pub fn bind(settings: Settings, handler: Arc<dyn Handler>) -> io::Result<Self> {
        let listener = TcpListener::bind(resolve_listen(&settings.listen)?)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            settings,
            listener,
            handler,
        })
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// 阻塞接受连接直到 `runtime` 被取消；每条连接由独立线程处理。
    pub fn run(&self, runtime: &Runtime) -> io::Result<()> {
        while !runtime.is_cancelled() {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    let handler = Arc::clone(&self.handler);
                    thread::spawn(move || {
                        let _ = serve_connection(stream, handler);
                    });
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => thread::sleep(ACCEPT_RETRY),
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }
}

fn resolve_listen(listen: &str) -> io::Result<SocketAddr> {
    if let Some(port) = listen.strip_prefix(':') {
        let port: u16 = port.parse().map_err(|_| {
            io::Error::new(
                ErrorKind::InvalidInput,
                format!("invalid listen port: {listen}"),
            )
        })?;
        return Ok(SocketAddr::from(([0, 0, 0, 0], port)));
    }
    listen
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, format!("invalid listen: {listen}")))
}

fn serve_connection(mut stream: TcpStream, handler: Arc<dyn Handler>) -> io::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut input = Vec::new();
    let mut chunk = [0u8; 8192];

    let request = loop {
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(size) => {
                input.extend_from_slice(&chunk[..size]);
                if input.len() > MAX_HEADER_BYTES + MAX_BODY_BYTES {
                    break Err(ParseError::PayloadTooLarge);
                }
            }
            Err(err)
                if err.kind() == ErrorKind::WouldBlock || err.kind() == ErrorKind::TimedOut =>
            {
                break Err(ParseError::BadRequest);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
        match parse_request(&input) {
            Ok(Some(request)) => break Ok(request),
            Ok(None) => continue,
            Err(err) => break Err(err),
        }
    };

    let (response, method) = match request {
        Ok(request) => {
            let method = request.method.clone();
            let response = handler.handle(&request);
            (response, method)
        }
        Err(ParseError::BadRequest) => (Response::text(400, "400 Bad Request"), "GET".into()),
        Err(ParseError::PayloadTooLarge) => {
            (Response::text(413, "413 Payload Too Large"), "GET".into())
        }
    };
    stream.write_all(&encode_response(&response, &method))?;
    stream.flush()?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn parses_get_request_with_query() {
        let raw = b"GET /api/status?lang=zh HTTP/1.1\r\nHost: example\r\nX-Test: yes\r\n\r\n";
        let request = parse_request(raw).unwrap().unwrap();
        assert_eq!(request.method, "GET");
        assert_eq!(request.path, "/api/status");
        assert_eq!(request.query, "lang=zh");
        assert_eq!(request.header("x-test"), Some("yes"));
        assert!(request.body.is_empty());
    }

    #[test]
    fn parses_post_body_and_waits_for_completion() {
        let mut raw =
            b"POST /api/x HTTP/1.1\r\nHost: example\r\ncontent-length: 5\r\n\r\nhello".to_vec();
        assert!(parse_request(&raw).unwrap().is_some());
        raw.truncate(raw.len() - 2);
        assert!(parse_request(&raw).unwrap().is_none());
    }

    #[test]
    fn rejects_invalid_requests() {
        assert_eq!(
            parse_request(b"GET / HTTP/2.0\r\n\r\n"),
            Err(ParseError::BadRequest)
        );
        assert_eq!(
            parse_request(b"GET /%zz HTTP/1.1\r\n\r\n"),
            Err(ParseError::BadRequest)
        );
        assert_eq!(
            parse_request(b"GET / HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n"),
            Err(ParseError::BadRequest)
        );
    }

    #[test]
    fn encodes_response_with_length_and_close() {
        let bytes = encode_response(&Response::text(200, "ok"), "GET");
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(text.contains("content-length: 2\r\n"));
        assert!(text.contains("connection: close\r\n"));
        assert!(text.ends_with("ok"));
        let head = encode_response(&Response::text(200, "ok"), "HEAD");
        assert!(!String::from_utf8(head).unwrap().ends_with("ok"));
    }

    #[test]
    fn matches_path_parameters() {
        assert_eq!(
            match_path("/api/{module}/tasks/{key}", "/api/cron/tasks/a"),
            Some(vec![
                ("module".into(), "cron".into()),
                ("key".into(), "a".into()),
            ])
        );
        assert_eq!(match_path("/api/cron/tasks", "/api/cron"), None);
    }

    #[test]
    fn server_serves_requests_until_cancelled() {
        let runtime = Runtime::new();
        let settings = Settings {
            listen: "127.0.0.1:0".into(),
            ..Settings::default()
        };
        let server = Server::bind(
            settings,
            Arc::new(|request: &Request| {
                Response::text(200, format!("{} {}", request.method, request.path))
            }),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let running = Arc::clone(&runtime);
        let thread = thread::spawn(move || server.run(&running).unwrap());

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"GET /hello?x=1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut got = String::new();
        client.read_to_string(&mut got).unwrap();
        runtime.cancel();
        thread.join().unwrap();

        assert!(got.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(got.contains("content-length: 10\r\n"));
        assert!(got.ends_with("GET /hello"));
    }
}
