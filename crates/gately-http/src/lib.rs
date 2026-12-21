//! Go 版管理端 HTTP 传输层的 Rust 等价实现。
//!
//! 这里只固定协议边界：请求解析、响应编码、路径匹配与监听循环。
//! 认证和业务处理器由上层注入，避免 HTTP crate 反向依赖 app。

use gately_core::{crypto::sha1, Settings};
pub use gately_i18n::Lang;
pub use gately_module::{
    Info, Request, Response, Route, Runtime, WebSocketConnection, WebSocketFrame, WebSocketMessage,
    WebSocketSink,
};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// 传输层写入的真实 TCP 地址头；客户端同名头会被覆盖，供访问路径追踪使用。
pub const REMOTE_ADDR_HEADER: &str = "x-gately-remote-addr";
pub const LOCAL_ADDR_HEADER: &str = "x-gately-local-addr";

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
const WS_READ_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_WS_PAYLOAD: usize = 1 << 20;

/// 内部传输标记：业务层用它把单条 WebSocket 文本消息交给连接层完成升级。
pub const WEBSOCKET_HEADER: &str = "x-gately-websocket";
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// 判断请求是否是WebSocket升级握手；与 Go 版 websocket.Accept 的边界保持一致。
pub fn is_websocket_upgrade(request: &Request) -> bool {
    let Some(key) = request.header("sec-websocket-key") else {
        return false;
    };
    if key.trim().is_empty()
        || !request
            .header("upgrade")
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
        || !request
            .header("sec-websocket-version")
            .is_some_and(|value| value.trim() == "13")
    {
        return false;
    }
    request.header("connection").is_some_and(|value| {
        value
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("upgrade"))
    })
}

/// Go `httpcompress.MinSize` 的等价阈值：已知 `Content-Length` 小于该值时响应不压缩。
pub const HTTP_COMPRESS_MIN_SIZE: usize = 256;

/// Go `httpcompress.compressibleTypes` 的等价前缀列表。
pub const COMPRESSIBLE_CONTENT_TYPES: &[&str] = &[
    "text/",
    "application/json",
    "application/javascript",
    "application/xml",
    "application/xhtml",
    "application/rss",
    "application/atom",
    "application/wasm",
    "image/svg+xml",
    "application/x-javascript",
];

/// 可协商出的响应压缩编码；`None` 表示不压缩（等价于 Go 返回空串）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionEncoding {
    Br,
    Gzip,
}

impl CompressionEncoding {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Br => "br",
            Self::Gzip => "gzip",
        }
    }
}

/// 一条已识别的 `Accept-Encoding` 项。`*` 保留原名，协商时按 Go 语义映射到 gzip。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AcceptedEncoding {
    pub name: &'static str,
    pub quality: f64,
}

fn parse_quality(params: &str) -> f64 {
    let mut quality = 1.0;
    for param in params.split(';') {
        let Some((key, value)) = param.trim().split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("q") {
            continue;
        }
        match value.trim().parse::<f64>() {
            Ok(value) if value.is_finite() && (0.0..=1.0).contains(&value) => quality = value,
            // Go 遇到非法 q 时按缺省值处理；这里同样回退到 1.0。
            _ => quality = 1.0,
        }
    }
    quality
}

/// 解析 `Accept-Encoding`，返回可识别的 `br` / `gzip` / `identity` / `*`，未知编码忽略。
pub fn parse_accept_encoding(header: &str) -> Vec<AcceptedEncoding> {
    let mut accepted = Vec::new();
    for part in header.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (raw_name, params) = match part.split_once(';') {
            Some((name, params)) => (name, params),
            None => (part, ""),
        };
        let name = raw_name.trim();
        let name = if name.eq_ignore_ascii_case("br") {
            "br"
        } else if name.eq_ignore_ascii_case("gzip") {
            "gzip"
        } else if name.eq_ignore_ascii_case("identity") {
            "identity"
        } else if name == "*" {
            "*"
        } else {
            continue;
        };
        accepted.push(AcceptedEncoding {
            name,
            quality: parse_quality(params),
        });
    }
    accepted
}

#[derive(Debug, Clone, Copy)]
struct CompressionCandidate {
    encoding: CompressionEncoding,
    quality: f64,
    explicit: bool,
}

/// 按 q 值从高到低协商 br/gzip；q=0 拒绝，非法 q 回退到 1.0，q 相同时优先 br（与 Go 一致）。
/// `*` 按 Go 语义映射到 gzip，但显式 `gzip;q=0` 不会被通配符重新放行。
pub fn negotiate_compression(accept_encoding: &str) -> Option<CompressionEncoding> {
    let mut br = None;
    let mut gzip = None;
    let mut wildcard = None;
    let mut gzip_denied = false;

    for item in parse_accept_encoding(accept_encoding) {
        match item.name {
            "br" => br = (item.quality > 0.0).then_some(item.quality),
            "gzip" => {
                gzip_denied = item.quality == 0.0;
                gzip = (item.quality > 0.0).then_some(item.quality);
            }
            "*" => wildcard = Some(item.quality),
            _ => {}
        }
    }

    let mut candidates = Vec::new();
    if let Some(quality) = br {
        candidates.push(CompressionCandidate {
            encoding: CompressionEncoding::Br,
            quality,
            explicit: true,
        });
    }
    if let Some(quality) = gzip {
        candidates.push(CompressionCandidate {
            encoding: CompressionEncoding::Gzip,
            quality,
            explicit: true,
        });
    } else if !gzip_denied {
        if let Some(quality) = wildcard.filter(|quality| *quality > 0.0) {
            candidates.push(CompressionCandidate {
                encoding: CompressionEncoding::Gzip,
                quality,
                explicit: false,
            });
        }
    }

    candidates.sort_by(|left, right| {
        right
            .quality
            .partial_cmp(&left.quality)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| match (left.encoding, right.encoding) {
                (CompressionEncoding::Br, CompressionEncoding::Gzip) => std::cmp::Ordering::Less,
                (CompressionEncoding::Gzip, CompressionEncoding::Br) => std::cmp::Ordering::Greater,
                _ => std::cmp::Ordering::Equal,
            })
            .then_with(|| right.explicit.cmp(&left.explicit))
    });
    candidates.first().map(|candidate| candidate.encoding)
}

/// 字符串版协商入口，返回值与 Go `httpcompress.Negotiate` 一致：`"br"` / `"gzip"` / `""`。
pub fn negotiate_compression_str(accept_encoding: &str) -> &'static str {
    negotiate_compression(accept_encoding).map_or("", CompressionEncoding::as_str)
}

/// 请求级协商入口；`Upgrade: websocket` 直接放行，不压缩。
pub fn negotiate_request_compression(request: &Request) -> Option<CompressionEncoding> {
    if request
        .header("upgrade")
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("websocket"))
    {
        return None;
    }
    negotiate_compression(request.header("accept-encoding").unwrap_or(""))
}

/// 请求级字符串协商入口，供 webservice/app 直接写入响应头。
pub fn negotiate_request_compression_str(request: &Request) -> &'static str {
    negotiate_request_compression(request).map_or("", CompressionEncoding::as_str)
}

/// 判断响应内容类型是否可压缩，等价 Go `httpcompress.Compressible`。
pub fn is_compressible_content_type(content_type: &str) -> bool {
    let content_type = content_type.trim().to_ascii_lowercase();
    if content_type.starts_with("text/event-stream") {
        return false;
    }
    COMPRESSIBLE_CONTENT_TYPES
        .iter()
        .any(|prefix| content_type.starts_with(prefix))
}

/// 压缩决策的只读输入；`content_type` 可传响应头或按前若干字节嗅探出的类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionInput<'a> {
    pub status: u16,
    pub method: &'a str,
    pub content_type: &'a str,
    pub content_length: Option<usize>,
    pub has_content_encoding: bool,
    pub has_content_range: bool,
}

/// 压缩决策结果；`make_etag_weak` 表示需要把强 ETag 改为弱 ETag。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionDecision {
    pub compress: bool,
    pub vary_accept_encoding: bool,
    pub strip_content_length: bool,
    pub make_etag_weak: bool,
}

/// 纯函数化 Go `compressWriter.decide` 的放行、256 字节阈值与 Vary 决策。
pub fn decide_compression(input: CompressionInput<'_>) -> CompressionDecision {
    let large_enough = match input.content_length {
        Some(length) => length >= HTTP_COMPRESS_MIN_SIZE,
        None => true,
    };
    let compress = !input.has_content_encoding
        && !input.has_content_range
        && !input.method.eq_ignore_ascii_case("HEAD")
        && input.status >= 200
        && input.status != 204
        && input.status != 304
        && input.status != 101
        && is_compressible_content_type(input.content_type)
        && large_enough;
    CompressionDecision {
        compress,
        vary_accept_encoding: compress,
        strip_content_length: compress,
        make_etag_weak: compress,
    }
}

/// 构造一条 WebSocket 文本响应；传输层随后完成握手与帧编码。
pub fn websocket_response(body: impl Into<Vec<u8>>) -> Response {
    Response {
        status: 101,
        headers: vec![(WEBSOCKET_HEADER.to_owned(), "confirm".into())],
        body: body.into(),
    }
}

/// 供一次性确认 WebSocket 使用：握手后发一条文本帧并正常关闭。
pub fn one_shot_websocket(body: impl Into<Vec<u8>>) -> Arc<dyn WebSocketConnection> {
    Arc::new(OneShotConnection(body.into()))
}

struct OneShotConnection(Vec<u8>);

impl WebSocketConnection for OneShotConnection {
    fn start(&self, _sink: Arc<dyn WebSocketSink>) -> Vec<WebSocketFrame> {
        vec![
            WebSocketFrame::Text(self.0.clone()),
            WebSocketFrame::Close {
                code: 1000,
                reason: String::new(),
            },
        ]
    }

    fn on_message(&self, _message: WebSocketMessage) -> Vec<WebSocketFrame> {
        Vec::new()
    }

    fn on_close(&self) -> Vec<WebSocketFrame> {
        Vec::new()
    }
}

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

fn websocket_handshake(key: &str) -> Vec<u8> {
    let digest = sha1(format!("{}{}", key.trim(), WS_GUID).as_bytes());
    let accept = base64_standard(&digest);
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    )
    .into_bytes()
}

fn encode_websocket_upgrade(body: &[u8], key: &str) -> Vec<u8> {
    let mut out = websocket_handshake(key);
    out.extend_from_slice(&websocket_frame(body, 0x1));
    out.extend_from_slice(&websocket_frame(&[], 0x8));
    out
}

fn encode_websocket_frame(frame: WebSocketFrame) -> Vec<u8> {
    match frame {
        WebSocketFrame::Text(payload) => websocket_frame(&payload, 0x1),
        WebSocketFrame::Binary(payload) => websocket_frame(&payload, 0x2),
        WebSocketFrame::Ping(payload) => websocket_frame(&payload, 0x9),
        WebSocketFrame::Pong(payload) => websocket_frame(&payload, 0xa),
        WebSocketFrame::Close { code, reason } => {
            let mut payload = code.to_be_bytes().to_vec();
            payload.extend_from_slice(reason.as_bytes());
            websocket_frame(&payload, 0x8)
        }
    }
}

fn websocket_frame(payload: &[u8], opcode: u8) -> Vec<u8> {
    let mut out = vec![0x80 | opcode];
    match payload.len() {
        len @ 0..=125 => out.push(len as u8),
        126 => {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        _ => {
            out.push(127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

fn base64_standard(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = ((chunk[0] as u32) << 16)
            | ((chunk.get(1).copied().unwrap_or(0) as u32) << 8)
            | chunk.get(2).copied().unwrap_or(0) as u32;
        out.push(ALPHABET[((value >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((value >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((value >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(value & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn reason_phrase(status: u16) -> &'static str {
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
        499 => "Client Closed Request",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

/// 从上游读取到的一条 HTTP/1.x 响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// 解码 HTTP/1.1 chunked 正文；返回的 body 只包含数据块，不含长度行与尾部拖车。
fn decode_chunked(input: &[u8]) -> io::Result<Vec<u8>> {
    let invalid = |message: &str| io::Error::new(ErrorKind::InvalidData, message);
    let mut position = 0usize;
    let mut body = Vec::new();
    loop {
        let end = input[position..]
            .windows(2)
            .position(|part| part == b"\r\n")
            .map(|offset| position + offset)
            .ok_or_else(|| invalid("incomplete chunk size"))?;
        let line = std::str::from_utf8(&input[position..end])
            .map_err(|_| invalid("invalid chunk size"))?;
        let size_text = line.split(';').next().unwrap_or_default().trim();
        let size =
            usize::from_str_radix(size_text, 16).map_err(|_| invalid("invalid chunk size"))?;
        position = end + 2;
        if size == 0 {
            return Ok(body);
        }
        let end = position
            .checked_add(size)
            .and_then(|value| value.checked_add(2))
            .filter(|value| *value <= input.len())
            .ok_or_else(|| invalid("incomplete chunk"))?;
        body.extend_from_slice(&input[position..position + size]);
        if &input[position + size..end] != b"\r\n" {
            return Err(invalid("invalid chunk terminator"));
        }
        position = end;
    }
}

/// 解析上游 HTTP/1.x 响应，支持 `content-length`、chunked 与读到 EOF 三种正文边界。
pub fn parse_response(raw: &[u8]) -> io::Result<ParsedResponse> {
    let invalid = |message: &str| io::Error::new(ErrorKind::InvalidData, message);
    let split = raw
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or_else(|| invalid("incomplete response headers"))?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| invalid("invalid response head"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| invalid("missing status line"))?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") {
        return Err(invalid("unsupported response version"));
    }
    let status = parts
        .next()
        .ok_or_else(|| invalid("missing response status"))?
        .parse::<u16>()
        .map_err(|_| invalid("invalid response status"))?;

    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid("invalid header line"))?;
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() {
            return Err(invalid("empty header name"));
        }
        headers.push((name.to_owned(), value.to_owned()));
    }

    let chunked = header_value(&headers, "transfer-encoding").is_some_and(|value| {
        value
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
    });
    let body_start = split + 4;
    let body = if chunked {
        headers.retain(|(name, _)| !name.eq_ignore_ascii_case("transfer-encoding"));
        decode_chunked(&raw[body_start..])?
    } else {
        match header_value(&headers, "content-length") {
            Some(value) => {
                let length = value
                    .parse::<usize>()
                    .map_err(|_| invalid("invalid content-length"))?;
                let end = body_start.saturating_add(length).min(raw.len());
                raw[body_start..end].to_vec()
            }
            None => raw[body_start..].to_vec(),
        }
    };
    Ok(ParsedResponse {
        status,
        headers,
        body,
    })
}

/// 只解析响应头，不触碰正文；供流式转发先决定如何处理正文边界。
pub fn parse_response_head(raw: &[u8]) -> io::Result<ParsedResponse> {
    let invalid = |message: &str| io::Error::new(ErrorKind::InvalidData, message);
    let split = raw
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or_else(|| invalid("incomplete response headers"))?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| invalid("invalid response head"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| invalid("missing status line"))?;
    let mut parts = status_line.splitn(3, ' ');
    if !parts.next().unwrap_or_default().starts_with("HTTP/1.") {
        return Err(invalid("unsupported response version"));
    }
    let status = parts
        .next()
        .ok_or_else(|| invalid("missing response status"))?
        .parse::<u16>()
        .map_err(|_| invalid("invalid response status"))?;
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid("invalid header line"))?;
        let name = name.trim();
        let value = value.trim();
        if name.is_empty() {
            return Err(invalid("empty header name"));
        }
        headers.push((name.to_owned(), value.to_owned()));
    }
    Ok(ParsedResponse {
        status,
        headers,
        body: Vec::new(),
    })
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

    /// WebSocket 升级请求可返回模块接管的长连接；默认回退到一次性响应。
    fn websocket(&self, _request: &Request) -> Option<Arc<dyn WebSocketConnection>> {
        None
    }

    /// 流式响应（SSE / chunked）可由处理器直接接管连接；返回 `None` 时走一次性响应路径。
    fn handle_stream(&self, _request: &Request, _stream: &mut TcpStream) -> Option<io::Result<()>> {
        None
    }
}

impl<F> Handler for F
where
    F: Fn(&Request) -> Response + Send + Sync,
{
    fn handle(&self, request: &Request) -> Response {
        self(request)
    }
}

struct SocketSink {
    stream: Mutex<TcpStream>,
    closed: AtomicBool,
}

impl SocketSink {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream: Mutex::new(stream),
            closed: AtomicBool::new(false),
        }
    }
}

impl WebSocketSink for SocketSink {
    fn send(&self, frame: WebSocketFrame) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(ErrorKind::BrokenPipe, "websocket closed"));
        }
        let bytes = encode_websocket_frame(frame.clone());
        let mut stream = self
            .stream
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        stream.write_all(&bytes)?;
        stream.flush()?;
        if matches!(frame, WebSocketFrame::Close { .. }) {
            self.closed.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

pub struct Server {
    settings: Settings,
    listener: TcpListener,
    handler: Arc<dyn Handler>,
}

impl Server {
    pub fn bind(settings: Settings, handler: Arc<dyn Handler>) -> io::Result<Self> {
        let addr = resolve_listen(&settings.listen)?;
        let mut server = Self::bind_addr(addr, handler)?;
        server.settings = settings;
        Ok(server)
    }

    /// 直接绑定一个已解析的地址，供 Web 服务监听器按自身配置绑定（端口 0 允许测试）。
    /// 与 `bind` 共用同一套非阻塞 accept / `Runtime` 取消模型，便于停止后立即释放端口。
    pub fn bind_addr(addr: SocketAddr, handler: Arc<dyn Handler>) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            settings: Settings {
                listen: addr.to_string(),
                ..Settings::default()
            },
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

    loop {
        let request = loop {
            match parse_request(&input) {
                Ok(Some(request)) => break Ok(request),
                Ok(None) => {}
                Err(err) => break Err(err),
            }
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
                    return Ok(());
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        };

        let consumed = request_consumed_bytes(&input);
        let mut request = match request {
            Ok(request) => request,
            Err(ParseError::BadRequest) => {
                let encoded = encode_response(&Response::text(400, "400 Bad Request"), "GET");
                stream.write_all(&encoded)?;
                return stream.flush();
            }
            Err(ParseError::PayloadTooLarge) => {
                let encoded = encode_response(&Response::text(413, "413 Payload Too Large"), "GET");
                stream.write_all(&encoded)?;
                return stream.flush();
            }
        };
        request.headers.retain(|(name, _)| {
            !name.eq_ignore_ascii_case(REMOTE_ADDR_HEADER)
                && !name.eq_ignore_ascii_case(LOCAL_ADDR_HEADER)
        });
        if let Ok(address) = stream.peer_addr() {
            request
                .headers
                .push((REMOTE_ADDR_HEADER.to_owned(), address.to_string()));
        }
        if let Ok(address) = stream.local_addr() {
            request
                .headers
                .push((LOCAL_ADDR_HEADER.to_owned(), address.to_string()));
        }
        let method = request.method.clone();
        let websocket_key = if is_websocket_upgrade(&request) {
            request.header("sec-websocket-key").map(str::to_owned)
        } else {
            None
        };
        if let (Some(key), Some(connection)) = (websocket_key.clone(), handler.websocket(&request))
        {
            let pending = input.get(consumed..).unwrap_or_default().to_vec();
            let writer = stream.try_clone()?;
            stream.write_all(&websocket_handshake(&key))?;
            stream.flush()?;
            let sink = Arc::new(SocketSink::new(writer));
            let trait_sink: Arc<dyn WebSocketSink> = sink.clone();
            let initial = connection.start(trait_sink);
            let closed = write_frames(&sink, initial)?;
            if !closed {
                stream.set_read_timeout(Some(WS_READ_TIMEOUT))?;
                serve_websocket(stream, sink, connection, pending)?;
            }
            return Ok(());
        }
        if websocket_key.is_none() {
            if let Some(result) = handler.handle_stream(&request, &mut stream) {
                result?;
                return Ok(());
            }
        }

        let response = handler.handle(&request);
        let upgrade = response
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case(WEBSOCKET_HEADER) && value == "confirm");
        let encoded = if upgrade {
            match websocket_key {
                Some(key) => encode_websocket_upgrade(&response.body, &key),
                None => encode_response(&Response::text(400, "400 Bad Request"), &method),
            }
        } else {
            encode_response(&response, &method)
        };
        stream.write_all(&encoded)?;
        stream.flush()?;
        let keep_alive = request.version.starts_with("HTTP/1.1")
            && !request.header("connection").is_some_and(|value| {
                value
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("close"))
            })
            && response.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("connection")
                    && value
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case("keep-alive"))
            });
        if !keep_alive {
            let _ = stream.shutdown(std::net::Shutdown::Write);
            return Ok(());
        }
        if consumed >= input.len() {
            input.clear();
        } else {
            input.drain(..consumed);
        }
    }
}

fn request_consumed_bytes(input: &[u8]) -> usize {
    let split = match input.windows(4).position(|part| part == b"\r\n\r\n") {
        Some(index) => index + 4,
        None => return input.len(),
    };
    let head = String::from_utf8_lossy(&input[..split]);
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    (split + length).min(input.len())
}

fn write_frames(sink: &SocketSink, frames: Vec<WebSocketFrame>) -> io::Result<bool> {
    let mut closed = false;
    for frame in frames {
        closed |= matches!(frame, WebSocketFrame::Close { .. });
        sink.send(frame)?;
    }
    Ok(closed)
}

fn serve_websocket(
    mut stream: TcpStream,
    sink: Arc<SocketSink>,
    connection: Arc<dyn WebSocketConnection>,
    mut pending: Vec<u8>,
) -> io::Result<()> {
    let mut chunk = [0u8; 8192];
    let mut message = Vec::new();
    let mut message_opcode = 0u8;
    loop {
        if sink.is_closed() {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(size) => pending.extend_from_slice(&chunk[..size]),
            Err(err)
                if err.kind() == ErrorKind::WouldBlock || err.kind() == ErrorKind::TimedOut =>
            {
                if sink.is_closed() {
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
        while let Some(frame) = take_websocket_frame(&pending)? {
            let (frame, consumed) = frame;
            pending.drain(..consumed);
            match frame {
                ParsedWebSocketFrame::Ping(payload) => sink.send(WebSocketFrame::Pong(payload))?,
                ParsedWebSocketFrame::Pong => {}
                ParsedWebSocketFrame::Close { code, reason } => {
                    let mut outgoing = connection.on_close();
                    outgoing.push(WebSocketFrame::Close { code, reason });
                    write_frames(&sink, outgoing)?;
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                    return Ok(());
                }
                ParsedWebSocketFrame::Data {
                    fin,
                    opcode,
                    payload,
                } => {
                    if opcode == 0x0 {
                        if message_opcode == 0 {
                            return Err(io::Error::new(
                                ErrorKind::InvalidData,
                                "unexpected continuation",
                            ));
                        }
                        message.extend_from_slice(&payload);
                    } else {
                        if !message.is_empty() {
                            return Err(io::Error::new(
                                ErrorKind::InvalidData,
                                "interleaved frames",
                            ));
                        }
                        message_opcode = opcode;
                        message.extend_from_slice(&payload);
                    }
                    if !fin {
                        continue;
                    }
                    let delivered = std::mem::take(&mut message);
                    let opcode = std::mem::replace(&mut message_opcode, 0);
                    let response = match opcode {
                        0x1 => connection.on_message(WebSocketMessage::Text(delivered)),
                        0x2 => connection.on_message(WebSocketMessage::Binary(delivered)),
                        _ => {
                            return Err(io::Error::new(
                                ErrorKind::InvalidData,
                                "invalid data opcode",
                            ))
                        }
                    };
                    if write_frames(&sink, response)? {
                        break;
                    }
                }
            }
        }
    }
    let mut outgoing = connection.on_close();
    if !sink.is_closed()
        && !outgoing
            .iter()
            .any(|frame| matches!(frame, WebSocketFrame::Close { .. }))
    {
        outgoing.push(WebSocketFrame::Close {
            code: 1000,
            reason: String::new(),
        });
    }
    write_frames(&sink, outgoing)?;
    let _ = stream.shutdown(std::net::Shutdown::Both);
    Ok(())
}

#[derive(Debug)]
enum ParsedWebSocketFrame {
    Data {
        fin: bool,
        opcode: u8,
        payload: Vec<u8>,
    },
    Ping(Vec<u8>),
    Pong,
    Close {
        code: u16,
        reason: String,
    },
}

fn take_websocket_frame(input: &[u8]) -> io::Result<Option<(ParsedWebSocketFrame, usize)>> {
    if input.len() < 2 {
        return Ok(None);
    }
    let first = input[0];
    let second = input[1];
    if first & 0x70 != 0 || second & 0x80 == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid or unmasked client frame",
        ));
    }
    let fin = first & 0x80 != 0;
    let opcode = first & 0x0f;
    let mut length = (second & 0x7f) as usize;
    let mut offset = 2;
    if length == 126 {
        if input.len() < offset + 2 {
            return Ok(None);
        }
        length = u16::from_be_bytes([input[offset], input[offset + 1]]) as usize;
        offset += 2;
    } else if length == 127 {
        if input.len() < offset + 8 {
            return Ok(None);
        }
        let raw = <[u8; 8]>::try_from(&input[offset..offset + 8])
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "invalid frame length"))?;
        length = u64::from_be_bytes(raw) as usize;
        offset += 8;
    }
    if length > MAX_WS_PAYLOAD || (opcode >= 0x8 && length > 125) {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "websocket frame too large",
        ));
    }
    if input.len() < offset + 4 + length {
        return Ok(None);
    }
    let mask = [
        input[offset],
        input[offset + 1],
        input[offset + 2],
        input[offset + 3],
    ];
    let mut payload = input[offset + 4..offset + 4 + length].to_vec();
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[index % 4];
    }
    let consumed = offset + 4 + length;
    let parsed = match opcode {
        0x0..=0x2 => ParsedWebSocketFrame::Data {
            fin,
            opcode,
            payload,
        },
        0x8 => {
            let code = if payload.len() >= 2 {
                u16::from_be_bytes([payload[0], payload[1]])
            } else {
                1000
            };
            let reason = if payload.len() > 2 {
                String::from_utf8_lossy(&payload[2..]).into_owned()
            } else {
                String::new()
            };
            ParsedWebSocketFrame::Close { code, reason }
        }
        0x9 => ParsedWebSocketFrame::Ping(payload),
        0xa => {
            let _ = payload;
            ParsedWebSocketFrame::Pong
        }
        _ => {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid websocket opcode",
            ))
        }
    };
    Ok(Some((parsed, consumed)))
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
    fn negotiates_accept_encoding_quality_and_preference() {
        assert_eq!(negotiate_compression_str("gzip"), "gzip");
        assert_eq!(negotiate_compression_str("br"), "br");
        assert_eq!(negotiate_compression_str("BR, GZip"), "br");
        assert_eq!(negotiate_compression_str("gzip;q=1, br;q=0.1"), "gzip");
        assert_eq!(negotiate_compression_str("gzip;q=0.4, br;q=0.8"), "br");
        assert_eq!(negotiate_compression_str("gzip;q=0.5, br;q=0.5"), "br");
        assert_eq!(negotiate_compression_str("gzip, br;q=0.5"), "gzip");
    }

    #[test]
    fn rejects_zero_quality_and_unknown_encodings() {
        assert_eq!(negotiate_compression("gzip;q=0"), None);
        assert_eq!(negotiate_compression("BR;Q=0, gzip;q=0"), None);
        assert_eq!(negotiate_compression_str("br;q=0, gzip;q=0.5"), "gzip");
        assert_eq!(negotiate_compression_str("deflate, identity"), "");
        assert_eq!(negotiate_compression_str("identity"), "");
        assert_eq!(negotiate_compression_str("deflate, br;q=0, gzip"), "gzip");
    }

    #[test]
    fn wildcard_and_invalid_quality_fall_back() {
        assert_eq!(negotiate_compression_str("*"), "gzip");
        assert_eq!(negotiate_compression_str("*;q=0"), "");
        assert_eq!(negotiate_compression_str("br;q=0, *"), "gzip");
        assert_eq!(negotiate_compression_str("gzip;q=0, *"), "");
        assert_eq!(negotiate_compression_str("gzip;q=oops"), "gzip");
        assert_eq!(negotiate_compression_str("gzip;q=2, br;q=0.5"), "gzip");
        assert_eq!(
            parse_accept_encoding("gzip; q=0.5, br, deflate"),
            vec![
                AcceptedEncoding {
                    name: "gzip",
                    quality: 0.5,
                },
                AcceptedEncoding {
                    name: "br",
                    quality: 1.0,
                },
            ]
        );
    }

    #[test]
    fn websocket_upgrade_request_skips_compression() {
        let mut request = Request::new("GET", "/api/system/confirm/connect");
        request
            .headers
            .push(("accept-encoding".into(), "gzip".into()));
        assert_eq!(negotiate_request_compression_str(&request), "gzip");
        request.headers.push(("upgrade".into(), "WebSocket".into()));
        assert_eq!(negotiate_request_compression(&request), None);
        assert_eq!(negotiate_request_compression_str(&request), "");
    }

    #[test]
    fn compression_decision_respects_threshold_and_vary() {
        let base = CompressionInput {
            status: 200,
            method: "GET",
            content_type: "application/json; charset=utf-8",
            content_length: Some(HTTP_COMPRESS_MIN_SIZE),
            has_content_encoding: false,
            has_content_range: false,
        };
        assert_eq!(
            decide_compression(base),
            CompressionDecision {
                compress: true,
                vary_accept_encoding: true,
                strip_content_length: true,
                make_etag_weak: true,
            }
        );
        assert!(
            !decide_compression(CompressionInput {
                content_length: Some(HTTP_COMPRESS_MIN_SIZE - 1),
                ..base
            })
            .compress
        );
        assert!(
            decide_compression(CompressionInput {
                content_length: None,
                ..base
            })
            .compress
        );
        assert!(
            !decide_compression(CompressionInput {
                content_type: "text/event-stream",
                ..base
            })
            .compress
        );
        assert!(
            !decide_compression(CompressionInput {
                status: 204,
                ..base
            })
            .compress
        );
        assert!(
            !decide_compression(CompressionInput {
                method: "HEAD",
                ..base
            })
            .compress
        );
        assert!(
            !decide_compression(CompressionInput {
                has_content_encoding: true,
                ..base
            })
            .compress
        );
        assert!(
            !decide_compression(CompressionInput {
                has_content_range: true,
                ..base
            })
            .compress
        );
        assert!(is_compressible_content_type("TEXT/HTML"));
        assert!(!is_compressible_content_type("image/png"));
    }

    #[test]
    fn parses_response_with_and_without_length() {
        let with_length =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        let parsed = parse_response(with_length).unwrap();
        assert_eq!(parsed.status, 200);
        assert!(parsed.headers.iter().any(|(name, value)| name
            .eq_ignore_ascii_case("content-type")
            && value == "text/plain"));
        assert_eq!(parsed.body, b"hello");

        let until_eof = b"HTTP/1.1 201 Created\r\nX-Test: yes\r\n\r\nall bytes";
        let parsed = parse_response(until_eof).unwrap();
        assert_eq!(parsed.status, 201);
        assert_eq!(parsed.body, b"all bytes");
    }

    #[test]
    fn decodes_chunked_response() {
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Keep: yes\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
        let parsed = parse_response(chunked).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"hello world");
        assert!(!parsed
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding")));
        assert!(parsed
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("x-keep") && value == "yes"));
    }

    #[test]
    fn encodes_gateway_status_lines() {
        let bad = String::from_utf8(encode_response(&Response::text(502, "bad"), "GET")).unwrap();
        assert!(bad.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));
        let timeout =
            String::from_utf8(encode_response(&Response::text(504, "slow"), "GET")).unwrap();
        assert!(timeout.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"));
        let closed =
            String::from_utf8(encode_response(&Response::text(499, "gone"), "GET")).unwrap();
        assert!(closed.starts_with("HTTP/1.1 499 Client Closed Request\r\n"));
    }

    #[test]
    fn bind_addr_serves_requests() {
        let runtime = Runtime::new();
        let server = Server::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(|request: &Request| Response::text(200, request.path.clone())),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let running = Arc::clone(&runtime);
        let thread = thread::spawn(move || server.run(&running).unwrap());

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"GET /bound HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut got = String::new();
        client.read_to_string(&mut got).unwrap();
        runtime.cancel();
        thread.join().unwrap();

        assert!(got.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(got.ends_with("/bound"));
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

    #[test]
    fn websocket_upgrade_recognizes_handshake() {
        let mut request = Request::new("GET", "/api/system/confirm/connect");
        request.headers = vec![
            ("host".into(), "example".into()),
            ("upgrade".into(), "WebSocket".into()),
            ("connection".into(), "keep-alive, Upgrade".into()),
            (
                "sec-websocket-key".into(),
                "dGhlIHNhbXBsZSBub25jZQ==".into(),
            ),
            ("sec-websocket-version".into(), "13".into()),
        ];
        assert!(is_websocket_upgrade(&request));
        request
            .headers
            .retain(|(name, _)| name != "sec-websocket-version");
        assert!(!is_websocket_upgrade(&request));
    }

    #[test]
    fn websocket_upgrade_writes_accept_and_frames() {
        let body = br#"{"status":"none"}"#;
        let bytes = encode_websocket_upgrade(body, "dGhlIHNhbXBsZSBub25jZQ==");
        let head = String::from_utf8_lossy(&bytes);
        assert!(head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(head.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
        let start = head.find("\r\n\r\n").unwrap() + 4;
        assert_eq!(&bytes[start..start + 2], &[0x81, body.len() as u8]);
        assert_eq!(&bytes[start + 2..start + 2 + body.len()], body);
        assert_eq!(&bytes[start + 2 + body.len()..], &[0x88, 0x00]);
    }

    #[test]
    fn server_writes_single_websocket_reply() {
        let runtime = Runtime::new();
        let settings = Settings {
            listen: "127.0.0.1:0".into(),
            ..Settings::default()
        };
        let server = Server::bind(
            settings,
            Arc::new(|request: &Request| {
                assert!(is_websocket_upgrade(request));
                websocket_response(r#"{"status":"confirmed"}"#)
            }),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let running = Arc::clone(&runtime);
        let thread = thread::spawn(move || server.run(&running).unwrap());

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(
                b"GET /api/system/confirm/connect HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).unwrap();
        runtime.cancel();
        thread.join().unwrap();

        let text = String::from_utf8_lossy(&got);
        assert!(text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(text.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
        assert!(got.ends_with(b"\x88\x00"));
    }

    fn masked_frame(payload: &[u8]) -> Vec<u8> {
        masked_frame_op(payload, 0x1)
    }

    fn masked_frame_op(payload: &[u8], opcode: u8) -> Vec<u8> {
        let mut out = vec![0x80 | opcode];
        if payload.len() < 126 {
            out.push(0x80 | payload.len() as u8);
        } else {
            out.push(0x80 | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        for (index, byte) in payload.iter().enumerate() {
            out.push(byte ^ [0x12, 0x34, 0x56, 0x78][index % 4]);
        }
        out
    }

    #[test]
    fn decodes_masked_client_frames() {
        let raw = masked_frame(b"hello");
        let (frame, consumed) = take_websocket_frame(&raw)
            .expect("frame")
            .expect("complete");
        assert_eq!(consumed, raw.len());
        match frame {
            ParsedWebSocketFrame::Data {
                opcode, payload, ..
            } => {
                assert_eq!(opcode, 0x1);
                assert_eq!(payload, b"hello");
            }
            _ => panic!("expected data frame"),
        }
    }

    struct EchoConnection;

    impl WebSocketConnection for EchoConnection {
        fn start(&self, _sink: Arc<dyn WebSocketSink>) -> Vec<WebSocketFrame> {
            vec![WebSocketFrame::Text(b"hello".to_vec())]
        }

        fn on_message(&self, message: WebSocketMessage) -> Vec<WebSocketFrame> {
            let WebSocketMessage::Text(payload) = message else {
                return Vec::new();
            };
            vec![WebSocketFrame::Text(payload)]
        }

        fn on_close(&self) -> Vec<WebSocketFrame> {
            vec![WebSocketFrame::Text(b"bye".to_vec())]
        }
    }

    struct EchoHandler;

    impl Handler for EchoHandler {
        fn handle(&self, _request: &Request) -> Response {
            Response::text(200, "")
        }

        fn websocket(&self, _request: &Request) -> Option<Arc<dyn WebSocketConnection>> {
            Some(Arc::new(EchoConnection))
        }
    }

    #[test]
    fn server_streams_websocket_frames_until_close() {
        let runtime = Runtime::new();
        let settings = Settings {
            listen: "127.0.0.1:0".into(),
            ..Settings::default()
        };
        let server = Server::bind(settings, Arc::new(EchoHandler)).unwrap();
        let addr = server.local_addr().unwrap();
        let running = Arc::clone(&runtime);
        let thread = thread::spawn(move || server.run(&running).unwrap());

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(
                b"GET /api/terminal HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .unwrap();
        client.write_all(&masked_frame(b"ping")).unwrap();
        client
            .write_all(&masked_frame_op(&[0x03, 0xe8], 0x8))
            .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut got = Vec::new();
        match client.read_to_end(&mut got) {
            Ok(_) => {}
            Err(error)
                if error.kind() == ErrorKind::WouldBlock || error.kind() == ErrorKind::TimedOut =>
            {
                panic!("websocket did not close: {error}");
            }
            Err(error) => panic!("read failed: {error}"),
        }
        runtime.cancel();
        thread.join().unwrap();

        let head = String::from_utf8_lossy(&got);
        assert!(head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(got.windows(7).any(|window| window == b"\x81\x05hello"));
        assert!(got.windows(6).any(|window| window == b"\x81\x04ping"));
        assert!(got.windows(5).any(|window| window == b"\x81\x03bye"));
        assert!(got.windows(4).any(|window| window == b"\x88\x02\x03\xe8"));
    }

    #[test]
    fn server_keeps_alive_when_handler_requests_it() {
        let runtime = Runtime::new();
        let server = Server::bind_addr(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(|request: &Request| {
                let mut response = Response::text(200, request.path.clone());
                response
                    .headers
                    .push(("connection".into(), "keep-alive".into()));
                response
            }),
        )
        .unwrap();
        let addr = server.local_addr().unwrap();
        let running = Arc::clone(&runtime);
        let thread = thread::spawn(move || server.run(&running).unwrap());

        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .write_all(
                b"GET /a HTTP/1.1\r\nHost: localhost\r\n\r\nGET /b HTTP/1.1\r\nHost: localhost\r\n\r\n",
            )
            .unwrap();
        let mut raw = Vec::new();
        let mut chunk = [0u8; 256];
        loop {
            let text = String::from_utf8_lossy(&raw);
            if text.matches("HTTP/1.1 200 OK").count() >= 2 && text.contains("\r\n\r\n/b") {
                break;
            }
            let size = client.read(&mut chunk).unwrap();
            assert!(size > 0, "connection closed before second response");
            raw.extend_from_slice(&chunk[..size]);
        }
        runtime.cancel();
        thread.join().unwrap();

        let text = String::from_utf8_lossy(&raw);
        assert_eq!(text.matches("HTTP/1.1 200 OK").count(), 2);
        assert!(text.contains("\r\n\r\n/b"));
    }
}
