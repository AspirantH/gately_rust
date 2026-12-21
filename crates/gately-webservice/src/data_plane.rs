//! 明文 HTTP/1.1 反向代理数据面：真实监听、上游连接、请求规划与响应回写。
//!
//! 对应 Go `internal/modules/webservice` 的 `listener.go` / `proxyAttempt`。
//! 当前覆盖 `http` 上游、chunked / SSE 流式响应、keep-alive、可信代理链、
//! location/user route 池、响应头变量与错误页拦截；TLS 终止、h2c、HTTP3 与
//! WebSocket/101 因禁止新增第三方依赖仍为后续增量。

use crate::adminaddr::hold_web_listen;
use crate::config::{Listener, Location, Settings, Site};
use crate::hop::{strip_admin_cookies, AdminDest, HopContext};
use crate::proxy::{plan_proxy, ProxyInput, ProxyPlan};
use crate::runtime::{
    apply_header_lines, apply_response_policy, ip_limit_key, match_location, match_user_route,
    now_minute, now_ns, pool_key, resolve_client, select_site, ClientInfo, ConnMeta,
    ConnectionHandle, ListenerActions, TrafficStats, UpstreamPool,
};
use crate::visitors_store::Hit;
use crate::AdminListenGuard;
use gately_http::{self, Handler as HttpHandler, LOCAL_ADDR_HEADER, REMOTE_ADDR_HEADER};
use gately_module::{Request, Response, Runtime};
use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// 一个请求最多尝试的后端数（含第一次），与 Go `maxProxyAttempts` 一致。
pub const MAX_PROXY_ATTEMPTS: usize = 3;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

/// 数据面错误分类；只有拨号失败会换后端，读/写超时单独映射到 504。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyError {
    Dial,
    Io,
    Timeout,
    Protocol,
}

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Dial => "dial",
            Self::Io => "io",
            Self::Timeout => "timeout",
            Self::Protocol => "protocol",
        };
        f.write_str(name)
    }
}

/// 与 Go `ErrorHandler` 的状态码映射：超时 504，其余 502。
pub fn status_for(error: &ProxyError) -> u16 {
    match error {
        ProxyError::Timeout => 504,
        _ => 502,
    }
}

/// 从上游收到的响应，字段形状与 `gately_http::ParsedResponse` 对齐但保持数据面独立。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn timeout_error() -> ProxyError {
    ProxyError::Timeout
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock)
}

fn resolve_authority(authority: &str, scheme: &str) -> Result<SocketAddr, ProxyError> {
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        "443"
    } else {
        "80"
    };
    let target = if authority.starts_with('[') {
        if authority.contains("]:") {
            authority.to_owned()
        } else {
            format!("{authority}:{default_port}")
        }
    } else if authority.rsplit_once(':').is_some() {
        authority.to_owned()
    } else {
        format!("{authority}:{default_port}")
    };
    target
        .to_socket_addrs()
        .map_err(|_| ProxyError::Dial)?
        .next()
        .ok_or(ProxyError::Dial)
}

/// 建立上游连接并写完整请求；拨号失败与请求写出失败分开分类，保证重试语义。
fn connect_upstream(
    plan: &ProxyPlan,
    method: &str,
    body: &[u8],
    connect_timeout: Duration,
    response_timeout: Duration,
) -> Result<TcpStream, ProxyError> {
    if !plan.scheme.eq_ignore_ascii_case("http") {
        // TODO(后续增量): TLS 终止；在此之前不能把 https 上游当明文连接。
        return Err(ProxyError::Protocol);
    }
    let address = resolve_authority(&plan.authority, &plan.scheme)?;
    // Go 的 dialFailed 把连接被拒绝、不可达与建连超时都算拨号失败：此时请求一个字节都没发出。
    let mut stream =
        TcpStream::connect_timeout(&address, connect_timeout).map_err(|_| ProxyError::Dial)?;
    stream
        .set_read_timeout(Some(response_timeout))
        .map_err(|_| ProxyError::Io)?;
    stream
        .set_write_timeout(Some(response_timeout))
        .map_err(|_| ProxyError::Io)?;

    let target = if plan.query.is_empty() {
        plan.path.clone()
    } else {
        format!("{}?{}", plan.path, plan.query)
    };
    let mut request = format!("{method} {target} HTTP/1.1\r\n").into_bytes();
    request.extend_from_slice(format!("Host: {}\r\n", plan.host).as_bytes());
    for (name, value) in &plan.headers {
        // 同名头保留规划器写入的那一份，避免 Host/长度/连接策略出现歧义。
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        // 拒绝头名/值中的 CR/LF，避免把访客数据拼成额外请求行或请求头。
        if name.is_empty() || name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
            return Err(ProxyError::Protocol);
        }
        request.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    request.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    request.extend_from_slice(b"Connection: close\r\n\r\n");
    request.extend_from_slice(body);
    stream.write_all(&request).map_err(|error| {
        if is_timeout(&error) {
            timeout_error()
        } else {
            ProxyError::Io
        }
    })?;
    Ok(stream)
}

/// 读到响应头结束位置，返回已读字节与头部结束下标。
fn read_response_head(stream: &mut TcpStream) -> Result<(Vec<u8>, usize), ProxyError> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(end) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
            return Ok((raw, end));
        }
        match stream.read(&mut chunk) {
            Ok(0) => return Err(ProxyError::Protocol),
            Ok(size) => raw.extend_from_slice(&chunk[..size]),
            Err(error) if is_timeout(&error) => return Err(timeout_error()),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(ProxyError::Io),
        }
    }
}

/// 把一次请求计划发往上游并读到完整响应；chunked 响应在 `parse_response` 中解码。
#[cfg(test)]
pub fn forward(
    plan: &ProxyPlan,
    method: &str,
    body: &[u8],
    connect_timeout: Duration,
    response_timeout: Duration,
) -> Result<UpstreamResponse, ProxyError> {
    forward_with_sink(
        plan,
        method,
        body,
        connect_timeout,
        response_timeout,
        None,
        None,
    )
}

fn forward_with_sink(
    plan: &ProxyPlan,
    method: &str,
    body: &[u8],
    connect_timeout: Duration,
    response_timeout: Duration,
    sink: Option<UpstreamSink<'_>>,
    handle: Option<ConnectionHandle>,
) -> Result<UpstreamResponse, ProxyError> {
    let mut stream = connect_upstream(plan, method, body, connect_timeout, response_timeout)?;
    if let Some(handle) = &handle {
        handle.register(&stream);
    }
    if let Some(sink) = &sink {
        sink.up(body.len());
    }
    let (mut raw, _) = read_response_head(&mut stream)?;
    let mut chunk = [0u8; 8192];
    loop {
        if handle.as_ref().is_some_and(ConnectionHandle::is_killed) {
            return Err(ProxyError::Io);
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(size) => raw.extend_from_slice(&chunk[..size]),
            Err(error) if is_timeout(&error) => return Err(timeout_error()),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(ProxyError::Io),
        }
    }
    let parsed = gately_http::parse_response(&raw).map_err(|_| ProxyError::Protocol)?;
    if let Some(sink) = sink {
        // 与 Go `upstreamBody.Read` 同口径：统计解码后的响应正文，不含 chunk 帧与 CRLF。
        sink.down(parsed.body.len());
    }
    Ok(UpstreamResponse {
        status: parsed.status,
        headers: parsed.headers,
        body: parsed.body,
    })
}

fn pick_untried(
    pool: &UpstreamPool,
    key: &str,
    active: Option<&RequestActive>,
    client_ip: Option<IpAddr>,
    now: i64,
    tried: &[usize],
) -> Option<usize> {
    if pool
        .candidates(now)
        .iter()
        .all(|index| tried.contains(index))
    {
        return None;
    }
    // `pick` 按策略选择并累加并发数；撞到已尝试后端时释放并继续，上限避免策略反复选中同一项。
    let limit = pool.len().saturating_mul(4).max(8);
    for _ in 0..limit {
        let index = pool.pick(client_ip, now)?;
        if !tried.contains(&index) {
            pool.note_use(index, client_ip, now / 1_000_000_000);
            if let Some(active) = active {
                active.set_upstream(key, index);
            }
            return Some(index);
        }
        pool.release(index);
    }
    None
}

/// 与 Go `siteHandler` 的后端池展开顺序一致，供活动请求定位后端节点编号。
fn upstream_pool_keys(listener_key: &str, site: &Site, is_default: bool) -> Vec<String> {
    let key = if is_default { "default" } else { &site.key };
    let mut keys = vec![pool_key(listener_key, key, None, None)];
    for location in &site.locations {
        if !location.targets.is_empty() {
            keys.push(pool_key(listener_key, key, None, Some(&location.prefix)));
        }
    }
    for (index, route) in site.user_routes.iter().enumerate() {
        if !route.targets.is_empty() {
            keys.push(pool_key(listener_key, key, Some(index), None));
        }
    }
    keys
}

#[derive(Clone)]
pub(crate) struct RequestActive {
    stats: Arc<TrafficStats>,
    id: u64,
    handle: Option<ConnectionHandle>,
    node_base: String,
    pool_keys: Vec<String>,
}

impl RequestActive {
    fn set_upstream(&self, key: &str, index: usize) {
        let offset = self
            .pool_keys
            .iter()
            .position(|item| item == key)
            .unwrap_or(0);
        self.stats
            .set_active_upstream(self.id, format!("u:{}/{}", self.node_base, offset + index));
    }
}

#[derive(Clone, Copy)]
struct UpstreamSink<'a> {
    pool: &'a UpstreamPool,
    index: usize,
}

impl UpstreamSink<'_> {
    fn down(&self, bytes: usize) {
        self.pool
            .record_down(self.index, now_ns() / 1_000_000_000, bytes as u64);
    }

    fn up(&self, bytes: usize) {
        self.pool
            .record_up(self.index, now_ns() / 1_000_000_000, bytes as u64);
    }
}

/// 访客响应写出打点，对应 Go `statusRecorder.Write` 的秒级下行速率。
#[derive(Clone, Copy)]
struct SiteSink<'a> {
    stats: Option<&'a TrafficStats>,
    conn: Option<(&'a TrafficStats, u64)>,
}

impl SiteSink<'_> {
    fn down(&self, bytes: usize) {
        if let Some(stats) = self.stats {
            stats.note_down(now_ns() / 1_000_000_000, bytes as u64);
        }
        if let Some((stats, id)) = self.conn {
            stats.note_conn_down(id, bytes as u64);
        }
    }
}

/// 一次请求的规划输入；重试时从同一份原始请求重新调用 `plan_proxy`，不叠加 location 前缀。
pub struct ProxyAttempt<'a> {
    pub site: &'a Site,
    pub location: Option<&'a Location>,
    pub request: &'a Request,
    pub visitor_host: &'a str,
    pub visitor_addr: &'a str,
    pub visitor_port: u16,
    pub https: bool,
    pub hop: Option<(AdminDest, &'a HopContext)>,
    pub pool: &'a UpstreamPool,
    pub(crate) pool_key: String,
    pub(crate) active: Option<RequestActive>,
    pub connect_timeout: Duration,
    pub response_timeout: Duration,
}

/// 重试结束后的成功结果，携带实际使用的后端序号供统计使用。
#[derive(Debug)]
pub struct AttemptOutcome {
    pub response: UpstreamResponse,
    pub index: usize,
}

impl ProxyAttempt<'_> {
    /// 与 Go `proxyAttempt` 对齐：最多 3 次，只在拨号失败且尚未发出请求体时换后端。
    /// 每次 `pick` 都配对 `release`；只有收到响应才 `record_success`，只有拨号失败才 `record_failure`。
    pub fn run(&self, client_ip: Option<IpAddr>) -> Result<AttemptOutcome, ProxyError> {
        let mut tried = Vec::new();
        let mut last_error = ProxyError::Dial;
        while tried.len() < MAX_PROXY_ATTEMPTS {
            let now = now_ns();
            let Some(index) = pick_untried(
                self.pool,
                &self.pool_key,
                self.active.as_ref(),
                client_ip,
                now,
                &tried,
            ) else {
                break;
            };
            tried.push(index);
            let plan = self
                .pool
                .spec(index)
                .ok_or(ProxyError::Protocol)
                .and_then(|spec| {
                    plan_proxy(&ProxyInput {
                        site: self.site,
                        upstream: spec,
                        location: self.location,
                        request: self.request,
                        visitor_host: self.visitor_host,
                        visitor_addr: self.visitor_addr,
                        visitor_port: self.visitor_port,
                        https: self.https,
                        hop: self.hop,
                    })
                    .map_err(|_| ProxyError::Protocol)
                });
            if plan.is_err() {
                self.pool.release(index);
            }
            let plan = plan?;
            let sink = UpstreamSink {
                pool: self.pool,
                index,
            };
            let handle = self
                .active
                .as_ref()
                .and_then(|active| active.handle.clone());
            let result = forward_with_sink(
                &plan,
                &self.request.method,
                &self.request.body,
                self.connect_timeout,
                self.response_timeout,
                Some(sink),
                handle,
            );
            self.pool.release(index);
            match result {
                Ok(response) => {
                    self.pool.record_success(index, false);
                    return Ok(AttemptOutcome { response, index });
                }
                Err(ProxyError::Dial) => {
                    self.pool.record_failure(index, now, false);
                    last_error = ProxyError::Dial;
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_error)
    }
}

/// 流式请求已建立的上游连接与实际使用的后端序号。
pub struct StreamAttempt {
    pub stream: TcpStream,
    pub index: usize,
}

impl ProxyAttempt<'_> {
    /// 与 `run` 共用重试边界，但只建立连接，不读取响应正文。
    pub fn connect(&self, client_ip: Option<IpAddr>) -> Result<StreamAttempt, ProxyError> {
        let mut tried = Vec::new();
        let mut last_error = ProxyError::Dial;
        while tried.len() < MAX_PROXY_ATTEMPTS {
            let now = now_ns();
            let Some(index) = pick_untried(
                self.pool,
                &self.pool_key,
                self.active.as_ref(),
                client_ip,
                now,
                &tried,
            ) else {
                break;
            };
            tried.push(index);
            let plan = self
                .pool
                .spec(index)
                .ok_or(ProxyError::Protocol)
                .and_then(|spec| {
                    plan_proxy(&ProxyInput {
                        site: self.site,
                        upstream: spec,
                        location: self.location,
                        request: self.request,
                        visitor_host: self.visitor_host,
                        visitor_addr: self.visitor_addr,
                        visitor_port: self.visitor_port,
                        https: self.https,
                        hop: self.hop,
                    })
                    .map_err(|_| ProxyError::Protocol)
                });
            if plan.is_err() {
                self.pool.release(index);
            }
            let plan = plan?;
            match connect_upstream(
                &plan,
                &self.request.method,
                &self.request.body,
                self.connect_timeout,
                self.response_timeout,
            ) {
                Ok(stream) => {
                    if let Some(handle) = self
                        .active
                        .as_ref()
                        .and_then(|active| active.handle.clone())
                    {
                        handle.register(&stream);
                    }
                    UpstreamSink {
                        pool: self.pool,
                        index,
                    }
                    .up(self.request.body.len());
                    self.pool.release(index);
                    self.pool.record_success(index, false);
                    return Ok(StreamAttempt { stream, index });
                }
                Err(ProxyError::Dial) => {
                    self.pool.release(index);
                    self.pool.record_failure(index, now, false);
                    last_error = ProxyError::Dial;
                }
                Err(error) => {
                    self.pool.release(index);
                    return Err(error);
                }
            }
        }
        Err(last_error)
    }
}

fn socket_addr_port(value: &str) -> Option<SocketAddr> {
    value.trim().parse::<SocketAddr>().ok()
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: String) {
    headers.retain(|(key, _)| !key.eq_ignore_ascii_case(name));
    headers.push((name.to_owned(), value));
}

/// 转发前去掉 hop-by-hop 与正文边界头，避免把上游的连接策略泄漏给访客。
fn filtered_response_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| {
            !matches!(
                name.to_ascii_lowercase().as_str(),
                "connection"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "content-length"
            )
        })
        .cloned()
        .collect()
}

fn is_event_stream(headers: &[(String, String)]) -> bool {
    headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-type")
            && value
                .trim_start()
                .to_ascii_lowercase()
                .starts_with("text/event-stream")
    })
}

/// 只统计正文写出：响应头由调用方直接写流，不进入站点下行速率。
struct CountingWriter<'a> {
    stream: TcpStream,
    bytes: u64,
    site: SiteSink<'a>,
}

impl<'a> CountingWriter<'a> {
    fn new(stream: &TcpStream, site: SiteSink<'a>) -> io::Result<Self> {
        Ok(Self {
            stream: stream.try_clone()?,
            bytes: 0,
            site,
        })
    }
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let size = self.stream.write(buffer)?;
        self.bytes += size as u64;
        self.site.down(size);
        Ok(size)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn read_more(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut chunk = [0u8; 8192];
    let size = stream.read(&mut chunk)?;
    if size == 0 {
        return Err(io::Error::new(
            ErrorKind::UnexpectedEof,
            "stream ended early",
        ));
    }
    Ok(chunk[..size].to_vec())
}

fn pump_to_eof(
    stream: &mut TcpStream,
    writer: &mut dyn Write,
    initial: &[u8],
    upstream: Option<UpstreamSink<'_>>,
) -> io::Result<()> {
    if let Some(upstream) = upstream {
        upstream.down(initial.len());
    }
    writer.write_all(initial)?;
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(()),
            Ok(size) => {
                if let Some(upstream) = upstream {
                    upstream.down(size);
                }
                writer.write_all(&chunk[..size])?;
            }
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn pump_length(
    stream: &mut TcpStream,
    writer: &mut dyn Write,
    initial: &[u8],
    length: usize,
    upstream: Option<UpstreamSink<'_>>,
) -> io::Result<()> {
    let take = initial.len().min(length);
    if let Some(upstream) = upstream {
        upstream.down(take);
    }
    writer.write_all(&initial[..take])?;
    let mut remaining = length - take;
    let mut chunk = [0u8; 8192];
    while remaining > 0 {
        let size = stream.read(&mut chunk)?;
        if size == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "short response body",
            ));
        }
        let take = size.min(remaining);
        if let Some(upstream) = upstream {
            upstream.down(take);
        }
        writer.write_all(&chunk[..take])?;
        remaining -= take;
    }
    Ok(())
}

fn pump_chunked(
    stream: &mut TcpStream,
    writer: &mut dyn Write,
    initial: &[u8],
    upstream: Option<UpstreamSink<'_>>,
) -> io::Result<()> {
    let invalid = |message: &str| io::Error::new(ErrorKind::InvalidData, message);
    let mut buffer = initial.to_vec();
    loop {
        let line_end = loop {
            if let Some(offset) = buffer.windows(2).position(|part| part == b"\r\n") {
                break offset;
            }
            buffer.extend_from_slice(&read_more(stream)?);
        };
        let line =
            std::str::from_utf8(&buffer[..line_end]).map_err(|_| invalid("bad chunk size"))?;
        let size_text = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| invalid("bad chunk size"))?;
        buffer.drain(..line_end + 2);
        if size == 0 {
            return Ok(());
        }
        let needed = size
            .checked_add(2)
            .ok_or_else(|| invalid("chunk too large"))?;
        while buffer.len() < needed {
            buffer.extend_from_slice(&read_more(stream)?);
        }
        if &buffer[size..needed] != b"\r\n" {
            return Err(invalid("bad chunk terminator"));
        }
        // chunked 只把解码后的正文计入后端下行，帧头与 CRLF 不属于 Go 的 resp.Body。
        if let Some(upstream) = upstream {
            upstream.down(size);
        }
        writer.write_all(&buffer[..size])?;
        buffer.drain(..needed);
    }
}

fn write_stream_head(
    writer: &mut dyn Write,
    status: u16,
    headers: &[(String, String)],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        status,
        gately_http::reason_phrase(status)
    )
    .into_bytes();
    for (name, value) in headers {
        if name.is_empty() || name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "invalid response header",
            ));
        }
        head.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    head.extend_from_slice(b"connection: close\r\n\r\n");
    writer.write_all(&head)
}

fn proxy_error_response(
    error: ProxyError,
    site: &Site,
    request: &Request,
    host: &str,
    client_ip: &str,
) -> Response {
    let status = status_for(&error);
    let body = if status == 504 {
        "504 Gateway Timeout"
    } else {
        "502 Bad Gateway"
    };
    let mut response = Response::text(status, body);
    apply_response_policy(
        &mut response.headers,
        &mut response.body,
        status,
        site,
        &request.headers,
        host,
        &request.path,
        client_ip,
    );
    if !site.disable_keep_alives {
        set_header(&mut response.headers, "connection", "keep-alive".into());
    }
    response
}

struct ProxySnapshot {
    listener: Listener,
    settings: Settings,
    visitors: Arc<crate::visitors_store::VisitorStore>,
    pools: HashMap<String, Arc<UpstreamPool>>,
    traffic: HashMap<String, Arc<TrafficStats>>,
    site_traffic: HashMap<String, Arc<TrafficStats>>,
    actions: HashMap<String, Arc<ListenerActions>>,
}

/// `gately_http::Handler` 的代理实现。
///
/// 所有共享状态在处理开头短暂加锁克隆，随后释放锁再做 socket I/O；
/// 不持有 `State` 锁阻塞，避免管理 API 与数据面互相拖住。
pub(crate) struct ProxyHandler {
    state: Arc<Mutex<crate::State>>,
    listener_key: String,
}

impl ProxyHandler {
    pub(crate) fn new(state: Arc<Mutex<crate::State>>, listener_key: impl Into<String>) -> Self {
        Self {
            state,
            listener_key: listener_key.into(),
        }
    }

    fn snapshot(&self) -> Option<ProxySnapshot> {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let listener = state
            .cfg
            .listeners
            .iter()
            .find(|item| item.key == self.listener_key)?
            .clone();
        Some(ProxySnapshot {
            listener,
            settings: state.cfg.settings.clone(),
            visitors: Arc::clone(&state.visitors),
            pools: state.pools.clone(),
            traffic: state.traffic.clone(),
            site_traffic: state.site_traffic.clone(),
            actions: state.actions.clone(),
        })
    }

    /// 在请求结束时上报一次访客审计；路径不含查询串，未匹配站点由调用方标记。
    #[allow(clippy::too_many_arguments)]
    fn record_visit(
        &self,
        snapshot: &ProxySnapshot,
        request: &Request,
        client: &ClientInfo,
        host: &str,
        site: Option<&Site>,
        unmatched: bool,
        status: u16,
        bytes: u64,
        deny: &str,
    ) {
        let matched = site.filter(|_| !unmatched);
        let path = request.path.split('?').next().unwrap_or("");
        snapshot.visitors.record(Hit {
            addr: client.addr,
            listener: self.listener_key.clone(),
            site: matched.map(|item| item.key.clone()).unwrap_or_default(),
            site_name: matched.map(|item| item.label()).unwrap_or_default(),
            unmatched,
            host: crate::runtime::normalize_host(host),
            method: request.method.clone(),
            path: path.to_owned(),
            status: i64::from(status),
            deny: deny.to_owned(),
            bytes: i64::try_from(bytes).unwrap_or(i64::MAX),
            ua: request.header("user-agent").unwrap_or("").to_owned(),
            ..Hit::default()
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn proxy_attempt<'a>(
        &self,
        site: &'a Site,
        location: Option<&'a Location>,
        pool: &'a UpstreamPool,
        key: String,
        active: Option<RequestActive>,
        request: &'a Request,
        host: &'a str,
        visitor_addr: &'a str,
        client: &'a ClientInfo,
        hop_context: &'a HopContext,
        dest: AdminDest,
        connect_timeout: Duration,
        response_timeout: Duration,
    ) -> ProxyAttempt<'a> {
        ProxyAttempt {
            site,
            location,
            request,
            visitor_host: host,
            visitor_addr,
            visitor_port: client.port,
            https: client.https,
            hop: Some((dest, hop_context)),
            pool,
            pool_key: key,
            active,
            connect_timeout,
            response_timeout,
        }
    }

    /// 站点自带的 robots.txt / favicon.ico 直接响应，对应 Go `siteHandler.serveSiteFile`。
    ///
    /// 位于选中站点之后、任何上游规划/认证之前：这些请求不带登录凭据，因此不要求认证。
    /// Rust 数据面没有独立的 WAF/认证中间件，选中站点即为等价注入点。
    fn serve_site_file(
        &self,
        snapshot: &ProxySnapshot,
        request: &Request,
        client: &ClientInfo,
        host: &str,
        site: &Site,
        unmatched: bool,
    ) -> Option<Response> {
        let (robots, favicon) = crate::sitefiles::compile_site_files(site);
        let path = request.path.split('?').next().unwrap_or("");
        let response = crate::sitefiles::site_file_response(
            robots.as_ref(),
            favicon.as_ref(),
            &request.method,
            path,
            request.header("if-none-match"),
        )?;
        self.record_visit(
            snapshot,
            request,
            client,
            host,
            Some(site),
            unmatched,
            response.status,
            response.body.len() as u64,
            "",
        );
        Some(response)
    }
}

impl HttpHandler for ProxyHandler {
    fn handle(&self, request: &Request) -> Response {
        let Some(snapshot) = self.snapshot() else {
            return Response::not_found();
        };
        let started = Instant::now();
        let start_sec = now_ns() / 1_000_000_000;
        let host = request.header("host").unwrap_or("");
        let peer = socket_addr_port(request.header(REMOTE_ADDR_HEADER).unwrap_or(""))
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        let listen = request.header(LOCAL_ADDR_HEADER).unwrap_or("").to_owned();
        let client = resolve_client(peer, &request.headers, &snapshot.settings);
        let visitor_addr = client.addr.to_string();
        let incoming = request.body.len() as u64;
        let Some(site) = select_site(&snapshot.listener, host) else {
            if let Some(actions) = snapshot.actions.get(&self.listener_key) {
                actions.record_not_found(client.addr, start_sec);
            }
            let response = Response::not_found();
            self.record_visit(
                &snapshot,
                request,
                &client,
                host,
                None,
                true,
                response.status,
                response.body.len() as u64,
                "",
            );
            return response;
        };
        let unmatched = std::ptr::eq(site, &snapshot.listener.default);
        // 站点自带的 robots.txt / favicon.ico 直接响应，排在访问控制/WAF 之后、认证之前。
        if let Some(response) =
            self.serve_site_file(&snapshot, request, &client, host, site, unmatched)
        {
            return response;
        }
        let user_route = match_user_route(site, &request.headers);
        let location = match_location(site, &request.path).cloned();
        let key = pool_key(
            &self.listener_key,
            &site.key,
            user_route,
            location.as_ref().map(|item| item.prefix.as_str()),
        );
        let Some(pool) = snapshot.pools.get(&key).cloned() else {
            let response = Response::not_found();
            self.record_visit(
                &snapshot,
                request,
                &client,
                host,
                Some(site),
                unmatched,
                response.status,
                response.body.len() as u64,
                "",
            );
            return response;
        };
        let traffic = snapshot.traffic.get(&key).cloned();
        let site_key = format!("{}/{}", self.listener_key, site.key);
        let site_stats = snapshot.site_traffic.get(&site_key).cloned();
        let mut active_id = None;
        let mut conn_handle = None;
        let mut request_active = None;
        if let Some(site_stats) = &site_stats {
            let meta = ConnMeta {
                ip: client.addr,
                port: client.port,
                peer: (peer.ip() != client.addr).then_some(peer.ip()),
                proto: "HTTP/1.1".into(),
                method: request.method.clone(),
                host: host.to_owned(),
                path: request.path.clone(),
                incoming,
            };
            let (id, handle) = site_stats.begin_conn(meta, start_sec);
            conn_handle = Some(handle.clone());
            site_stats.note_request(client.addr, start_sec, incoming);
            let is_default = std::ptr::eq(site, &snapshot.listener.default);
            let node_key = if is_default {
                "default".to_owned()
            } else {
                site.key.clone()
            };
            request_active = Some(RequestActive {
                stats: Arc::clone(site_stats),
                id,
                handle: Some(handle),
                node_base: format!("{}/{}", self.listener_key, node_key),
                pool_keys: upstream_pool_keys(&self.listener_key, site, is_default),
            });
            active_id = Some(id);
        }

        let local_port = socket_addr_port(&listen).map_or(0, |addr| addr.port());
        let hop_context = HopContext {
            listener_key: self.listener_key.clone(),
            site: site.key.clone(),
            peer: peer.to_string(),
            listen,
            local_port,
            client: client.client.clone(),
            client_ap: client.client_ap.clone(),
        };

        // 只在进入规划前剥离一次后台 Cookie；plan_proxy 处理的是站点 Cookie，
        // 两者互不重复。首个后端用于判定后台 Cookie 去向，同池后端通常同类目的地。
        let mut forwarded_request = request.clone();
        let cookie_upstream = pool.spec(0).map_or("", |spec| spec.url.as_str()).to_owned();
        let dest = strip_admin_cookies(
            &mut forwarded_request.headers,
            &cookie_upstream,
            site.forward_admin_cookies,
            |_name, _value| true,
        );
        let connect_timeout = if site.timeouts.connect > 0 {
            Duration::from_secs(site.timeouts.connect as u64)
        } else {
            DEFAULT_CONNECT_TIMEOUT
        };
        let response_timeout = if site.timeouts.response_header > 0 {
            Duration::from_secs(site.timeouts.response_header as u64)
        } else {
            DEFAULT_RESPONSE_TIMEOUT
        };
        let attempt = self.proxy_attempt(
            site,
            location.as_ref(),
            &pool,
            key.clone(),
            request_active,
            &forwarded_request,
            host,
            &visitor_addr,
            &client,
            &hop_context,
            dest,
            connect_timeout,
            response_timeout,
        );
        let (mut response, outgoing) = match attempt.run(Some(client.addr)) {
            Ok(outcome) => {
                let upstream_bytes = outcome.response.body.len() as u64;
                pool.record_bytes(outcome.index, incoming as i64 + upstream_bytes as i64);
                let mut headers = filtered_response_headers(&outcome.response.headers);
                let mut body = outcome.response.body;
                let status = outcome.response.status;
                apply_response_policy(
                    &mut headers,
                    &mut body,
                    status,
                    site,
                    &request.headers,
                    host,
                    &request.path,
                    &visitor_addr,
                );
                let outgoing = body.len() as u64;
                (
                    Response {
                        status,
                        headers,
                        body,
                    },
                    outgoing,
                )
            }
            Err(error) => {
                if let Some(site_stats) = &site_stats {
                    site_stats.record_error();
                }
                let response =
                    proxy_error_response(error, site, request, host, &client.addr.to_string());
                let outgoing = response.body.len() as u64;
                (response, outgoing)
            }
        };
        if conn_handle
            .as_ref()
            .is_some_and(ConnectionHandle::is_killed)
        {
            if let Some(site_stats) = &site_stats {
                site_stats.record_request(
                    &ip_limit_key(&visitor_addr),
                    444,
                    incoming,
                    0,
                    Some(started.elapsed().as_secs_f64() * 1000.0),
                    now_minute(),
                );
                if let Some(id) = active_id {
                    site_stats.end_request(id);
                }
            }
            self.record_visit(
                &snapshot,
                request,
                &client,
                host,
                Some(site),
                unmatched,
                444,
                0,
                "",
            );
            return Response::text(444, "");
        }
        if !site.disable_keep_alives {
            set_header(&mut response.headers, "connection", "keep-alive".into());
        }
        if let Some(site_stats) = &site_stats {
            site_stats.note_down(now_ns() / 1_000_000_000, outgoing);
            if let Some(id) = active_id {
                site_stats.note_conn_down(id, outgoing);
            }
            let latency_ms = if response.status == 101 {
                None
            } else {
                Some(started.elapsed().as_secs_f64() * 1000.0)
            };
            site_stats.record_request(
                &ip_limit_key(&visitor_addr),
                response.status,
                incoming,
                outgoing,
                latency_ms,
                now_minute(),
            );
            if let Some(id) = active_id {
                site_stats.end_request(id);
            }
        }
        if let Some(traffic) = traffic {
            traffic.begin();
            traffic.record_bytes(incoming, outgoing);
            traffic.end();
        }
        self.record_visit(
            &snapshot,
            request,
            &client,
            host,
            Some(site),
            unmatched,
            response.status,
            outgoing,
            "",
        );
        response
    }

    fn handle_stream(&self, request: &Request, stream: &mut TcpStream) -> Option<io::Result<()>> {
        if !request
            .header("accept")
            .is_some_and(|value| value.contains("text/event-stream"))
        {
            return None;
        }
        let snapshot = self.snapshot()?;
        let started = Instant::now();
        let start_sec = now_ns() / 1_000_000_000;
        let host = request.header("host").unwrap_or("");
        let peer = socket_addr_port(request.header(REMOTE_ADDR_HEADER).unwrap_or(""))
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        let listen = request.header(LOCAL_ADDR_HEADER).unwrap_or("");
        let client = resolve_client(peer, &request.headers, &snapshot.settings);
        let visitor_addr = client.addr.to_string();
        let incoming = request.body.len() as u64;
        let Some(site) = select_site(&snapshot.listener, host) else {
            if let Some(actions) = snapshot.actions.get(&self.listener_key) {
                actions.record_not_found(client.addr, start_sec);
            }
            self.record_visit(&snapshot, request, &client, host, None, true, 404, 0, "");
            return None;
        };
        let unmatched = std::ptr::eq(site, &snapshot.listener.default);
        // 与 `handle` 一致：站点自带文件优先于上游流式转发。
        if let Some(response) =
            self.serve_site_file(&snapshot, request, &client, host, site, unmatched)
        {
            let encoded = gately_http::encode_response(&response, &request.method);
            return Some(stream.write_all(&encoded));
        }
        let user_route = match_user_route(site, &request.headers);
        let location = match_location(site, &request.path).cloned();
        let key = pool_key(
            &self.listener_key,
            &site.key,
            user_route,
            location.as_ref().map(|item| item.prefix.as_str()),
        );
        let Some(pool) = snapshot.pools.get(&key).cloned() else {
            self.record_visit(
                &snapshot,
                request,
                &client,
                host,
                Some(site),
                unmatched,
                404,
                0,
                "",
            );
            return None;
        };
        let traffic = snapshot.traffic.get(&key).cloned();
        let site_key = format!("{}/{}", self.listener_key, site.key);
        let site_stats = snapshot.site_traffic.get(&site_key).cloned();
        let mut active_id = None;
        let mut conn_handle = None;
        let mut request_active = None;
        if let Some(site_stats) = &site_stats {
            let meta = ConnMeta {
                ip: client.addr,
                port: client.port,
                peer: (peer.ip() != client.addr).then_some(peer.ip()),
                proto: "HTTP/1.1".into(),
                method: request.method.clone(),
                host: host.to_owned(),
                path: request.path.clone(),
                incoming,
            };
            let (id, handle) = site_stats.begin_conn(meta, start_sec);
            conn_handle = Some(handle.clone());
            site_stats.note_request(client.addr, start_sec, incoming);
            let is_default = std::ptr::eq(site, &snapshot.listener.default);
            let node_key = if is_default {
                "default".to_owned()
            } else {
                site.key.clone()
            };
            request_active = Some(RequestActive {
                stats: Arc::clone(site_stats),
                id,
                handle: Some(handle),
                node_base: format!("{}/{}", self.listener_key, node_key),
                pool_keys: upstream_pool_keys(&self.listener_key, site, is_default),
            });
            active_id = Some(id);
        }
        let hop_context = HopContext {
            listener_key: self.listener_key.clone(),
            site: site.key.clone(),
            peer: peer.to_string(),
            listen: listen.to_owned(),
            local_port: socket_addr_port(listen).map_or(0, |addr| addr.port()),
            client: client.client.clone(),
            client_ap: client.client_ap.clone(),
        };
        let mut forwarded_request = request.clone();
        let cookie_upstream = pool.spec(0).map_or("", |spec| spec.url.as_str()).to_owned();
        let dest = strip_admin_cookies(
            &mut forwarded_request.headers,
            &cookie_upstream,
            site.forward_admin_cookies,
            |_name, _value| true,
        );
        let connect_timeout = if site.timeouts.connect > 0 {
            Duration::from_secs(site.timeouts.connect as u64)
        } else {
            DEFAULT_CONNECT_TIMEOUT
        };
        let response_timeout = if site.timeouts.response_header > 0 {
            Duration::from_secs(site.timeouts.response_header as u64)
        } else {
            DEFAULT_RESPONSE_TIMEOUT
        };
        let attempt = self.proxy_attempt(
            site,
            location.as_ref(),
            &pool,
            key.clone(),
            request_active,
            &forwarded_request,
            host,
            &visitor_addr,
            &client,
            &hop_context,
            dest,
            connect_timeout,
            response_timeout,
        );
        let mut attempt = match attempt.connect(Some(client.addr)) {
            Ok(attempt) => attempt,
            Err(error) => {
                let response =
                    proxy_error_response(error, site, request, host, &client.addr.to_string());
                let outgoing = response.body.len() as u64;
                self.record_visit(
                    &snapshot,
                    request,
                    &client,
                    host,
                    Some(site),
                    unmatched,
                    response.status,
                    outgoing,
                    "",
                );
                if let Some(site_stats) = &site_stats {
                    site_stats.record_error();
                    site_stats.note_down(now_ns() / 1_000_000_000, outgoing);
                    if let Some(id) = active_id {
                        site_stats.note_conn_down(id, outgoing);
                    }
                    site_stats.record_request(
                        &ip_limit_key(&visitor_addr),
                        response.status,
                        incoming,
                        outgoing,
                        Some(started.elapsed().as_secs_f64() * 1000.0),
                        now_minute(),
                    );
                    if let Some(id) = active_id {
                        site_stats.end_request(id);
                    }
                }
                let encoded = gately_http::encode_response(&response, &request.method);
                return Some(stream.write_all(&encoded));
            }
        };
        if let Some(handle) = &conn_handle {
            handle.register(stream);
        }
        let upstream_sink = UpstreamSink {
            pool: &pool,
            index: attempt.index,
        };
        let site_sink = SiteSink {
            stats: site_stats.as_deref(),
            conn: site_stats.as_deref().zip(active_id),
        };
        let result = (|| -> io::Result<(u64, u16, Option<f64>)> {
            let (raw, head_end) = read_response_head(&mut attempt.stream)
                .map_err(|error| io::Error::other(error.to_string()))?;
            let head = gately_http::parse_response_head(&raw[..head_end + 4])?;
            let chunked = head.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("transfer-encoding")
                    && value
                        .split(',')
                        .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            });
            let content_length = head.headers.iter().find_map(|(name, value)| {
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            });
            let mut headers = filtered_response_headers(&head.headers);
            apply_header_lines(
                &mut headers,
                &site.response_headers,
                site,
                host,
                &request.path,
                &visitor_addr,
            );
            let remaining = raw[head_end + 4..].to_vec();
            if !is_event_stream(&head.headers) && !chunked {
                upstream_sink.down(remaining.len());
                let mut body = remaining.to_vec();
                let mut rest = [0u8; 8192];
                loop {
                    let size = attempt.stream.read(&mut rest)?;
                    if size == 0 {
                        break;
                    }
                    upstream_sink.down(size);
                    body.extend_from_slice(&rest[..size]);
                }
                let mut headers = headers.clone();
                apply_response_policy(
                    &mut headers,
                    &mut body,
                    head.status,
                    site,
                    &request.headers,
                    host,
                    &request.path,
                    &visitor_addr,
                );
                let response = Response {
                    status: head.status,
                    headers,
                    body,
                };
                let latency_ms = Some(started.elapsed().as_secs_f64() * 1000.0);
                let encoded = gately_http::encode_response(&response, &request.method);
                let split = encoded
                    .windows(4)
                    .position(|part| part == b"\r\n\r\n")
                    .map(|position| position + 4)
                    .ok_or_else(|| io::Error::other("encoded response missing header end"))?;
                stream.write_all(&encoded[..split])?;
                let mut writer = CountingWriter::new(stream, site_sink)?;
                writer.write_all(&encoded[split..])?;
                writer.flush()?;
                return Ok((writer.bytes, head.status, latency_ms));
            }
            let latency_ms = Some(started.elapsed().as_secs_f64() * 1000.0);
            write_stream_head(stream, head.status, &headers)?;
            let mut writer = CountingWriter::new(stream, site_sink)?;
            attempt.stream.set_read_timeout(None)?;
            if chunked {
                pump_chunked(
                    &mut attempt.stream,
                    &mut writer,
                    &remaining,
                    Some(upstream_sink),
                )?;
            } else if let Some(length) = content_length {
                pump_length(
                    &mut attempt.stream,
                    &mut writer,
                    &remaining,
                    length,
                    Some(upstream_sink),
                )?;
            } else {
                pump_to_eof(
                    &mut attempt.stream,
                    &mut writer,
                    &remaining,
                    Some(upstream_sink),
                )?;
            }
            writer.flush()?;
            let _ = attempt.stream.shutdown(Shutdown::Write);
            Ok((writer.bytes, head.status, latency_ms))
        })();
        match result {
            Ok((outgoing, status, latency_ms)) => {
                pool.record_bytes(attempt.index, incoming as i64 + outgoing as i64);
                if let Some(site_stats) = &site_stats {
                    site_stats.record_request(
                        &ip_limit_key(&visitor_addr),
                        status,
                        incoming,
                        outgoing,
                        latency_ms,
                        now_minute(),
                    );
                    if let Some(id) = active_id {
                        site_stats.end_request(id);
                    }
                }
                if let Some(traffic) = traffic {
                    traffic.begin();
                    traffic.record_bytes(incoming, outgoing);
                    traffic.end();
                }
                self.record_visit(
                    &snapshot,
                    request,
                    &client,
                    host,
                    Some(site),
                    unmatched,
                    status,
                    outgoing,
                    "",
                );
            }
            Err(error) => {
                pool.record_bytes(attempt.index, incoming as i64);
                if let Some(site_stats) = &site_stats {
                    site_stats.record_error();
                    site_stats.record_request(
                        &ip_limit_key(&visitor_addr),
                        502,
                        incoming,
                        0,
                        None,
                        now_minute(),
                    );
                    if let Some(id) = active_id {
                        site_stats.end_request(id);
                    }
                }
                self.record_visit(
                    &snapshot,
                    request,
                    &client,
                    host,
                    Some(site),
                    unmatched,
                    502,
                    0,
                    "",
                );
                return Some(Err(error));
            }
        }
        Some(Ok(()))
    }
}

fn resolve_listener_addr(listener: &Listener) -> io::Result<SocketAddr> {
    let port = u16::try_from(listener.port).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid listen port {}", listener.port),
        )
    })?;
    let ip = if listener.listen_ip.trim().is_empty() {
        if listener.network.eq_ignore_ascii_case("tcp6") {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        }
    } else {
        listener
            .listen_ip
            .trim()
            .parse::<IpAddr>()
            .map_err(|error| io::Error::new(ErrorKind::InvalidInput, error))?
    };
    Ok(SocketAddr::new(ip, port))
}

/// 一个明文 Web 监听器的运行句柄；`stop` 取消接受循环并释放端口登记。
pub struct ListenerRunner {
    listener: Listener,
    server: Option<Arc<gately_http::Server>>,
    runtime: Arc<Runtime>,
    thread: Option<JoinHandle<io::Result<()>>>,
    guard: Option<AdminListenGuard>,
}

/// Go `sameSocket`：这些字段全相同时可以只替换站点表，不必重新绑定监听端口。
pub fn same_socket(left: &Listener, right: &Listener) -> bool {
    left.network == right.network
        && left.listen_ip == right.listen_ip
        && left.port == right.port
        && left.tls == right.tls
        && left.plain_http == right.plain_http
        && left.http_port == right.http_port
        && left.http_port_mode == right.http_port_mode
        && left.min_tls == right.min_tls
        && left.http3 == right.http3
        && left.accept_proxy_protocol == right.accept_proxy_protocol
}

impl ListenerRunner {
    /// TLS 监听器直接跳过，绝不退化成明文暴露；调用方负责把原因写入 state.errors。
    pub fn bind(listener: &Listener, handler: Arc<dyn HttpHandler>) -> io::Result<Option<Self>> {
        // TODO(后续增量): TLS 终止、h2c 与 HTTP/3；在此之前 TLS 监听器不启动。
        if listener.tls {
            return Ok(None);
        }
        let addr = resolve_listener_addr(listener)?;
        let server = Arc::new(gately_http::Server::bind_addr(addr, handler)?);
        let guard = hold_web_listen(server.local_addr()?);
        let runtime = Runtime::new();
        let run_server = Arc::clone(&server);
        let run_runtime = Arc::clone(&runtime);
        let thread = thread::spawn(move || run_server.run(&run_runtime));
        Ok(Some(Self {
            listener: listener.clone(),
            server: Some(server),
            runtime,
            thread: Some(thread),
            guard: Some(guard),
        }))
    }

    pub fn same_socket(&self, listener: &Listener) -> bool {
        same_socket(&self.listener, listener)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.server
            .as_ref()
            .ok_or_else(|| io::Error::new(ErrorKind::NotConnected, "listener stopped"))?
            .local_addr()
    }

    pub fn stop(&mut self) {
        self.runtime.cancel();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        // 接受线程与 runner 都放下 listener 后端口立即可复用。
        self.server.take();
        self.guard.take();
    }
}

impl Drop for ListenerRunner {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 按 listener key 保存运行句柄，避免 `ProxyHandler` 持有 `State` 造成引用环。
pub type RunnerMap = HashMap<String, ListenerRunner>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Settings;
    use crate::runtime::{parse_upstream, UpstreamStatus};
    use std::net::TcpListener;

    #[test]
    fn maps_errors_to_status() {
        assert_eq!(status_for(&ProxyError::Timeout), 504);
        assert_eq!(status_for(&ProxyError::Dial), 502);
        assert_eq!(status_for(&ProxyError::Io), 502);
        assert_eq!(status_for(&ProxyError::Protocol), 502);
    }

    fn site(target: &str) -> Site {
        let mut site = Site {
            key: "s1".into(),
            enable: true,
            domains: vec!["app.test".into()],
            targets: vec![target.to_owned()],
            ..Site::default()
        };
        site.fill_defaults();
        site
    }

    #[test]
    fn active_request_maps_location_pool_to_upstream_node() {
        let mut test_site = site("http://10.0.0.1:80");
        test_site.locations.push(Location {
            prefix: "/api".into(),
            targets: vec!["http://10.0.0.2:80".into()],
            ..Location::default()
        });
        let stats = Arc::new(TrafficStats::default());
        let id = stats.begin_request("192.0.2.1".parse().unwrap(), 123);
        let active = RequestActive {
            stats: Arc::clone(&stats),
            id,
            handle: None,
            node_base: "l1/s1".into(),
            pool_keys: upstream_pool_keys("l1", &test_site, false),
        };
        active.set_upstream(&pool_key("l1", "s1", None, Some("/api")), 0);
        assert_eq!(
            stats.active_requests(),
            vec![(
                "192.0.2.1".parse().unwrap(),
                123,
                Some("u:l1/s1/1".to_owned())
            )]
        );
        stats.end_request(id);
        assert!(stats.active_requests().is_empty());
    }

    fn fake_upstream(body: &[u8]) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let response = body.to_vec();
        let thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            stream.write_all(&response).unwrap();
        });
        (addr, thread)
    }

    fn plan_for(
        addr: SocketAddr,
        path: &str,
        query: &str,
        body: &[u8],
    ) -> (Site, ProxyPlan, Request) {
        let site = site(&format!("http://{addr}"));
        let upstream = parse_upstream(&site.targets[0]).unwrap();
        let mut request = Request::new("POST", path);
        request.query = query.into();
        request.body = body.to_vec();
        request.headers = vec![("X-Test".into(), "yes".into())];
        let plan = plan_proxy(&ProxyInput {
            site: &site,
            upstream: &upstream,
            location: None,
            request: &request,
            visitor_host: "app.test",
            visitor_addr: "203.0.113.9:5000",
            visitor_port: 5000,
            https: false,
            hop: None,
        })
        .unwrap();
        (site, plan, request)
    }

    #[test]
    fn forwards_method_path_query_host_and_body() {
        let (addr, upstream) =
            fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Upstream: yes\r\n\r\nok");
        let (_site, plan, request) = plan_for(addr, "/items/../list", "a=1", b"payload");
        let response = forward(
            &plan,
            &request.method,
            &request.body,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .unwrap();
        upstream.join().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"ok");
        assert!(response
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("x-upstream") && value == "yes"));
        assert_eq!(plan.host, "app.test");
        assert_eq!(plan.path, "/list");
        assert_eq!(plan.query, "a=1");
    }

    #[test]
    fn records_forwarded_request_line_and_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 512];
            loop {
                let size = stream.read(&mut chunk).unwrap();
                if size == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..size]);
                if gately_http::parse_request(&raw).unwrap().is_some() {
                    break;
                }
            }
            stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            raw
        });
        let (_site, plan, request) = plan_for(addr, "/api/v1", "x=2", b"body");
        forward(
            &plan,
            &request.method,
            &request.body,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .unwrap();
        let raw = server.join().unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.starts_with("POST /api/v1?x=2 HTTP/1.1\r\n"));
        assert!(text.contains("Host: app.test\r\n"));
        assert!(text.contains("X-Test: yes\r\n"));
        assert!(text.contains("Content-Length: 4\r\n"));
        assert!(text.contains("connection: close\r\n") || text.contains("Connection: close\r\n"));
        assert!(text.ends_with("body"));
    }

    #[test]
    fn dial_failure_uses_at_most_three_backends_and_releases_conns() {
        // 先借一个临时监听端口再释放，保证后续连接稳定得到 ConnectionRefused（Dial）而非超时。
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = format!("http://{}", probe.local_addr().unwrap());
        drop(probe);
        let pool = UpstreamPool::new(
            &[
                closed.clone(),
                closed.clone(),
                closed.clone(),
                closed.clone(),
            ],
            "",
        )
        .unwrap();
        let site = site(&closed);
        let request = Request::new("GET", "/x");
        let hop_context = HopContext {
            listener_key: "l1".into(),
            ..HopContext::default()
        };
        let attempt = ProxyAttempt {
            site: &site,
            location: None,
            request: &request,
            visitor_host: "app.test",
            visitor_addr: "203.0.113.9:5000",
            visitor_port: 5000,
            https: false,
            hop: Some((AdminDest::Other, &hop_context)),
            pool: &pool,
            pool_key: "l1/app/".into(),
            active: None,
            connect_timeout: Duration::from_millis(200),
            response_timeout: Duration::from_millis(200),
        };
        let error = attempt.run(None).expect_err("所有后端都不可达");
        assert_eq!(error, ProxyError::Dial);
        let status: Vec<UpstreamStatus> = pool.status();
        assert_eq!(status.iter().filter(|item| item.requests == 1).count(), 3);
        assert!(status.iter().all(|item| item.conns == 0));
    }

    #[test]
    fn success_and_timeout_release_conns() {
        let (addr, upstream) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let pool = UpstreamPool::new(&[format!("http://{addr}")], "").unwrap();
        let target_site = site(&format!("http://{addr}"));
        let request = Request::new("GET", "/x");
        let attempt = ProxyAttempt {
            site: &target_site,
            location: None,
            request: &request,
            visitor_host: "app.test",
            visitor_addr: "203.0.113.9:5000",
            visitor_port: 5000,
            https: false,
            hop: None,
            pool: &pool,
            pool_key: "l1/app/".into(),
            active: None,
            connect_timeout: Duration::from_secs(2),
            response_timeout: Duration::from_secs(2),
        };
        assert!(attempt.run(None).is_ok());
        upstream.join().unwrap();
        assert_eq!(pool.status()[0].conns, 0);
        assert_eq!(pool.status()[0].requests, 1);

        let stalled = TcpListener::bind("127.0.0.1:0").unwrap();
        let stalled_addr = stalled.local_addr().unwrap();
        let hold = thread::spawn(move || {
            let (_stream, _) = stalled.accept().unwrap();
            thread::sleep(Duration::from_secs(2));
        });
        let timeout_pool = UpstreamPool::new(&[format!("http://{stalled_addr}")], "").unwrap();
        let stalled_site = site(&format!("http://{stalled_addr}"));
        let timeout_attempt = ProxyAttempt {
            site: &stalled_site,
            location: None,
            request: &request,
            visitor_host: "app.test",
            visitor_addr: "203.0.113.9:5000",
            visitor_port: 5000,
            https: false,
            hop: None,
            pool: &timeout_pool,
            pool_key: "l1/app/".into(),
            active: None,
            connect_timeout: Duration::from_millis(200),
            response_timeout: Duration::from_millis(200),
        };
        assert_eq!(timeout_attempt.run(None).unwrap_err(), ProxyError::Timeout);
        assert_eq!(timeout_pool.status()[0].conns, 0);
        hold.join().unwrap();
    }

    #[test]
    fn decodes_chunked_upstream_response() {
        let (addr, upstream) = fake_upstream(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        );
        let (_site, plan, request) = plan_for(addr, "/x", "", b"");
        let response = forward(
            &plan,
            &request.method,
            &request.body,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .unwrap();
        upstream.join().unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"hello world");
        assert!(!response
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding")));
    }

    #[test]
    fn chunked_response_counts_decoded_body_bytes() {
        let (addr, upstream) = fake_upstream(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        );
        let pool = UpstreamPool::new(&[format!("http://{addr}")], "").unwrap();
        let target_site = site(&format!("http://{addr}"));
        let request = Request::new("GET", "/x");
        let attempt = ProxyAttempt {
            site: &target_site,
            location: None,
            request: &request,
            visitor_host: "app.test",
            visitor_addr: "203.0.113.9:5000",
            visitor_port: 5000,
            https: false,
            hop: None,
            pool: &pool,
            pool_key: "l1/app/".into(),
            active: None,
            connect_timeout: Duration::from_secs(2),
            response_timeout: Duration::from_secs(2),
        };
        let outcome = attempt.run(None).unwrap();
        upstream.join().unwrap();
        assert_eq!(outcome.response.body, b"hello world");
        let end = now_ns() / 1_000_000_000;
        assert_eq!(pool.rate(0, end + 1, 2).bps, 11.0 / 2.0);
    }

    #[test]
    fn proxy_attempt_records_upstream_request_and_response_rate() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nabcd")?;
            thread::sleep(Duration::from_millis(1100));
            stream.write_all(b"efgh")
        });
        let pool = UpstreamPool::new(&[format!("http://{addr}")], "").unwrap();
        let target_site = site(&format!("http://{addr}"));
        let mut request = Request::new("POST", "/x");
        request.body = b"upload".to_vec();
        let attempt = ProxyAttempt {
            site: &target_site,
            location: None,
            request: &request,
            visitor_host: "app.test",
            visitor_addr: "203.0.113.9:5000",
            visitor_port: 5000,
            https: false,
            hop: None,
            pool: &pool,
            pool_key: "l1/app/".into(),
            active: None,
            connect_timeout: Duration::from_secs(2),
            response_timeout: Duration::from_secs(3),
        };
        assert!(attempt.run(None).is_ok());
        upstream.join().unwrap().unwrap();
        let end = now_ns() / 1_000_000_000;
        assert_eq!(pool.rate(0, end + 1, 4).bps, 8.0 / 4.0);
        assert_eq!(pool.rate(0, end + 1, 4).up_bps, 6.0 / 4.0);
    }

    #[test]
    fn stream_pump_records_upstream_down_per_response_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(b"abcd")?;
            thread::sleep(Duration::from_millis(1100));
            stream.write_all(b"efgh")
        });
        let mut stream = TcpStream::connect(addr).unwrap();
        let pool = UpstreamPool::new(&[format!("http://{addr}")], "").unwrap();
        let sink = UpstreamSink {
            pool: &pool,
            index: 0,
        };
        let mut body = Vec::new();
        pump_length(&mut stream, &mut body, b"", 8, Some(sink)).unwrap();
        upstream.join().unwrap().unwrap();
        assert_eq!(body, b"abcdefgh");
        let end = now_ns() / 1_000_000_000;
        let points = pool.series(0, end + 1, 4);
        assert_eq!(points.iter().map(|point| point.bytes).sum::<i64>(), 8);
        assert!(points.iter().filter(|point| point.bytes > 0).count() >= 2);
    }

    #[test]
    fn counting_writer_records_site_down_per_body_write() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let visitor = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let stats = Arc::new(TrafficStats::default());
        {
            let mut writer = CountingWriter::new(
                &server,
                SiteSink {
                    stats: Some(&stats),
                    conn: None,
                },
            )
            .unwrap();
            writer.write_all(b"first").unwrap();
            thread::sleep(Duration::from_millis(1100));
            writer.write_all(b"second").unwrap();
            writer.flush().unwrap();
        }
        drop(server);
        let mut received = Vec::new();
        let mut visitor = visitor;
        visitor.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"firstsecond");
        let end = now_ns() / 1_000_000_000;
        let points = stats.series(end + 1, 4);
        assert_eq!(points.iter().map(|point| point.bytes).sum::<i64>(), 11);
        assert!(points.iter().filter(|point| point.bytes > 0).count() >= 2);
    }

    #[test]
    fn proxy_request_records_visitor_without_query_string() {
        let (addr, upstream) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let test_site = site(&format!("http://{addr}"));
        let key = pool_key("l1", "s1", None, None);
        let listener = Listener {
            key: "l1".into(),
            enable: true,
            port: 80,
            sites: vec![test_site.clone()],
            ..Listener::default()
        };
        let state = Arc::new(Mutex::new(crate::State {
            cfg: crate::FileConfig {
                settings: Settings {
                    enable: true,
                    ..Settings::default()
                },
                listeners: vec![listener],
                ..crate::FileConfig::default()
            },
            pools: HashMap::from([(
                key,
                Arc::new(UpstreamPool::new(&test_site.targets, &test_site.lb_policy).unwrap()),
            )]),
            ..crate::State::default()
        }));
        let handler = ProxyHandler::new(Arc::clone(&state), "l1");
        let mut request = Request::new("GET", "/record");
        request.query = "token=secret".into();
        request.headers = vec![
            ("host".into(), "app.test".into()),
            (REMOTE_ADDR_HEADER.into(), "203.0.113.9:1234".into()),
        ];

        let response = handler.handle(&request);
        upstream.join().unwrap();
        assert_eq!(response.status, 200);

        let result = {
            let state = state.lock().unwrap_or_else(|error| error.into_inner());
            serde_json::to_value(
                state
                    .visitors
                    .query(crate::visitors_store::VisitorQuery::default(), &|_| false),
            )
            .unwrap()
        };
        assert_eq!(result["total"], 1);
        assert_eq!(result["summary"]["requests"], 1);
        assert_eq!(result["items"][0]["ip"], "203.0.113.9");
        assert_eq!(result["items"][0]["lastReq"]["path"], "/record");
    }

    fn site_handler_state(test_site: Site) -> Arc<Mutex<crate::State>> {
        let key = pool_key("l1", "s1", None, None);
        let listener = Listener {
            key: "l1".into(),
            enable: true,
            port: 80,
            sites: vec![test_site.clone()],
            ..Listener::default()
        };
        Arc::new(Mutex::new(crate::State {
            cfg: crate::FileConfig {
                settings: Settings {
                    enable: true,
                    ..Settings::default()
                },
                listeners: vec![listener],
                ..crate::FileConfig::default()
            },
            pools: HashMap::from([(
                key,
                Arc::new(UpstreamPool::new(&test_site.targets, &test_site.lb_policy).unwrap()),
            )]),
            ..crate::State::default()
        }))
    }

    fn site_request(method: &str, path: &str, if_none_match: Option<&str>) -> Request {
        let mut request = Request::new(method, path);
        let mut headers = vec![
            ("host".into(), "app.test".into()),
            (REMOTE_ADDR_HEADER.into(), "203.0.113.9:1234".into()),
        ];
        if let Some(tag) = if_none_match {
            headers.push(("if-none-match".into(), tag.to_owned()));
        }
        request.headers = headers;
        request
    }

    #[test]
    fn serves_site_files_without_upstream() {
        let mut test_site = site("http://10.0.0.1:80");
        test_site.robots = "disallow".into();
        let png = b"\x89PNG\r\n\x1a\n";
        let encoded = gately_core::crypto::base64url_encode(png)
            .replace('-', "+")
            .replace('_', "/");
        test_site.favicon = format!("data:image/png;base64,{encoded}");
        let state = site_handler_state(test_site);
        let handler = ProxyHandler::new(Arc::clone(&state), "l1");

        let robots = handler.handle(&site_request("GET", "/robots.txt", None));
        assert_eq!(robots.status, 200);
        assert_eq!(robots.body, b"User-agent: *\nDisallow: /\n");
        assert!(robots
            .headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case("etag") && value.starts_with('"')));
        assert!(robots.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("cache-control") && value == "public, max-age=3600"
        }));

        let favicon = handler.handle(&site_request("GET", "/favicon.ico", None));
        assert_eq!(favicon.status, 200);
        assert_eq!(favicon.body, png);
        assert!(favicon.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("content-type") && value == "image/png"
        }));
        assert!(favicon.headers.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case("cache-control") && value == "public, max-age=86400"
        }));

        let tag = robots
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("etag"))
            .map(|(_, value)| value.clone())
            .unwrap();
        let not_modified = handler.handle(&site_request("GET", "/robots.txt", Some(&tag)));
        assert_eq!(not_modified.status, 304);
        assert!(not_modified.body.is_empty());

        let head = handler.handle(&site_request("HEAD", "/robots.txt", None));
        assert_eq!(head.status, 200);
        assert!(head.body.is_empty());
        assert!(head
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-length")));
    }

    #[test]
    fn site_files_ignore_unconfigured_paths_and_methods() {
        let mut test_site = site("http://10.0.0.1:80");
        test_site.robots = "disallow".into();
        let state = site_handler_state(test_site);
        let handler = ProxyHandler::new(state, "l1");
        // 未配置图标时 /favicon.ico 落到数据面，不产生站点文件响应。
        let response = handler.handle(&site_request("GET", "/favicon.ico", None));
        assert!(response
            .headers
            .iter()
            .all(|(name, _)| !name.eq_ignore_ascii_case("etag")));
    }

    #[test]
    fn same_socket_compares_only_binding_fields() {
        let listener = Listener {
            key: "l1".into(),
            enable: true,
            port: 8080,
            listen_ip: "127.0.0.1".into(),
            ..Listener::default()
        };
        let mut changed = listener.clone();
        changed.sites = vec![site("http://127.0.0.1:9")];
        assert!(same_socket(&listener, &changed));
        changed.port = 8081;
        assert!(!same_socket(&listener, &changed));
    }

    #[test]
    fn listener_binds_plaintext_and_releases_port() {
        let listener = Listener {
            key: "l1".into(),
            enable: true,
            port: 0,
            listen_ip: "127.0.0.1".into(),
            sites: vec![site("http://127.0.0.1:9")],
            ..Listener::default()
        };
        let state = Arc::new(Mutex::new(crate::State {
            cfg: crate::FileConfig {
                settings: Settings {
                    enable: true,
                    ..Settings::default()
                },
                listeners: vec![listener.clone()],
                ..crate::FileConfig::default()
            },
            ..crate::State::default()
        }));
        let handler = Arc::new(ProxyHandler::new(state, "l1"));
        let mut runner = ListenerRunner::bind(&listener, handler).unwrap().unwrap();
        let addr = runner.local_addr().unwrap();
        assert_ne!(addr.port(), 0);
        assert!(crate::is_web_listen_addr(addr.ip(), addr.port()));
        runner.stop();
        assert!(!crate::is_web_listen_addr(addr.ip(), addr.port()));
        let rebound = std::net::TcpListener::bind(addr).unwrap();
        drop(rebound);
    }
}
