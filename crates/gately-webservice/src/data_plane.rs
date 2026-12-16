//! 明文 HTTP/1.1 反向代理数据面：真实监听、上游连接、请求规划与响应回写。
//!
//! 对应 Go `internal/modules/webservice` 的 `listener.go` / `proxyAttempt`。
//! 本增量只覆盖 `http` 上游与定长（或无长度读至 EOF）响应；TLS 终止、h2c、
//! WebSocket/101、SSE、chunked、keep-alive、location/user route 池、响应头变量
//! 与错误页拦截均留待后续增量，`TODO(后续增量)` 标注在具体位置。

use crate::adminaddr::hold_web_listen;
use crate::config::{Listener, Location, Site};
use crate::hop::{strip_admin_cookies, AdminDest, HopContext};
use crate::proxy::{plan_proxy, ProxyInput, ProxyPlan};
use crate::runtime::{match_location, now_ns, select_site, UpstreamPool};
use crate::AdminListenGuard;
use gately_http::{self, Handler as HttpHandler, LOCAL_ADDR_HEADER, REMOTE_ADDR_HEADER};
use gately_module::{Request, Response, Runtime};
use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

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

/// 把一次请求计划发往上游并读到完整响应。
///
/// TODO(后续增量): https 上游的 TLS 握手与证书校验；这里只支持明文 http。
/// TODO(后续增量): 上游响应头变量、chunked、SSE、101 升级与 keep-alive 复用。
pub fn forward(
    plan: &ProxyPlan,
    method: &str,
    body: &[u8],
    connect_timeout: Duration,
    response_timeout: Duration,
) -> Result<UpstreamResponse, ProxyError> {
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
    let _ = stream.shutdown(std::net::Shutdown::Write);

    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(size) => raw.extend_from_slice(&chunk[..size]),
            Err(error) if is_timeout(&error) => return Err(timeout_error()),
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(ProxyError::Io),
        }
    }
    let parsed = gately_http::parse_response(&raw).map_err(|_| ProxyError::Protocol)?;
    Ok(UpstreamResponse {
        status: parsed.status,
        headers: parsed.headers,
        body: parsed.body,
    })
}

fn pick_untried(
    pool: &UpstreamPool,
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
            return Some(index);
        }
        pool.release(index);
    }
    None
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
            let Some(index) = pick_untried(self.pool, client_ip, now, &tried) else {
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
            let result = forward(
                &plan,
                &self.request.method,
                &self.request.body,
                self.connect_timeout,
                self.response_timeout,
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

fn socket_addr_port(value: &str) -> Option<SocketAddr> {
    value.trim().parse::<SocketAddr>().ok()
}

fn proxy_error_response(error: ProxyError) -> Response {
    let status = status_for(&error);
    let body = if status == 504 {
        "504 Gateway Timeout"
    } else {
        "502 Bad Gateway"
    };
    Response::text(status, body)
}

/// `gately_http::Handler` 的代理实现。
///
/// 所有共享状态在 `handle` 开头短暂加锁克隆，随后释放锁再做 socket I/O；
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
}

impl HttpHandler for ProxyHandler {
    fn handle(&self, request: &Request) -> Response {
        let (listener, pools, traffic) = {
            let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
            let Some(listener) = state
                .cfg
                .listeners
                .iter()
                .find(|item| item.key == self.listener_key)
                .cloned()
            else {
                return Response::not_found();
            };
            (listener, state.pools.clone(), state.traffic.clone())
        };

        let host = request.header("host").unwrap_or("");
        let Some(site) = select_site(&listener, host) else {
            return Response::not_found();
        };
        let site_key = format!("{}/{}", self.listener_key, site.key);
        let Some(pool) = pools.get(&site_key).cloned() else {
            return proxy_error_response(ProxyError::Dial);
        };
        let traffic = traffic.get(&site_key).cloned();

        let location = match_location(site, &request.path).cloned();
        let peer = request.header(REMOTE_ADDR_HEADER).unwrap_or("").to_owned();
        let listen = request.header(LOCAL_ADDR_HEADER).unwrap_or("").to_owned();
        let visitor_addr =
            socket_addr_port(&peer).map_or_else(|| peer.clone(), |addr| addr.ip().to_string());
        let visitor_port = socket_addr_port(&peer).map_or(0, |addr| addr.port());
        let local_port = socket_addr_port(&listen).map_or(0, |addr| addr.port());
        let hop_context = HopContext {
            listener_key: self.listener_key.clone(),
            site: site.key.clone(),
            peer: peer.clone(),
            listen: listen.clone(),
            local_port,
            // TODO(后续增量): 可信代理链解析后写入真实访客地址与端口。
            client: peer,
            client_ap: String::new(),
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

        let attempt = ProxyAttempt {
            site,
            location: location.as_ref(),
            request: &forwarded_request,
            visitor_host: host,
            visitor_addr: &visitor_addr,
            visitor_port,
            https: false,
            hop: Some((dest, &hop_context)),
            pool: &pool,
            connect_timeout,
            response_timeout,
        };
        let client_ip = socket_addr_port(request.header(REMOTE_ADDR_HEADER).unwrap_or(""))
            .map(|addr| addr.ip());
        let incoming = request.body.len() as u64;
        let result = attempt.run(client_ip);
        let (response, outgoing) = match result {
            Ok(outcome) => {
                let outgoing = outcome.response.body.len() as u64;
                pool.record_bytes(outcome.index, incoming as i64 + outgoing as i64);
                (
                    Response {
                        status: outcome.response.status,
                        headers: outcome.response.headers,
                        body: outcome.response.body,
                    },
                    outgoing,
                )
            }
            Err(error) => {
                let response = proxy_error_response(error);
                let outgoing = response.body.len() as u64;
                (response, outgoing)
            }
        };
        if let Some(traffic) = traffic {
            traffic.begin();
            traffic.record_bytes(incoming, outgoing);
            traffic.end();
        }
        response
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
    server: Option<Arc<gately_http::Server>>,
    runtime: Arc<Runtime>,
    thread: Option<JoinHandle<io::Result<()>>>,
    guard: Option<AdminListenGuard>,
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
            server: Some(server),
            runtime,
            thread: Some(thread),
            guard: Some(guard),
        }))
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
            connect_timeout: Duration::from_millis(200),
            response_timeout: Duration::from_millis(200),
        };
        assert_eq!(timeout_attempt.run(None).unwrap_err(), ProxyError::Timeout);
        assert_eq!(timeout_pool.status()[0].conns, 0);
        hold.join().unwrap();
    }

    #[test]
    fn rejects_chunked_upstream_response() {
        let (addr, upstream) =
            fake_upstream(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n");
        let (_site, plan, request) = plan_for(addr, "/x", "", b"");
        let error = forward(
            &plan,
            &request.method,
            &request.body,
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .expect_err("chunked 应被拒绝");
        assert_eq!(error, ProxyError::Protocol);
        upstream.join().unwrap();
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
