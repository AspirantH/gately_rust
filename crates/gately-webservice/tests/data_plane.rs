//! 明文 Web 监听器与真实反向代理数据面的端到端测试。

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{Env, Module as ModuleTrait, Request, Runtime};
use gately_webservice::{
    is_web_listen_addr, FileConfig, Listener, Location, Module, Settings, Site, UserRoute,
};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn module_with(listeners: Vec<Listener>) -> (Module, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "gately-ws-data-plane-{}-{}",
        std::process::id(),
        DIR_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Store::open(&dir).unwrap();
    let config = FileConfig {
        settings: Settings {
            enable: true,
            ..Settings::default()
        },
        listeners,
        ..FileConfig::default()
    };
    store
        .save_raw("webservice", &serde_json::to_vec_pretty(&config).unwrap())
        .unwrap();
    let mut module = Module::new();
    module
        .init(&Env::new(&dir, Arc::new(LogBuffer::new(100))))
        .unwrap();
    (module, dir)
}

fn site(key: &str, domain: &str, target: String) -> Site {
    let mut site = Site {
        key: key.into(),
        name: key.into(),
        enable: true,
        domains: vec![domain.into()],
        targets: vec![target],
        ..Site::default()
    };
    site.fill_defaults();
    site
}

fn listener(sites: Vec<Site>) -> Listener {
    Listener {
        key: "web".into(),
        name: "web".into(),
        enable: true,
        listen_ip: "127.0.0.1".into(),
        port: 0,
        sites,
        ..Listener::default()
    }
}

fn spawn_upstream<F>(handler: F) -> SocketAddr
where
    F: Fn(TcpStream) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            handler(stream);
        }
    });
    addr
}

fn echo_upstream(body: &'static [u8]) -> SocketAddr {
    spawn_upstream(move |mut stream| {
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer);
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Upstream: yes\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.write_all(body);
        let _ = stream.shutdown(Shutdown::Write);
    })
}

fn read_one_response(stream: &mut TcpStream) -> String {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(position) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
            break position + 4;
        }
        let size = stream.read(&mut chunk).unwrap();
        assert!(size > 0, "connection closed before response headers");
        raw.extend_from_slice(&chunk[..size]);
    };
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let length = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while raw.len() < header_end + length {
        let size = stream.read(&mut chunk).unwrap();
        assert!(size > 0, "connection closed before response body");
        raw.extend_from_slice(&chunk[..size]);
    }
    String::from_utf8_lossy(&raw[..header_end + length]).into_owned()
}

fn get(addr: SocketAddr, host: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .unwrap();
    read_one_response(&mut stream)
}

#[test]
fn port_zero_listener_forwards_and_releases_port() {
    let upstream = echo_upstream(b"hello");
    let (mut module, dir) = module_with(vec![listener(vec![site(
        "app",
        "app.test",
        format!("http://{upstream}"),
    )])]);
    module.start(&Runtime::new()).unwrap();
    let addr = module
        .listener_addr("web")
        .expect("端口 0 应解析出实际地址");
    assert_ne!(addr.port(), 0);
    assert!(is_web_listen_addr(addr.ip(), addr.port()));

    let response = get(addr, "app.test", "/hello?x=1");
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with("hello"));
    assert!(response.contains("X-Upstream: yes\r\n"));

    module.stop().unwrap();
    assert!(!is_web_listen_addr(addr.ip(), addr.port()));
    let rebound = TcpListener::bind(addr).expect("stop 后端口应立即可复用");
    drop(rebound);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn host_routing_selects_matching_site() {
    let first = echo_upstream(b"from-first");
    let second = echo_upstream(b"from-second");
    let (mut module, dir) = module_with(vec![listener(vec![
        site("first", "first.test", format!("http://{first}")),
        site("second", "second.test", format!("http://{second}")),
    ])]);
    module.start(&Runtime::new()).unwrap();
    let addr = module.listener_addr("web").unwrap();

    assert!(get(addr, "first.test", "/x").ends_with("from-first"));
    assert!(get(addr, "second.test", "/x").ends_with("from-second"));
    assert!(get(addr, "unknown.test", "/x").starts_with("HTTP/1.1 404 Not Found\r\n"));

    module.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn upstream_without_response_returns_502_bad_gateway() {
    let upstream = spawn_upstream(drop);
    let (mut module, dir) = module_with(vec![listener(vec![site(
        "app",
        "app.test",
        format!("http://{upstream}"),
    )])]);
    module.start(&Runtime::new()).unwrap();
    let addr = module.listener_addr("web").unwrap();

    let response = get(addr, "app.test", "/x");
    assert!(response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"));

    module.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn upstream_read_timeout_returns_504_gateway_timeout() {
    let upstream = spawn_upstream(|mut stream| {
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer);
        thread::sleep(Duration::from_secs(2));
    });
    let mut target = site("app", "app.test", format!("http://{upstream}"));
    target.timeouts.response_header = 1;
    let (mut module, dir) = module_with(vec![listener(vec![target])]);
    module.start(&Runtime::new()).unwrap();
    let addr = module.listener_addr("web").unwrap();

    let response = get(addr, "app.test", "/slow");
    assert!(response.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"));

    module.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

fn get_with(addr: SocketAddr, host: &str, path: &str, extra: &[(&str, &str)]) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
    for (name, value) in extra {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).unwrap();
    read_one_response(&mut stream)
}

#[test]
fn location_and_user_route_select_their_own_pools() {
    let base = echo_upstream(b"from-site");
    let location = echo_upstream(b"from-location");
    let user = echo_upstream(b"from-user");
    let mut target = site("app", "app.test", format!("http://{base}"));
    target.locations.push(Location {
        prefix: "/api".into(),
        targets: vec![format!("http://{location}")],
        ..Location::default()
    });
    target.user_routes.push(UserRoute {
        users: vec!["alice".into()],
        targets: vec![format!("http://{user}")],
    });
    target.user_header = "Remote-User".into();
    let (mut module, dir) = module_with(vec![listener(vec![target])]);
    module.start(&Runtime::new()).unwrap();
    let addr = module.listener_addr("web").unwrap();

    assert!(get(addr, "app.test", "/x").ends_with("from-site"));
    assert!(get(addr, "app.test", "/api/x").ends_with("from-location"));
    assert!(get_with(addr, "app.test", "/x", &[("Remote-User", "alice")]).ends_with("from-user"));

    module.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn sse_response_streams_events_without_waiting_for_upstream_eof() {
    let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let upstream_ready = Arc::clone(&ready);
    let upstream = spawn_upstream(move |mut stream| {
        let mut buffer = [0u8; 4096];
        let _ = stream.read(&mut buffer);
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: one\r\n\r\n",
        );
        let _ = stream.flush();
        while !upstream_ready.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(5));
        }
        let _ = stream.write_all(b"data: two\r\n\r\n");
        let _ = stream.shutdown(Shutdown::Write);
    });
    let (mut module, dir) = module_with(vec![listener(vec![site(
        "app",
        "app.test",
        format!("http://{upstream}"),
    )])]);
    module.start(&Runtime::new()).unwrap();
    let addr = module.listener_addr("web").unwrap();

    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(b"GET /events HTTP/1.1\r\nHost: app.test\r\nAccept: text/event-stream\r\n\r\n")
        .unwrap();
    let mut got = String::new();
    let mut chunk = [0u8; 512];
    while !got.contains("data: one") {
        let size = stream.read(&mut chunk).unwrap();
        assert!(size > 0);
        got.push_str(&String::from_utf8_lossy(&chunk[..size]));
    }
    assert!(!got.contains("data: two"), "第一个事件不应等待上游结束");
    ready.store(true, Ordering::Relaxed);
    let mut rest = String::new();
    stream.read_to_string(&mut rest).unwrap();
    got.push_str(&rest);
    assert!(got.contains("data: two"));

    module.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn same_socket_config_change_reuses_listener_and_switches_target() {
    let first = echo_upstream(b"from-first");
    let second = echo_upstream(b"from-second");
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port() as i64;
    drop(probe);
    let mut web = listener(vec![site("app", "app.test", format!("http://{first}"))]);
    web.port = port;
    let (mut module, dir) = module_with(vec![web]);
    module.start(&Runtime::new()).unwrap();
    let addr = module.listener_addr("web").unwrap();
    assert!(get(addr, "app.test", "/x").ends_with("from-first"));

    let mut request = Request::new("PUT", "/api/webservice/listeners/web");
    request
        .headers
        .push(("content-type".into(), "application/json".into()));
    request.body = serde_json::to_vec(&serde_json::json!({
        "enable": true,
        "name": "web",
        "port": port,
        "listenIp": "127.0.0.1",
        "sites": [{
            "key": "app",
            "name": "app",
            "enable": true,
            "domains": ["app.test"],
            "type": "proxy",
            "targets": [format!("http://{second}")]
        }]
    }))
    .unwrap();
    let response = module.handle(&request).expect("listener PUT route");
    assert_eq!(response.status, 200);

    assert_eq!(module.listener_addr("web"), Some(addr));
    assert!(get(addr, "app.test", "/x").ends_with("from-second"));

    module.stop().unwrap();
    let _ = std::fs::remove_dir_all(dir);
}
