//! 明文 Web 监听器与真实反向代理数据面的端到端测试。

use gately_config::Store;
use gately_logbuf::LogBuffer;
use gately_module::{Env, Module as ModuleTrait, Runtime};
use gately_webservice::{is_web_listen_addr, FileConfig, Listener, Module, Settings, Site};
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

fn get(addr: SocketAddr, host: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .unwrap();
    let mut got = String::new();
    stream.read_to_string(&mut got).unwrap();
    got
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
