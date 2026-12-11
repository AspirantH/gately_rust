//! Go 版 `internal/modules/guard/trap.go` 的用户态诱饵监听。
//!
//! 防火墙规则不可用、或内核不支持重定向时，Gately 自己监听诱饵端口；
//! 只有完成 TCP 握手的连接才交给上层封禁，与内核重定向路径共用同一封禁逻辑。

use crate::state::port_sets;
use crate::{PortRange, Settings};
use gately_iplist::unmap;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::HashSet;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// 用户态诱饵端口上限，避免填写大范围时占用过多套接字。
pub const MAX_USER_TRAP_PORTS: usize = 64;
/// 接受暂时性失败后的重试间隔。
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

/// 根据设置与当前端口状态计算用户态诱饵端口；`ready` 对应 `openports.Ready()`，
/// `own` 是当前已经由 Gately 监听的诱饵端口，避免刷新时把自己当成外部服务。
pub fn user_trap_ports(
    settings: &Settings,
    listening: &HashSet<u16>,
    registered: &[PortRange],
    ready: bool,
    own: &[u16],
) -> Vec<u16> {
    if !ready || !settings.trap.enable {
        return Vec::new();
    }
    let mut busy = listening.clone();
    busy.extend(own.iter().copied());
    let sets = port_sets(settings, &busy, registered, true);
    let mut ports = Vec::new();
    for range in sets.trap {
        for port in range.lo..=range.hi {
            if ports.len() >= MAX_USER_TRAP_PORTS {
                return ports;
            }
            ports.push(port);
        }
    }
    ports
}

fn bind_v6(port: u16) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    // Go 的 net.Listen("tcp") 优先使用双栈套接字，IPv4 客户端会以映射地址到达。
    socket.set_only_v6(false)?;
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    socket.bind(&SockAddr::from(addr))?;
    socket.listen(128)?;
    let listener: TcpListener = socket.into();
    listener.set_nonblocking(true)?;
    Ok(listener)
}

fn bind_port(port: u16) -> io::Result<TcpListener> {
    match bind_v6(port) {
        Ok(listener) => Ok(listener),
        // 真正的端口冲突不再退回 IPv4，否则会抢占别的 IPv4 服务。
        Err(err) if err.kind() == ErrorKind::AddrInUse => Err(err),
        // 系统没有 IPv6 或不支持双栈时退回 IPv4。
        Err(_) => {
            let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))?;
            listener.set_nonblocking(true)?;
            Ok(listener)
        }
    }
}

fn serve(
    listener: Arc<TcpListener>,
    port: u16,
    running: Arc<AtomicBool>,
    on_hit: Arc<dyn Fn(IpAddr, u16) + Send + Sync + 'static>,
) {
    while running.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                drop(stream);
                if running.load(Ordering::Relaxed) {
                    on_hit(unmap(peer.ip()), port);
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => thread::sleep(ACCEPT_RETRY),
            Err(_) if !running.load(Ordering::Relaxed) => break,
            Err(_) => thread::sleep(ACCEPT_RETRY),
        }
    }
}

/// 一组用户态诱饵监听；`wanted` 是要求监听的端口，`listening` 是实际成功的端口。
pub struct UserTrap {
    wanted: Vec<u16>,
    listening: Vec<u16>,
    errors: Vec<(u16, String)>,
    running: Arc<AtomicBool>,
    sockets: Mutex<Vec<Arc<TcpListener>>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl UserTrap {
    pub fn start<F>(ports: &[u16], on_hit: F) -> Self
    where
        F: Fn(IpAddr, u16) + Send + Sync + 'static,
    {
        let mut wanted: Vec<u16> = ports.iter().copied().filter(|port| *port > 0).collect();
        wanted.sort_unstable();
        wanted.dedup();
        wanted.truncate(MAX_USER_TRAP_PORTS);

        let on_hit: Arc<dyn Fn(IpAddr, u16) + Send + Sync + 'static> = Arc::new(on_hit);
        let running = Arc::new(AtomicBool::new(true));
        let mut sockets = Vec::new();
        let mut threads = Vec::new();
        let mut listening = Vec::new();
        let mut errors = Vec::new();
        for port in &wanted {
            match bind_port(*port) {
                Ok(listener) => {
                    let listener = Arc::new(listener);
                    sockets.push(Arc::clone(&listener));
                    listening.push(*port);
                    let running = Arc::clone(&running);
                    let on_hit = Arc::clone(&on_hit);
                    let port = *port;
                    threads.push(thread::spawn(move || {
                        serve(listener, port, running, on_hit)
                    }));
                }
                Err(err) => errors.push((*port, err.to_string())),
            }
        }

        Self {
            wanted,
            listening,
            errors,
            running,
            sockets: Mutex::new(sockets),
            threads: Mutex::new(threads),
        }
    }

    pub fn wanted(&self) -> &[u16] {
        &self.wanted
    }

    pub fn listening(&self) -> &[u16] {
        &self.listening
    }

    pub fn errors(&self) -> &[(u16, String)] {
        &self.errors
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        self.sockets.lock().unwrap().clear();
    }

    pub fn wait(&self) {
        let mut threads = self.threads.lock().unwrap();
        for handle in threads.drain(..) {
            let _ = handle.join();
        }
    }
}

impl Drop for UserTrap {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TrapSettings;
    use std::net::TcpStream;

    fn free_port() -> u16 {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        port
    }

    fn wait_for(events: &Mutex<Vec<(IpAddr, u16)>>) -> Vec<(IpAddr, u16)> {
        for _ in 0..500 {
            let snapshot = events.lock().unwrap().clone();
            if !snapshot.is_empty() {
                return snapshot;
            }
            thread::sleep(Duration::from_millis(10));
        }
        events.lock().unwrap().clone()
    }

    #[test]
    fn user_trap_ports_caps_and_skips_protected_ports() {
        let settings = Settings {
            trap: TrapSettings {
                enable: true,
                ports: "1000-1100".to_owned(),
                ban_seconds: 0,
            },
            ..Settings::default()
        };
        let listening = HashSet::from([1001]);
        let registered = [PortRange { lo: 1010, hi: 1012 }];

        let ports = user_trap_ports(&settings, &listening, &registered, false, &[1020]);
        assert!(ports.is_empty());

        let ports = user_trap_ports(&settings, &listening, &registered, true, &[1020]);
        assert_eq!(ports.len(), MAX_USER_TRAP_PORTS);
        assert_eq!(ports[0], 1000);
        assert!(!ports.contains(&1001));
        assert!(!ports.contains(&1010));
        assert!(!ports.contains(&1020));
    }

    fn start_trap(events: &Arc<Mutex<Vec<(IpAddr, u16)>>>) -> UserTrap {
        for _ in 0..8 {
            let sink = Arc::clone(events);
            let trap = UserTrap::start(&[free_port()], move |addr, hit_port| {
                sink.lock().unwrap().push((addr, hit_port))
            });
            if trap.errors().is_empty() {
                return trap;
            }
        }
        panic!("无法为 UserTrap 测试绑定临时端口");
    }

    #[test]
    fn user_trap_reports_connected_sources() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let trap = start_trap(&events);
        let port = trap.listening()[0];
        assert_eq!(trap.wanted(), &[port]);

        let client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        let got = wait_for(&events);
        assert_eq!(got, vec![(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]);
        drop(client);

        trap.stop();
        trap.wait();
    }
}
