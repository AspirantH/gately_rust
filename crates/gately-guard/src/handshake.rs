//! Go 版 `internal/modules/guard/handshake.go` 中用户态确认握手的监听层。
//!
//! 内核只把完成 TCP 握手的连接重定向到这里；本模块接受连接、读取来源与原目的端口，
//! 随后立刻以 RST 关闭，把事件交给 `Firewall::on_handshake` 判定并封禁。
//! 与原目的端口读取解耦，便于在非 Linux 平台和测试中注入。

use crate::firewall::RedirPorts;
use crate::state::HandshakeKind;
use gately_iplist::unmap;
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// 为每个类别挑选 IPv4、IPv6 同端口的尝试次数，与 Go 的 `hsListenTries` 一致。
pub const LISTEN_TRIES: u8 = 8;
/// 接受暂时性失败后的重试间隔，与 Go 握手监听的退避一致。
pub const ACCEPT_RETRY: Duration = Duration::from_millis(50);

/// 一个完成握手的重定向连接。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeEvent {
    pub kind: HandshakeKind,
    pub addr: IpAddr,
    /// 连接原本的目的端口；读不到时为 0，仅用于封禁原因。
    pub port: u16,
}

/// 读取被重定向连接的原目的端口。
pub trait OrigDstPortReader: Send + Sync {
    fn port(&self, stream: &TcpStream) -> u16;
}

/// 默认读取器：Linux 读取 netfilter 保存的原目的地址，其他平台按 Go 返回 0。
pub struct SystemOrigDstPort;

/// netfilter 的 `SO_ORIGINAL_DST`（IPv4）与 `IP6T_SO_ORIGINAL_DST`（IPv6）取值相同。
#[cfg(target_os = "linux")]
const SO_ORIGINAL_DST: libc::c_int = 80;

#[cfg(target_os = "linux")]
fn getsockopt_port(fd: std::os::fd::RawFd, v4: bool) -> u16 {
    let mut raw = [0u8; 128];
    let mut len = raw.len() as libc::socklen_t;
    let level = if v4 {
        libc::IPPROTO_IP
    } else {
        libc::IPPROTO_IPV6
    };
    let result = unsafe {
        libc::getsockopt(
            fd,
            level,
            SO_ORIGINAL_DST,
            raw.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
        )
    };
    if result != 0 || (len as usize) < 4 {
        return 0;
    }
    // sockaddr_in 与 sockaddr_in6 的端口都在偏移 2，且为网络字节序。
    u16::from_be_bytes([raw[2], raw[3]])
}

#[cfg(target_os = "linux")]
impl OrigDstPortReader for SystemOrigDstPort {
    fn port(&self, stream: &TcpStream) -> u16 {
        use std::os::fd::AsRawFd;
        let v4 = stream.local_addr().is_ok_and(|addr| addr.is_ipv4());
        getsockopt_port(stream.as_raw_fd(), v4)
    }
}

#[cfg(not(target_os = "linux"))]
impl OrigDstPortReader for SystemOrigDstPort {
    fn port(&self, _stream: &TcpStream) -> u16 {
        0
    }
}

fn listen_backlog(socket: Socket) -> io::Result<Arc<TcpListener>> {
    socket.listen(128)?;
    let listener: TcpListener = socket.into();
    listener.set_nonblocking(true)?;
    Ok(Arc::new(listener))
}

fn bind_v4(port: u16) -> io::Result<(Socket, u16)> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    socket.bind(&SockAddr::from(addr))?;
    let port = if port == 0 {
        socket
            .local_addr()?
            .as_socket()
            .map(|addr: SocketAddr| addr.port())
            .ok_or_else(|| io::Error::new(ErrorKind::AddrNotAvailable, "无法确定 IPv4 监听端口"))?
    } else {
        port
    };
    Ok((socket, port))
}

fn bind_v6(port: u16) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    // Go 的 tcp6 监听只收 IPv6；不设置此项时 Linux 的双栈套接字会与同端口的 IPv4 套接字冲突。
    socket.set_only_v6(true)?;
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);
    socket.bind(&SockAddr::from(addr))?;
    Ok(socket)
}

/// 在一组 IPv4/IPv6 套接字上接受连接并回调；不读取负载，立即以 RST 断开。
fn serve(
    listener: Arc<TcpListener>,
    kind: HandshakeKind,
    running: Arc<AtomicBool>,
    reader: Arc<dyn OrigDstPortReader>,
    callback: Arc<dyn Fn(HandshakeEvent) + Send + Sync + 'static>,
) {
    while running.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let port = reader.port(&stream);
                let addr = unmap(peer.ip());
                let _ = SockRef::from(&stream).set_linger(Some(Duration::ZERO));
                drop(stream);
                if running.load(Ordering::Relaxed) {
                    callback(HandshakeEvent { kind, addr, port });
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => thread::sleep(ACCEPT_RETRY),
            Err(_) if !running.load(Ordering::Relaxed) => break,
            Err(_) => thread::sleep(ACCEPT_RETRY),
        }
    }
}

/// 为每个类别分配一组监听端口；IPv6 不可用时只保留 IPv4，与 Go 的 `listenPair` 一致。
pub fn listen_pair() -> io::Result<(Arc<TcpListener>, Option<Arc<TcpListener>>, u16)> {
    let mut last_error = None;
    for _ in 0..LISTEN_TRIES {
        let (socket, port) = bind_v4(0)?;
        match bind_v6(port) {
            Ok(v6) => return Ok((listen_backlog(socket)?, Some(listen_backlog(v6)?), port)),
            Err(err) if err.kind() == ErrorKind::AddrInUse => {
                drop(socket);
                last_error = Some(err);
            }
            Err(_) => return Ok((listen_backlog(socket)?, None, port)),
        }
    }
    Err(last_error
        .unwrap_or_else(|| io::Error::new(ErrorKind::AddrInUse, "无法挑选可用的握手监听端口")))
}

/// 两类确认握手的监听；`stop` 只关闭监听，`wait` 等待接受循环退出。
pub struct HandshakeListener {
    ports: RedirPorts,
    running: Arc<AtomicBool>,
    sockets: Mutex<Vec<Arc<TcpListener>>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl HandshakeListener {
    pub fn start<F>(on_conn: F) -> io::Result<Self>
    where
        F: Fn(HandshakeEvent) + Send + Sync + 'static,
    {
        Self::start_with_reader(on_conn, SystemOrigDstPort)
    }

    pub fn start_with_reader<F, R>(on_conn: F, reader: R) -> io::Result<Self>
    where
        F: Fn(HandshakeEvent) + Send + Sync + 'static,
        R: OrigDstPortReader + 'static,
    {
        let callback: Arc<dyn Fn(HandshakeEvent) + Send + Sync + 'static> = Arc::new(on_conn);
        let reader: Arc<dyn OrigDstPortReader> = Arc::new(reader);
        let (trap4, trap6, trap_port) = listen_pair()?;
        let (scan4, scan6, scan_port) = match listen_pair() {
            Ok(pair) => pair,
            Err(err) => {
                drop(trap4);
                drop(trap6);
                return Err(err);
            }
        };
        let ports = RedirPorts {
            trap: trap_port,
            scan: scan_port,
        };

        let mut listeners = vec![(trap4, HandshakeKind::Trap), (scan4, HandshakeKind::Scan)];
        if let Some(v6) = trap6 {
            listeners.push((v6, HandshakeKind::Trap));
        }
        if let Some(v6) = scan6 {
            listeners.push((v6, HandshakeKind::Scan));
        }
        let sockets: Vec<Arc<TcpListener>> = listeners
            .iter()
            .map(|(listener, _)| Arc::clone(listener))
            .collect();
        let running = Arc::new(AtomicBool::new(true));
        let threads: Vec<JoinHandle<()>> = listeners
            .into_iter()
            .map(|(listener, kind)| {
                let running = Arc::clone(&running);
                let reader = Arc::clone(&reader);
                let callback = Arc::clone(&callback);
                thread::spawn(move || serve(listener, kind, running, reader, callback))
            })
            .collect();

        Ok(Self {
            ports,
            running,
            sockets: Mutex::new(sockets),
            threads: Mutex::new(threads),
        })
    }

    pub fn ports(&self) -> RedirPorts {
        self.ports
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

impl Drop for HandshakeListener {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakePort(u16);

    impl OrigDstPortReader for FakePort {
        fn port(&self, _stream: &TcpStream) -> u16 {
            self.0
        }
    }

    fn wait_for(events: &Mutex<Vec<HandshakeEvent>>, count: usize) -> Vec<HandshakeEvent> {
        for _ in 0..500 {
            let snapshot = events.lock().unwrap().clone();
            if snapshot.len() >= count {
                return snapshot;
            }
            thread::sleep(Duration::from_millis(10));
        }
        events.lock().unwrap().clone()
    }

    #[test]
    fn system_reader_handles_unredirected_connection() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let port = SystemOrigDstPort.port(&client);
        // Linux 的 conntrack 即使没有 REDIRECT 也可能返回真实目的端口；读不到时仍按 Go 返回 0。
        #[cfg(target_os = "linux")]
        assert!(
            port == 0 || port == addr.port(),
            "unexpected original port {port}"
        );
        #[cfg(not(target_os = "linux"))]
        assert_eq!(port, 0);
        drop(server);
        drop(client);
    }

    fn connect_or_rst(addr: SocketAddr) -> io::Result<Option<TcpStream>> {
        match TcpStream::connect(addr) {
            Ok(stream) => Ok(Some(stream)),
            // Linux 上 SO_LINGER 0 的 RST 可能先于拨号确认到达，Go 版同样接受这一结果。
            Err(err) if err.kind() == ErrorKind::ConnectionReset => Ok(None),
            Err(err) => Err(err),
        }
    }

    #[test]
    fn listen_pair_uses_same_port_for_ipv4_and_ipv6() {
        let (v4, v6, port) = listen_pair().unwrap();
        assert!(port > 0);
        assert_eq!(v4.local_addr().unwrap().port(), port);
        if let Some(v6) = v6 {
            assert_eq!(v6.local_addr().unwrap().port(), port);
        }
    }

    #[test]
    fn listener_reports_connected_sources_and_closes_with_rst() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let listener = HandshakeListener::start_with_reader(
            move |event| sink.lock().unwrap().push(event),
            FakePort(4321),
        )
        .unwrap();
        let ports = listener.ports();
        assert!(ports.ok());
        assert_ne!(ports.trap, ports.scan);

        let v4 = connect_or_rst(SocketAddr::from((Ipv4Addr::LOCALHOST, ports.trap)))
            .expect("IPv4 握手连接失败");
        let v6 = connect_or_rst(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), ports.scan));
        let has_v6 = matches!(v6, Ok(Some(_)));

        let got = wait_for(&events, if has_v6 { 2 } else { 1 });
        let trap = got
            .iter()
            .find(|event| event.kind == HandshakeKind::Trap)
            .expect("应收到诱饵端口连接");
        assert_eq!(trap.addr, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(trap.port, 4321);
        if has_v6 {
            let scan = got
                .iter()
                .find(|event| event.kind == HandshakeKind::Scan)
                .expect("应收到扫描检测连接");
            assert_eq!(scan.addr, IpAddr::V6(Ipv6Addr::LOCALHOST));
            assert_eq!(scan.port, 4321);
        }
        drop(v4);
        drop(v6.ok().flatten());

        listener.stop();
        listener.wait();
        assert!(!events.lock().unwrap().is_empty());
    }
}
