//! RFC 5389 Binding 请求/响应的最小实现，以及供测试使用的本地 fake STUN server。

use serde::{Deserialize, Serialize};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const HEADER_SIZE: usize = 20;
pub const MAGIC_COOKIE: u32 = 0x2112_A442;
const TYPE_BINDING_REQUEST: u16 = 0x0001;
const TYPE_BINDING_RESPONSE: u16 = 0x0101;
const TYPE_BINDING_ERROR: u16 = 0x0111;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_CHANGE_REQUEST: u16 = 0x0003;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_XOR_MAPPED_ADDRESS_OLD: u16 = 0x8020;
const MAX_MESSAGE_SIZE: usize = 2048;

static TX_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 96 位 STUN 事务 ID。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TxId(pub [u8; 12]);

fn new_tx_id() -> TxId {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let counter = TX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut id = [0u8; 12];
    id[..8].copy_from_slice(&nanos.to_be_bytes());
    id[8..].copy_from_slice(&counter.to_be_bytes()[4..]);
    TxId(id)
}

fn put_u16(buf: &mut [u8], value: u16) {
    buf[..2].copy_from_slice(&value.to_be_bytes());
}

fn put_u32(buf: &mut [u8], value: u32) {
    buf[..4].copy_from_slice(&value.to_be_bytes());
}

fn get_u16(buf: &[u8]) -> u16 {
    u16::from_be_bytes([buf[0], buf[1]])
}

fn get_u32(buf: &[u8]) -> u32 {
    u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])
}

/// 生成 Binding 请求；`change_ip`/`change_port` 对应 RFC 5780 CHANGE-REQUEST。
pub fn new_binding_request_with_change(change_ip: bool, change_port: bool) -> (Vec<u8>, TxId) {
    let id = new_tx_id();
    let mut message = vec![0u8; HEADER_SIZE];
    put_u16(&mut message[0..], TYPE_BINDING_REQUEST);
    put_u32(&mut message[4..], MAGIC_COOKIE);
    message[8..20].copy_from_slice(&id.0);
    if change_ip || change_port {
        let flags: u32 = u32::from(change_ip) | (u32::from(change_port) << 1);
        let mut attr = [0u8; 8];
        put_u16(&mut attr[0..], ATTR_CHANGE_REQUEST);
        put_u16(&mut attr[2..], 4);
        put_u32(&mut attr[4..], flags);
        message.extend_from_slice(&attr);
        put_u16(&mut message[2..], 8);
    }
    (message, id)
}

pub fn new_binding_request() -> (Vec<u8>, TxId) {
    new_binding_request_with_change(false, false)
}

/// 粗略判断数据是否为 STUN 消息，用于 UDP 收包分流。
pub fn is_message(bytes: &[u8]) -> bool {
    bytes.len() >= HEADER_SIZE && bytes[0] & 0xC0 == 0 && get_u32(&bytes[4..]) == MAGIC_COOKIE
}

pub fn message_tx_id(bytes: &[u8]) -> Option<TxId> {
    if !is_message(bytes) {
        return None;
    }
    let mut id = [0u8; 12];
    id.copy_from_slice(&bytes[8..20]);
    Some(TxId(id))
}

/// 解析 Binding 成功响应；XOR-MAPPED-ADDRESS 优先于 MAPPED-ADDRESS。
pub fn parse_binding_response(bytes: &[u8], want: TxId) -> Result<SocketAddr, String> {
    if !is_message(bytes) {
        return Err("不是 STUN 消息".into());
    }
    let msg_type = get_u16(&bytes[0..]);
    let length = get_u16(&bytes[2..]) as usize;
    if HEADER_SIZE + length > bytes.len() {
        return Err("STUN 消息长度不完整".into());
    }
    if message_tx_id(bytes) != Some(want) {
        return Err("事务 ID 不匹配".into());
    }
    if msg_type == TYPE_BINDING_ERROR {
        return Err("服务器返回 Binding 错误响应".into());
    }
    if msg_type != TYPE_BINDING_RESPONSE {
        return Err(format!("意外的消息类型 0x{msg_type:04x}"));
    }
    let xor_key = &bytes[4..20];
    let mut mapped = None;
    let mut attrs = &bytes[HEADER_SIZE..HEADER_SIZE + length];
    while attrs.len() >= 4 {
        let kind = get_u16(&attrs[0..]);
        let attr_len = get_u16(&attrs[2..]) as usize;
        if 4 + attr_len > attrs.len() {
            break;
        }
        let value = &attrs[4..4 + attr_len];
        match kind {
            ATTR_XOR_MAPPED_ADDRESS | ATTR_XOR_MAPPED_ADDRESS_OLD => {
                if let Ok(addr) = decode_address(value, true, Some(xor_key)) {
                    return Ok(addr);
                }
            }
            ATTR_MAPPED_ADDRESS => {
                if let Ok(addr) = decode_address(value, false, None) {
                    mapped = Some(addr);
                }
            }
            _ => {}
        }
        let step = 4 + ((attr_len + 3) & !3);
        if step > attrs.len() {
            break;
        }
        attrs = &attrs[step..];
    }
    mapped.ok_or_else(|| "响应中没有映射地址".into())
}

fn decode_address(value: &[u8], xor: bool, xor_key: Option<&[u8]>) -> Result<SocketAddr, String> {
    if value.len() < 8 {
        return Err("地址属性过短".into());
    }
    let family = value[1];
    let mut port = get_u16(&value[2..]);
    if xor {
        port ^= (MAGIC_COOKIE >> 16) as u16;
    }
    let ip = match family {
        0x01 => {
            let mut bytes = [0u8; 4];
            bytes.copy_from_slice(&value[4..8]);
            if xor {
                let key = xor_key.ok_or_else(|| "缺少 XOR 密钥".to_string())?;
                for (index, byte) in bytes.iter_mut().enumerate() {
                    *byte ^= key[index];
                }
            }
            IpAddr::V4(Ipv4Addr::from(bytes))
        }
        0x02 => {
            if value.len() < 20 {
                return Err("IPv6 地址属性过短".into());
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&value[4..20]);
            if xor {
                let key = xor_key.ok_or_else(|| "缺少 XOR 密钥".to_string())?;
                for (index, byte) in bytes.iter_mut().enumerate() {
                    *byte ^= key[index];
                }
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        other => return Err(format!("未知地址族 {other}")),
    };
    Ok(SocketAddr::new(ip, port))
}

/// 构造带 XOR-MAPPED-ADDRESS 的成功响应，供 fake server 与测试使用。
pub fn encode_binding_response(id: TxId, addr: SocketAddr) -> Vec<u8> {
    let ip: IpAddr = match addr.ip() {
        IpAddr::V4(ip) => IpAddr::V4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4() {
            Some(ip) => IpAddr::V4(ip),
            None => IpAddr::V6(ip),
        },
    };
    let mut key = [0u8; 16];
    key[..4].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    key[4..].copy_from_slice(&id.0);
    let (family, raw): (u8, Vec<u8>) = match ip {
        IpAddr::V4(ip) => (0x01, ip.octets().to_vec()),
        IpAddr::V6(ip) => (0x02, ip.octets().to_vec()),
    };
    let mut value = vec![0u8; 4 + raw.len()];
    value[1] = family;
    put_u16(&mut value[2..], addr.port() ^ (MAGIC_COOKIE >> 16) as u16);
    for (index, byte) in raw.iter().enumerate() {
        value[4 + index] = byte ^ key[index];
    }
    let mut message = vec![0u8; HEADER_SIZE + 4 + value.len()];
    put_u16(&mut message[0..], TYPE_BINDING_RESPONSE);
    put_u16(&mut message[2..], (4 + value.len()) as u16);
    put_u32(&mut message[4..], MAGIC_COOKIE);
    message[8..20].copy_from_slice(&id.0);
    put_u16(&mut message[20..], ATTR_XOR_MAPPED_ADDRESS);
    put_u16(&mut message[22..], value.len() as u16);
    message[24..].copy_from_slice(&value);
    message
}

/// 从流式连接中读取一条完整 STUN 消息。
pub fn read_message<R: Read>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut head = [0u8; HEADER_SIZE];
    reader
        .read_exact(&mut head)
        .map_err(|error| error.to_string())?;
    if !is_message(&head) {
        return Err("对端返回的不是 STUN 消息".into());
    }
    let length = get_u16(&head[2..]) as usize;
    if HEADER_SIZE + length > MAX_MESSAGE_SIZE {
        return Err("STUN 消息过长".into());
    }
    let mut message = vec![0u8; HEADER_SIZE + length];
    message[..HEADER_SIZE].copy_from_slice(&head);
    reader
        .read_exact(&mut message[HEADER_SIZE..])
        .map_err(|error| error.to_string())?;
    Ok(message)
}

/// 在已建立的 TCP 连接上执行一次 Binding。
pub fn binding_tcp(conn: &mut TcpStream) -> Result<SocketAddr, String> {
    let (request, id) = new_binding_request();
    conn.write_all(&request)
        .map_err(|error| error.to_string())?;
    let response = read_message(conn)?;
    parse_binding_response(&response, id)
}

/// 判断响应是否来自与请求目标不同的地址（CHANGE-REQUEST 的效果）。
pub fn response_address_changed(source: SocketAddr, server: SocketAddr) -> bool {
    source != server
}

type MapFn = Arc<dyn Fn(SocketAddr) -> SocketAddr + Send + Sync>;

/// 同时监听 TCP 与 UDP 的最小 STUN server，地址可被测试改写以模拟 NAT 映射变化。
pub struct FakeStun {
    addr: SocketAddr,
    tcp: TcpListener,
    udp: UdpSocket,
    map: Arc<Mutex<Option<MapFn>>>,
    stop: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl FakeStun {
    pub fn bind() -> std::io::Result<Self> {
        let tcp = TcpListener::bind("127.0.0.1:0")?;
        let addr = tcp.local_addr()?;
        let udp = UdpSocket::bind(addr)?;
        udp.set_read_timeout(Some(Duration::from_millis(100)))?;
        let map = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let accept = tcp.try_clone()?;
        accept.set_nonblocking(true)?;
        let udp_clone = udp.try_clone()?;
        let map_tcp = Arc::clone(&map);
        let stop_tcp = Arc::clone(&stop);
        let server_tcp = thread::spawn(move || loop {
            if stop_tcp.load(Ordering::Relaxed) {
                return;
            }
            let mut stream = match accept.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                Err(_) => return,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let map = Arc::clone(&map_tcp);
            let stop = Arc::clone(&stop_tcp);
            thread::spawn(move || loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let Ok(msg) = read_message(&mut stream) else {
                    return;
                };
                if get_u16(&msg[0..]) != TYPE_BINDING_REQUEST {
                    return;
                }
                let id = match message_tx_id(&msg) {
                    Some(id) => id,
                    None => continue,
                };
                let observed = match stream.peer_addr() {
                    Ok(addr) => mapped_addr(&map, addr),
                    Err(_) => return,
                };
                if stream
                    .write_all(&encode_binding_response(id, observed))
                    .is_err()
                {
                    return;
                }
            });
        });
        let map_udp = Arc::clone(&map);
        let stop_udp = Arc::clone(&stop);
        let server_udp = thread::spawn(move || {
            let mut buf = [0u8; MAX_MESSAGE_SIZE];
            while !stop_udp.load(Ordering::Relaxed) {
                let Ok((size, peer)) = udp_clone.recv_from(&mut buf) else {
                    continue;
                };
                let msg = &buf[..size];
                if !is_message(msg) || get_u16(&msg[0..]) != TYPE_BINDING_REQUEST {
                    continue;
                }
                let Some(id) = message_tx_id(msg) else {
                    continue;
                };
                let observed = mapped_addr(&map_udp, peer);
                let response = encode_binding_response(id, observed);
                let _ = udp_clone.send_to(&response, peer);
            }
        });
        Ok(Self {
            addr,
            tcp,
            udp,
            map,
            stop,
            threads: Mutex::new(vec![server_tcp, server_udp]),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn set_map_addr<F>(&self, function: F)
    where
        F: Fn(SocketAddr) -> SocketAddr + Send + Sync + 'static,
    {
        *self.map.lock().unwrap() = Some(Arc::new(function));
    }

    pub fn close(&self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.tcp.set_nonblocking(true);
        let _ = self.udp.set_nonblocking(true);
        if let Ok(mut threads) = self.threads.lock() {
            for thread in threads.drain(..) {
                let _ = thread.join();
            }
        }
    }
}

fn mapped_addr(map: &Mutex<Option<MapFn>>, observed: SocketAddr) -> SocketAddr {
    let guard = map.lock().unwrap();
    match guard.as_ref() {
        Some(function) => function(observed),
        None => observed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn encodes_request_and_change_request() {
        let (request, id) = new_binding_request();
        assert_eq!(request.len(), HEADER_SIZE);
        assert_eq!(get_u16(&request[0..]), TYPE_BINDING_REQUEST);
        assert_eq!(get_u32(&request[4..]), MAGIC_COOKIE);
        assert_eq!(message_tx_id(&request), Some(id));

        let (request, _) = new_binding_request_with_change(true, false);
        assert_eq!(request.len(), HEADER_SIZE + 8);
        assert_eq!(get_u16(&request[20..]), ATTR_CHANGE_REQUEST);
        assert_eq!(get_u32(&request[24..]), 1);
    }

    #[test]
    fn parses_xor_and_mapped_addresses() {
        let id = TxId([0x11; 12]);
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 40_000);
        let response = encode_binding_response(id, addr);
        assert_eq!(parse_binding_response(&response, id).unwrap(), addr);
        assert!(parse_binding_response(&response, TxId([0x22; 12])).is_err());

        let mut mapped = vec![0u8; HEADER_SIZE + 12];
        put_u16(&mut mapped[0..], TYPE_BINDING_RESPONSE);
        put_u16(&mut mapped[2..], 12);
        put_u32(&mut mapped[4..], MAGIC_COOKIE);
        mapped[8..20].copy_from_slice(&id.0);
        put_u16(&mut mapped[20..], ATTR_MAPPED_ADDRESS);
        put_u16(&mut mapped[22..], 8);
        mapped[24] = 0;
        mapped[25] = 0x01;
        put_u16(&mut mapped[26..], 4455);
        mapped[28..32].copy_from_slice(&[192, 0, 2, 7]);
        let parsed = parse_binding_response(&mapped, id).unwrap();
        assert_eq!(parsed.to_string(), "192.0.2.7:4455");

        let mut error = response.clone();
        put_u16(&mut error[0..], TYPE_BINDING_ERROR);
        assert!(parse_binding_response(&error, id).is_err());
    }

    #[test]
    fn detects_response_address_change() {
        let server: SocketAddr = "127.0.0.1:3478".parse().unwrap();
        assert!(!response_address_changed(server, server));
        assert!(response_address_changed(
            "127.0.0.2:3478".parse().unwrap(),
            server
        ));
        assert!(response_address_changed(
            "127.0.0.1:3479".parse().unwrap(),
            server
        ));
    }

    #[test]
    fn fake_server_answers_tcp_and_udp() {
        let server = FakeStun::bind().unwrap();
        let mut tcp = TcpStream::connect(server.addr()).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        assert_eq!(
            binding_tcp(&mut tcp).unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (request, id) = new_binding_request();
        socket.send_to(&request, server.addr()).unwrap();
        let mut buf = [0u8; 512];
        let (size, from) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(from, server.addr());
        assert_eq!(
            parse_binding_response(&buf[..size], id).unwrap().ip(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );

        server.set_map_addr(|_| "203.0.113.9:40000".parse().unwrap());
        let (request, id) = new_binding_request();
        socket.send_to(&request, server.addr()).unwrap();
        let (size, _) = socket.recv_from(&mut buf).unwrap();
        assert_eq!(
            parse_binding_response(&buf[..size], id)
                .unwrap()
                .to_string(),
            "203.0.113.9:40000"
        );
        server.close();
    }
}
