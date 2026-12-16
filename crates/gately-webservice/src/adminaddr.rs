//! 管理后台与 Web 服务监听地址登记，对应 Go `internal/httpx/adminlisten.go`。
//!
//! 站点反代到本实例后台或另一个 Web 监听器时需要识别“实际监听地址”：
//! 通配地址按本机地址匹配，具体地址按原值匹配。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Mutex, OnceLock};

#[derive(Default)]
struct Registry {
    admin: Vec<(IpAddr, u16)>,
    web: HashMap<u64, (IpAddr, u16)>,
    next_id: u64,
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Registry::default()))
}

/// 解析 `net.Listener.Addr().String()` 形式的地址；空主机视为通配地址。
pub fn parse_listen_addr(address: &str) -> Option<(IpAddr, u16)> {
    let (host, port) = if let Some(rest) = address.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        (host, port)
    } else {
        address.rsplit_once(':')?
    };
    let port: u16 = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    let ip = if host.is_empty() {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        normalize_ip(host.parse().ok()?)
    };
    Some((ip, port))
}

fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        // Go 的 netip.Unmap 只还原 ::ffff:a.b.c.d，不会把 :: 变成 0.0.0.0。
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(v6),
        IpAddr::V6(v6) => v6.to_ipv4().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(_) => ip,
    }
}

fn local_addrs() -> &'static [IpAddr] {
    static ADDRS: OnceLock<Vec<IpAddr>> = OnceLock::new();
    ADDRS.get_or_init(|| {
        let mut addrs = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ];
        if let Ok(socket) = UdpSocket::bind("0.0.0.0:0") {
            if socket.connect("8.8.8.8:80").is_ok() {
                if let Ok(local) = socket.local_addr() {
                    addrs.push(normalize_ip(local.ip()));
                }
            }
        }
        if let Ok(socket) = UdpSocket::bind("[::]:0") {
            if socket.connect("[2001:4860:4860::8888]:80").is_ok() {
                if let Ok(local) = socket.local_addr() {
                    addrs.push(normalize_ip(local.ip()));
                }
            }
        }
        addrs.sort_by_key(|ip| ip.to_string());
        addrs.dedup();
        addrs
    })
}

fn match_listen(list: impl IntoIterator<Item = (IpAddr, u16)>, ip: IpAddr, port: u16) -> bool {
    let ip = normalize_ip(ip);
    for (listen_ip, listen_port) in list {
        if listen_port != port {
            continue;
        }
        if listen_ip.is_unspecified() {
            if ip.is_loopback() || local_addrs().contains(&ip) {
                return true;
            }
            continue;
        }
        if listen_ip == ip {
            return true;
        }
    }
    false
}

/// 登记管理后台实际监听的地址；空列表取消登记。
pub fn set_admin_listen(addresses: &[String]) {
    let list = addresses
        .iter()
        .filter_map(|address| parse_listen_addr(address))
        .collect::<Vec<_>>();
    let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
    registry.admin = list;
}

/// 判断 ip:port 是否落在本实例管理后台的监听上。
pub fn is_admin_addr(ip: IpAddr, port: u16) -> bool {
    let registry = registry().lock().unwrap_or_else(|error| error.into_inner());
    match_listen(registry.admin.iter().copied(), ip, port)
}

/// 登记一个 Web 服务监听器的实际地址，返回的 guard 离开作用域时撤销登记。
pub fn hold_web_listen(address: SocketAddr) -> Guard {
    let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
    registry.next_id = registry.next_id.wrapping_add(1);
    let id = registry.next_id;
    registry
        .web
        .insert(id, (normalize_ip(address.ip()), address.port()));
    Guard { id }
}

/// 判断 ip:port 是否落在本实例某个 Web 服务监听器上。
pub fn is_web_listen_addr(ip: IpAddr, port: u16) -> bool {
    let registry = registry().lock().unwrap_or_else(|error| error.into_inner());
    match_listen(registry.web.values().copied(), ip, port)
}

/// Web 监听地址的登记句柄；可重复调用 `release`。
pub struct Guard {
    id: u64,
}

impl Guard {
    pub fn release(self) {
        drop(self);
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let mut registry = registry().lock().unwrap_or_else(|error| error.into_inner());
        registry.web.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        hold_web_listen, is_admin_addr, is_web_listen_addr, parse_listen_addr, set_admin_listen,
    };

    #[test]
    fn parses_listen_addresses() {
        assert_eq!(
            parse_listen_addr("127.0.0.1:16680"),
            Some(("127.0.0.1".parse().unwrap(), 16680))
        );
        assert_eq!(
            parse_listen_addr("[::]:16680"),
            Some(("::".parse().unwrap(), 16680))
        );
        assert_eq!(
            parse_listen_addr(":16680"),
            Some(("::".parse().unwrap(), 16680))
        );
        assert_eq!(
            parse_listen_addr("[::ffff:127.0.0.1]:16680"),
            Some(("127.0.0.1".parse().unwrap(), 16680))
        );
        assert!(parse_listen_addr("127.0.0.1:0").is_none());
        assert!(parse_listen_addr("localhost:80").is_none());
    }

    #[test]
    fn admin_and_web_listen_match_exact_and_unspecified() {
        set_admin_listen(&["127.0.0.1:17001".into(), "[::]:17002".into()]);
        assert!(is_admin_addr("127.0.0.1".parse().unwrap(), 17001));
        assert!(!is_admin_addr("127.0.0.2".parse().unwrap(), 17001));
        assert!(is_admin_addr("127.0.0.1".parse().unwrap(), 17002));
        assert!(!is_admin_addr("203.0.113.9".parse().unwrap(), 17002));
        assert!(!is_admin_addr("127.0.0.1".parse().unwrap(), 17003));

        let guard = hold_web_listen("127.0.0.1:17004".parse().unwrap());
        assert!(is_web_listen_addr("127.0.0.1".parse().unwrap(), 17004));
        assert!(!is_web_listen_addr("127.0.0.1".parse().unwrap(), 17005));
        guard.release();
        assert!(!is_web_listen_addr("127.0.0.1".parse().unwrap(), 17004));

        set_admin_listen(&[]);
    }
}
