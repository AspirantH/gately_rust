use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Default)]
pub struct Guard {
    restricted: AtomicBool,
}

impl Guard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_restricted(&self, restricted: bool) {
        self.restricted.store(restricted, Ordering::Relaxed);
    }

    pub fn restricted(&self) -> bool {
        self.restricted.load(Ordering::Relaxed)
    }

    pub fn check(&self, addr: SocketAddr) -> Result<(), String> {
        if !self.restricted() || is_local(addr.ip()) {
            return Ok(());
        }
        Err(format!("outbound to {} is restricted", addr.ip()))
    }
}

pub fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_v4(v4),
        IpAddr::V6(v6) => is_local_v6(v6),
    }
}

fn is_local_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || o[0] == 100 && (o[1] & 0xc0) == 64 // CGNAT 100.64.0.0/10
        || o[0] == 169 && o[1] == 254
}

fn is_local_v6(ip: Ipv6Addr) -> bool {
    ip.is_loopback() || ip.is_unspecified() || ip.is_unique_local() || ip.is_unicast_link_local()
}

#[cfg(test)]
mod tests {
    use super::{is_local, Guard};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[test]
    fn treats_cgnat_as_local() {
        assert!(is_local(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_local(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!is_local(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn guard_blocks_public_only_when_restricted() {
        let guard = Guard::new();
        let public = SocketAddr::from(([8, 8, 8, 8], 443));
        let private = SocketAddr::from(([192, 168, 1, 1], 443));
        assert!(guard.check(public).is_ok());
        guard.set_restricted(true);
        assert!(guard.check(public).is_err());
        assert!(guard.check(private).is_ok());
    }
}
