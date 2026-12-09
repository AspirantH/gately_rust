use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Debug, Default)]
pub struct Registry {
    ports: Mutex<HashMap<u16, String>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, port: u16, owner: &str) {
        if let Ok(mut ports) = self.ports.lock() {
            ports.insert(port, owner.to_string());
        }
    }

    pub fn hold(&self, host: &str, port: u16, owner: &str) {
        let _ = host;
        self.set(port, owner);
    }

    pub fn clear_owner(&self, owner: &str) {
        if let Ok(mut ports) = self.ports.lock() {
            ports.retain(|_, v| v != owner);
        }
    }

    pub fn owner(&self, port: u16) -> Option<String> {
        self.ports.lock().ok()?.get(&port).cloned()
    }

    pub fn ports(&self) -> Vec<u16> {
        let mut out: Vec<u16> = match self.ports.lock() {
            Ok(ports) => ports.keys().copied().collect(),
            Err(_) => return Vec::new(),
        };
        out.sort_unstable();
        out
    }
}

/// 从监听地址提取端口，支持 `:16680`、`0.0.0.0:16680`、`[::]:16680`。
pub fn listen_port(listen: &str) -> Option<u16> {
    let (_, port) = listen.rsplit_once(':')?;
    port.parse().ok()
}

/// 管理端口集合，用于诱饵端口避让。
pub fn admin_ports(listen: &str, https_listen: &str) -> Vec<u16> {
    [listen, https_listen]
        .iter()
        .filter_map(|s| listen_port(s))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{admin_ports, listen_port, Registry};

    #[test]
    fn parses_listen_addresses() {
        assert_eq!(listen_port(":16680"), Some(16680));
        assert_eq!(listen_port("[::]:8443"), Some(8443));
        assert_eq!(admin_ports(":16680", ":16443"), vec![16680, 16443]);
    }

    #[test]
    fn tracks_ports_by_owner() {
        let reg = Registry::new();
        reg.hold("127.0.0.1", 7001, "frp");
        reg.set(7002, "webservice");
        assert_eq!(reg.ports(), vec![7001, 7002]);
        reg.clear_owner("frp");
        assert_eq!(reg.ports(), vec![7002]);
    }
}
