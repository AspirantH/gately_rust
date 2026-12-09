#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Port {
    pub protocol: String,
    pub port: u16,
}

impl Port {
    pub fn tcp(port: u16) -> Self {
        Self {
            protocol: "tcp".into(),
            port,
        }
    }

    pub fn udp(port: u16) -> Self {
        Self {
            protocol: "udp".into(),
            port,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface(pub String);

impl Interface {
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Nftables,
    Iptables,
    Firewalld,
}

/// 后续按 Go 版 Group 实现异步 want/status/clear 和 30 秒对账。
#[derive(Debug, Default)]
pub struct Group {
    prefix: String,
}

impl Group {
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
        }
    }

    pub fn prefix(&self) -> &str {
        &self.prefix
    }
}
