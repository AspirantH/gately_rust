//! 端口转发的配置模型与校验，对应 Go `internal/modules/portforward/config.go`。

use gately_iplist::Access;
use serde::{Deserialize, Serialize};

pub const DEFAULT_FIRST_DATA_TIMEOUT: i64 = 60;
pub const MAX_FIRST_DATA_TIMEOUT: i64 = 3600;
pub const MAX_GROUP_LEN: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AccessView {
    pub ip_mode: String,
    pub ip_list: Vec<String>,
    pub ip_sets: Vec<String>,
    pub ip_deny_list: Vec<String>,
    pub ip_deny_sets: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub knock: String,
}

impl AccessView {
    pub fn from_access(access: &Access) -> Self {
        Self {
            ip_mode: access.ip_mode.clone(),
            ip_list: access.ip_list.clone(),
            ip_sets: access.ip_sets.clone(),
            ip_deny_list: access.ip_deny_list.clone(),
            ip_deny_sets: access.ip_deny_sets.clone(),
            knock: access.knock.clone(),
        }
    }

    pub fn to_access(&self) -> Access {
        Access {
            ip_mode: self.ip_mode.clone(),
            ip_list: self.ip_list.clone(),
            ip_sets: self.ip_sets.clone(),
            ip_deny_list: self.ip_deny_list.clone(),
            ip_deny_sets: self.ip_deny_sets.clone(),
            knock: self.knock.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub enable: bool,
    pub default_max_connections: usize,
    pub default_max_conns_per_source: usize,
    pub per_source_exempt: Vec<String>,
    pub default_udp_session_timeout: i64,
    pub max_udp_sessions: usize,
    pub dial_timeout: i64,
    pub first_data_timeout: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: true,
            default_max_connections: 256,
            default_max_conns_per_source: 0,
            per_source_exempt: Vec::new(),
            default_udp_session_timeout: 60,
            max_udp_sessions: 1024,
            dial_timeout: 5,
            first_data_timeout: DEFAULT_FIRST_DATA_TIMEOUT,
        }
    }
}

impl Settings {
    pub fn normalize(&mut self) {
        let defaults = Self::default();
        if self.default_max_connections == 0 {
            self.default_max_connections = defaults.default_max_connections;
        }
        if self.default_udp_session_timeout <= 0 {
            self.default_udp_session_timeout = defaults.default_udp_session_timeout;
        }
        if self.max_udp_sessions == 0 {
            self.max_udp_sessions = defaults.max_udp_sessions;
        }
        if self.dial_timeout <= 0 {
            self.dial_timeout = defaults.dial_timeout;
        }
        if self.first_data_timeout <= 0 {
            self.first_data_timeout = defaults.first_data_timeout;
        }
        self.first_data_timeout = self.first_data_timeout.min(MAX_FIRST_DATA_TIMEOUT);
        let mut exempt = Vec::new();
        for value in &self.per_source_exempt {
            let value = value.trim();
            if !value.is_empty() && !exempt.iter().any(|item: &String| item == value) {
                exempt.push(value.to_owned());
            }
        }
        self.per_source_exempt = exempt;
    }

    pub fn validate(&self) -> Result<(), String> {
        for value in &self.per_source_exempt {
            if gately_l4proxy::parse_exempt(std::slice::from_ref(value)).is_err() {
                return Err(format!("不受单来源限制的来源 {value:?} 不是 IP 或 CIDR"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Rule {
    pub key: String,
    pub name: String,
    pub enable: bool,
    pub group: String,
    pub protocols: Vec<String>,
    pub listen_address: String,
    pub listen_ports: String,
    pub auto_firewall: bool,
    pub target_addresses: Vec<String>,
    pub target_ports: String,
    pub max_connections: i64,
    pub max_conns_per_source: i64,
    pub udp_session_timeout: i64,
    pub proxy_protocol: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub upstream_proxy: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mode: String,
    #[serde(flatten)]
    pub access: AccessView,
    pub remark: String,
}

impl Rule {
    pub fn to_access(&self) -> Access {
        self.access.to_access()
    }

    pub fn from_access(&mut self, access: &Access) {
        self.access = AccessView::from_access(access);
    }

    pub fn validate_mut(&mut self) -> Result<(), String> {
        self.name = self.name.trim().to_owned();
        self.group = self.group.trim().to_owned();
        if self.group.chars().count() > MAX_GROUP_LEN {
            return Err(format!("分组名称不能超过 {MAX_GROUP_LEN} 个字符"));
        }
        self.listen_address = self
            .listen_address
            .trim()
            .trim_matches(['[', ']'])
            .to_owned();
        if self.protocols.is_empty() {
            return Err("至少选择一种协议".into());
        }
        let mut seen = Vec::new();
        for protocol in &self.protocols {
            if !matches!(
                protocol.as_str(),
                "tcp" | "tcp4" | "tcp6" | "udp" | "udp4" | "udp6"
            ) {
                return Err(format!("不支持的协议 {protocol:?}"));
            }
            if seen.iter().any(|item: &String| item == protocol) {
                return Err(format!("协议 {protocol:?} 重复"));
            }
            seen.push(protocol.clone());
        }
        if !self.listen_address.is_empty()
            && self.listen_address.parse::<std::net::IpAddr>().is_err()
        {
            return Err(format!("监听地址 {:?} 不是有效 IP", self.listen_address));
        }
        let (targets, port) = gately_l4proxy::split_targets(&self.target_addresses)?;
        self.target_ports = gately_l4proxy::merge_target_ports(&self.target_ports, port)?;
        self.target_addresses = targets;
        gately_l4proxy::map_ports(&self.listen_ports, &self.target_ports)?;
        gately_l4proxy::validate_proxy_protocol(&self.proxy_protocol)?;
        crate::proxy::prepare(&mut self.upstream_proxy)?;
        if !self.mode.is_empty() {
            return Err("SNI 与协议分流规则已移到「协议分流」模块，请在那里添加".into());
        }
        if self.target_addresses.is_empty() {
            return Err("至少填写一个目标地址".into());
        }
        if self.max_connections < 0 || self.max_conns_per_source < 0 || self.udp_session_timeout < 0
        {
            return Err("连接数与超时不能为负数".into());
        }
        self.access
            .to_access()
            .normalize()
            .map_err(|error| error.0)?;
        Ok(())
    }

    pub fn label(&self) -> String {
        if self.name.is_empty() {
            self.listen_ports.clone()
        } else {
            self.name.clone()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileConfig {
    pub settings: Settings,
    pub rules: Vec<Rule>,
}
