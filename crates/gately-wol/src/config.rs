//! 网络唤醒设备的配置模型、默认值、校验与魔术包构造。

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};

pub const SECRET_MASK: &str = "********";
pub const MODE_SSH: &str = "ssh";
pub const MODE_AGENT: &str = "agent";
pub const MODE_HTTP: &str = "http";
const MAX_GROUP_LEN: usize = 64;
const MAX_COMMAND_LEN: usize = 1024;

static TOKEN_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HttpAction {
    pub method: String,
    pub url: String,
    pub headers: Vec<String>,
    pub body: String,
    pub insecure: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BemfaSettings {
    pub enable: bool,
    /// 巴法云私钥；接口输出脱敏，提交占位符时沿用旧值。
    pub uid: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Device {
    pub key: String,
    pub name: String,
    pub group: String,
    pub macs: Vec<String>,
    pub broadcast_ips: Vec<String>,
    pub port: u16,
    pub repeat: i32,
    pub check_addr: String,
    pub shutdown_mode: String,
    pub shutdown_conn: String,
    pub shutdown_command: String,
    pub agent_token: String,
    pub shutdown_http: HttpAction,
    pub bemfa_topic: String,
    pub remark: String,
    pub enable: bool,
}

impl Default for Device {
    fn default() -> Self {
        Self {
            key: String::new(),
            name: String::new(),
            group: String::new(),
            macs: Vec::new(),
            broadcast_ips: Vec::new(),
            port: 9,
            repeat: 3,
            check_addr: String::new(),
            shutdown_mode: String::new(),
            shutdown_conn: String::new(),
            shutdown_command: String::new(),
            agent_token: String::new(),
            shutdown_http: HttpAction::default(),
            bemfa_topic: String::new(),
            remark: String::new(),
            enable: true,
        }
    }
}

impl Device {
    /// 补全旧配置与留空参数，不做校验。
    pub fn fill_defaults(&mut self) {
        self.normalize_mode();
        if self.port == 0 {
            self.port = 9;
        }
        if self.repeat <= 0 {
            self.repeat = 3;
        } else if self.repeat > 20 {
            self.repeat = 20;
        }
        if self.shutdown_mode == MODE_HTTP && self.shutdown_http.method.is_empty() {
            self.shutdown_http.method = if self.shutdown_http.body.is_empty() {
                "GET".into()
            } else {
                "POST".into()
            };
        }
    }

    /// 旧配置只填了 SSH 连接时视为 ssh 方式。
    pub fn normalize_mode(&mut self) {
        self.shutdown_mode = self.shutdown_mode.trim().to_string();
        if self.shutdown_mode.is_empty() && !self.shutdown_conn.trim().is_empty() {
            self.shutdown_mode = MODE_SSH.into();
        }
    }

    /// 校验并规范化设备，同时清理与当前关机方式无关的字段。
    pub fn validate(&mut self) -> Result<(), String> {
        self.fill_defaults();
        self.group = self.group.trim().to_string();
        if self.group.chars().count() > MAX_GROUP_LEN {
            return Err("分组名称过长".into());
        }
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            return Err("设备名称不能为空".into());
        }
        let mut macs = Vec::new();
        for mac in &self.macs {
            let mac = parse_mac(mac)?;
            if !macs.contains(&mac) {
                macs.push(mac);
            }
        }
        if macs.is_empty() {
            return Err("至少填写一个 MAC 地址".into());
        }
        self.macs = macs;
        let mut broadcasts = Vec::new();
        for ip in &self.broadcast_ips {
            let ip = ip.trim();
            if ip.is_empty() {
                continue;
            }
            if ip.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(format!("广播地址 {ip} 不是 IPv4"));
            }
            broadcasts.push(ip.to_string());
        }
        self.broadcast_ips = broadcasts;
        if self.port == 0 {
            return Err("端口无效".into());
        }
        self.check_addr = self.check_addr.trim().to_string();
        if !self.check_addr.is_empty() && !valid_host_port(&self.check_addr) {
            return Err("在线探测地址格式应为 主机:端口".into());
        }
        self.validate_shutdown()?;
        self.bemfa_topic = self.bemfa_topic.trim().to_string();
        if !self.bemfa_topic.is_empty() && !valid_topic(&self.bemfa_topic) {
            return Err("巴法云主题只能包含字母、数字、下划线与连字符，且不超过 64 个字符".into());
        }
        self.remark = self.remark.trim().to_string();
        self.enable = true;
        Ok(())
    }

    fn validate_shutdown(&mut self) -> Result<(), String> {
        self.normalize_mode();
        self.shutdown_conn = self.shutdown_conn.trim().to_string();
        self.shutdown_command = self.shutdown_command.trim().to_string();
        if self.shutdown_mode != MODE_SSH {
            self.shutdown_conn.clear();
            self.shutdown_command.clear();
        }
        if self.shutdown_mode != MODE_AGENT {
            self.agent_token.clear();
        }
        if self.shutdown_mode != MODE_HTTP {
            self.shutdown_http = HttpAction::default();
        }
        match self.shutdown_mode.as_str() {
            "" => Ok(()),
            MODE_SSH => {
                if self.shutdown_conn.is_empty() {
                    return Err("请选择关机使用的 SSH 连接".into());
                }
                if self.shutdown_command.is_empty() {
                    return Err("请填写关机命令".into());
                }
                if self.shutdown_command.len() > MAX_COMMAND_LEN
                    || self.shutdown_command.contains(['\r', '\n', '\0'])
                {
                    return Err("关机命令只能是一行，且不超过 1024 个字符".into());
                }
                Ok(())
            }
            MODE_AGENT => {
                if self.agent_token.is_empty() || self.agent_token == SECRET_MASK {
                    self.agent_token = new_agent_token();
                } else if !valid_agent_token(&self.agent_token) {
                    return Err("客户端凭据格式无效，请重新生成".into());
                }
                Ok(())
            }
            MODE_HTTP => {
                if self.shutdown_http.url.is_empty() {
                    return Err("请填写 HTTP 请求地址".into());
                }
                Ok(())
            }
            other => Err(format!("不支持的关机方式 {other}")),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FileConfig {
    pub devices: Vec<Device>,
    pub bemfa: BemfaSettings,
}

/// 解析 MAC 地址并统一为小写冒号分隔形式。
pub fn parse_mac(value: &str) -> Result<String, String> {
    let normalized = value.trim().to_ascii_lowercase();
    let raw = if normalized.contains(':') || normalized.contains('-') || normalized.contains('.') {
        normalized
            .split([':', '-', '.'])
            .collect::<Vec<_>>()
            .join("")
    } else {
        normalized
    };
    if raw.len() != 12 || !raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("无效的 MAC 地址 {value}"));
    }
    let parts: Vec<String> = raw
        .as_bytes()
        .chunks(2)
        .map(|pair| String::from_utf8_lossy(pair).to_string())
        .collect();
    Ok(parts.join(":"))
}

/// 魔术包：6 字节 0xFF 后跟 16 次 MAC。
pub fn magic_packet(mac: &str) -> Result<Vec<u8>, String> {
    let normalized = parse_mac(mac)?;
    let hw: Vec<u8> = normalized
        .split(':')
        .map(|part| u8::from_str_radix(part, 16).unwrap_or(0))
        .collect();
    if hw.len() != 6 {
        return Err(format!("无效的 MAC 地址 {mac}"));
    }
    let mut packet = Vec::with_capacity(102);
    packet.extend([0xff; 6]);
    for _ in 0..16 {
        packet.extend_from_slice(&hw);
    }
    Ok(packet)
}

/// 客户端凭据为 32～128 位小写十六进制字符。
pub fn valid_agent_token(token: &str) -> bool {
    (32..=128).contains(&token.len())
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// 非密码学随机源：用时间与计数器生成 64 位十六进制凭据，避免引入额外依赖。
pub fn new_agent_token() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let counter = TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{now:016x}{counter:016x}")
}

pub fn valid_topic(topic: &str) -> bool {
    !topic.is_empty()
        && topic.len() <= 64
        && topic
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

pub fn mask(value: &str) -> String {
    if value.is_empty() {
        String::new()
    } else {
        SECRET_MASK.to_string()
    }
}

pub fn keep_secret(old: &str, updated: &mut String) {
    if updated == SECRET_MASK {
        *updated = old.to_string();
    }
}

fn valid_host_port(value: &str) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    !host.is_empty() && port.parse::<u16>().map(|port| port > 0).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_and_magic_packet() {
        assert_eq!(parse_mac("AA-BB-CC-DD-EE-FF").unwrap(), "aa:bb:cc:dd:ee:ff");
        assert_eq!(parse_mac("aabb.ccdd.eeff").unwrap(), "aa:bb:cc:dd:ee:ff");
        assert!(parse_mac("not-a-mac").is_err());
        let packet = magic_packet("aa:bb:cc:dd:ee:ff").unwrap();
        assert_eq!(packet.len(), 102);
        assert!(packet[..6].iter().all(|byte| *byte == 0xff));
        assert_eq!(&packet[6..12], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(&packet[96..102], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
    }

    #[test]
    fn device_defaults_and_validation() {
        let mut device = Device {
            name: "nas".into(),
            macs: vec!["aa:bb:cc:dd:ee:ff".into()],
            ..Device::default()
        };
        assert!(device.validate().is_ok());
        assert_eq!(device.port, 9);
        assert_eq!(device.repeat, 3);
        assert!(device.enable);
        device.macs.clear();
        assert!(device.validate().is_err());
    }

    #[test]
    fn agent_token_validation_and_secret_helpers() {
        let token = new_agent_token();
        assert!(valid_agent_token(&token));
        assert!(!valid_agent_token("abc"));
        let mut submitted = SECRET_MASK.to_string();
        keep_secret("old-token", &mut submitted);
        assert_eq!(submitted, "old-token");
        assert_eq!(mask(""), "");
        assert_eq!(mask("token"), SECRET_MASK);
    }

    #[test]
    fn shutdown_mode_clears_irrelevant_fields() {
        let mut device = Device {
            name: "pc".into(),
            macs: vec!["aa:bb:cc:dd:ee:ff".into()],
            shutdown_mode: MODE_AGENT.into(),
            shutdown_conn: "old-conn".into(),
            shutdown_command: "shutdown -h now".into(),
            ..Device::default()
        };
        assert!(device.validate().is_ok());
        assert!(device.shutdown_conn.is_empty());
        assert!(device.shutdown_command.is_empty());
        assert!(valid_agent_token(&device.agent_token));
    }
}
