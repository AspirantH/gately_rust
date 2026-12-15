//! 唤醒发送抽象与客户端（agent）状态机；测试通过假发送器截获数据包。

use crate::config::{magic_packet, Device};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::net::UdpSocket;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// 数据包发送器；默认实现使用 UDP，测试可注入记录型实现。
pub trait PacketSender: Send + Sync {
    fn send(&self, address: &str, packet: &[u8]) -> Result<(), String>;
}

/// 真实 UDP 发送器（仅在运行时使用，测试不调用）。
#[derive(Debug, Default)]
pub struct UdpSender;

impl PacketSender for UdpSender {
    fn send(&self, address: &str, packet: &[u8]) -> Result<(), String> {
        let socket = UdpSocket::bind("0.0.0.0:0").map_err(|error| error.to_string())?;
        socket
            .send_to(packet, address)
            .map_err(|error| error.to_string())?;
        Ok(())
    }
}

/// 测试用发送器：记录每次发送的目标与数据包，不产生网络流量。
#[derive(Debug, Default)]
pub struct RecordingSender {
    sent: Mutex<Vec<(String, Vec<u8>)>>,
}

impl RecordingSender {
    pub fn sent(&self) -> Vec<(String, Vec<u8>)> {
        self.sent
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }
}

impl PacketSender for RecordingSender {
    fn send(&self, address: &str, packet: &[u8]) -> Result<(), String> {
        self.sent
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push((address.to_string(), packet.to_vec()));
        Ok(())
    }
}

/// 为设备发送魔术包，返回成功发送的目标数量。
pub fn wake(device: &Device, sender: &dyn PacketSender) -> Result<usize, String> {
    let targets = if device.broadcast_ips.is_empty() {
        vec!["255.255.255.255".to_string()]
    } else {
        device.broadcast_ips.clone()
    };
    let mut sent = 0;
    let mut last_error = None;
    for mac in &device.macs {
        let packet = magic_packet(mac)?;
        for _ in 0..device.repeat.max(1) {
            for target in &targets {
                let address = format!("{target}:{}", device.port);
                match sender.send(&address, &packet) {
                    Ok(()) => sent += 1,
                    Err(error) => last_error = Some(error),
                }
            }
        }
    }
    if sent == 0 {
        if let Some(error) = last_error {
            return Err(error);
        }
    }
    Ok(sent)
}

/// 解析 application/x-www-form-urlencoded 请求体中的字段。
pub fn form_value(body: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(body);
    for pair in text.split('&') {
        let (key, value) = pair.split_once('=')?;
        if key == name {
            return Some(percent_decode(value));
        }
    }
    None
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'+' {
            out.push(b' ');
            index += 1;
        } else if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(byte) =
                u8::from_str_radix(&String::from_utf8_lossy(&bytes[index + 1..index + 3]), 16)
            {
                out.push(byte);
                index += 3;
                continue;
            }
            out.push(bytes[index]);
            index += 1;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// 客户端连接信息。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AgentInfo {
    pub instance: String,
    pub host: String,
    pub os: String,
    pub version: String,
    pub online: bool,
    pub since: u64,
    pub last_seen: u64,
    pub pending: String,
}

#[derive(Debug, Clone, Default)]
struct AgentConnection {
    instance: String,
    host: String,
    os: String,
    version: String,
    since: u64,
    last_seen: u64,
    queued: Option<(String, String)>,
}

/// 按设备 key 维护客户端长轮询状态；指令只在下一次轮询时投递，需客户端确认。
#[derive(Debug, Default)]
pub struct AgentHub {
    connections: Mutex<HashMap<String, AgentConnection>>,
    command_counter: Mutex<u64>,
}

impl AgentHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// 客户端上线；同一设备只允许一个实例，新实例顶替旧实例。
    pub fn poll(&self, key: &str, instance: &str, host: &str, os: &str, version: &str) -> String {
        let now = now_secs();
        let mut connections = self.lock();
        let connection = connections.entry(key.to_string()).or_default();
        if connection.instance != instance {
            connection.instance = instance.to_string();
            connection.since = now;
        }
        connection.host = host.to_string();
        connection.os = os.to_string();
        connection.version = version.to_string();
        connection.last_seen = now;
        match connection.queued.take() {
            Some((id, action)) => format!("cmd {id} {action}"),
            None => "noop".to_string(),
        }
    }

    /// 发出一条指令；客户端离线时返回 false，指令不排队等待下次上线。
    pub fn command(&self, key: &str, action: &str) -> Option<String> {
        let mut connections = self.lock();
        if !connections.contains_key(key) {
            return None;
        }
        let mut counter = self
            .command_counter
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *counter += 1;
        let id = format!("c{:x}", *counter);
        drop(counter);
        if let Some(connection) = connections.get_mut(key) {
            connection.queued = Some((id.clone(), action.to_string()));
        }
        Some(id)
    }

    /// 客户端确认指令；`result` 为 ok 或 fail。
    pub fn ack(&self, key: &str, id: &str, result: &str) -> bool {
        let mut connections = self.lock();
        let Some(connection) = connections.get_mut(key) else {
            return false;
        };
        if connection
            .queued
            .as_ref()
            .is_some_and(|(queued, _)| queued == id)
            && result == "ok"
        {
            connection.queued = None;
        }
        connection.last_seen = now_secs();
        true
    }

    pub fn online(&self, key: &str) -> bool {
        self.lock().contains_key(key)
    }

    pub fn drop(&self, key: &str) {
        self.lock().remove(key);
    }

    pub fn info(&self) -> serde_json::Value {
        let connections = self.lock();
        let mut out = serde_json::Map::new();
        for (key, connection) in connections.iter() {
            out.insert(
                key.clone(),
                serde_json::to_value(AgentInfo {
                    instance: connection.instance.clone(),
                    host: connection.host.clone(),
                    os: connection.os.clone(),
                    version: connection.version.clone(),
                    online: true,
                    since: connection.since,
                    last_seen: connection.last_seen,
                    pending: connection
                        .queued
                        .as_ref()
                        .map(|(_, action)| action.clone())
                        .unwrap_or_default(),
                })
                .unwrap_or(json!({})),
            );
        }
        serde_json::Value::Object(out)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, AgentConnection>> {
        self.connections
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

pub const AGENT_SCRIPTS: &[&str] = &["gately-agent.sh", "gately-agent.ps1"];

/// 脚本内容为占位文本；真实部署由 Go 版内嵌脚本提供。
pub fn agent_script(name: &str) -> Option<String> {
    if !AGENT_SCRIPTS.contains(&name) {
        return None;
    }
    if name.ends_with(".ps1") {
        Some("# Gately WoL agent (PowerShell placeholder)\n".into())
    } else {
        Some("#!/bin/sh\n# Gately WoL agent (POSIX placeholder)\n".into())
    }
}

/// 脚本摘要使用 FNV-1a，用于下载校验；Go 版使用 SHA-256。
pub fn script_digest(name: &str) -> Option<String> {
    agent_script(name)?;
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in name.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    Some(format!("{hash:016x}"))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device() -> Device {
        Device {
            name: "nas".into(),
            macs: vec!["aa:bb:cc:dd:ee:ff".into()],
            port: 9,
            repeat: 2,
            ..Device::default()
        }
    }

    #[test]
    fn wake_uses_sender_and_repeat() {
        let sender = RecordingSender::default();
        let count = wake(&device(), &sender).unwrap();
        assert_eq!(count, 2);
        let sent = sender.sent();
        assert_eq!(sent[0].0, "255.255.255.255:9");
        assert_eq!(sent[0].1.len(), 102);
    }

    #[test]
    fn wake_uses_configured_broadcast_targets() {
        let mut device = device();
        device.broadcast_ips = vec!["192.168.1.255".into(), "192.168.2.255".into()];
        let sender = RecordingSender::default();
        assert_eq!(wake(&device, &sender).unwrap(), 4);
        assert_eq!(sender.sent()[0].0, "192.168.1.255:9");
    }

    #[test]
    fn form_values_are_decoded() {
        let body = b"instance=abc&host=192.168.1.10&token=dead%20beef";
        assert_eq!(form_value(body, "host").as_deref(), Some("192.168.1.10"));
        assert_eq!(form_value(body, "token").as_deref(), Some("dead beef"));
        assert_eq!(form_value(body, "missing"), None);
    }

    #[test]
    fn agent_hub_queues_and_acks_commands() {
        let hub = AgentHub::new();
        assert!(hub.command("nas", "shutdown").is_none());
        assert_eq!(hub.poll("nas", "i1", "host", "linux", "1.0"), "noop");
        assert!(hub.online("nas"));
        let id = hub.command("nas", "reboot").unwrap();
        assert_eq!(
            hub.poll("nas", "i1", "host", "linux", "1.0"),
            format!("cmd {id} reboot")
        );
        assert!(hub.ack("nas", &id, "ok"));
        assert_eq!(hub.info()["nas"]["pending"], "");
        hub.drop("nas");
        assert!(!hub.online("nas"));
    }

    #[test]
    fn scripts_have_placeholder_content_and_digests() {
        assert!(agent_script("gately-agent.sh")
            .unwrap()
            .starts_with("#!/bin/sh"));
        assert!(agent_script("unknown.sh").is_none());
        assert_eq!(
            script_digest("gately-agent.sh"),
            script_digest("gately-agent.sh")
        );
        assert!(script_digest("unknown.sh").is_none());
    }
}
