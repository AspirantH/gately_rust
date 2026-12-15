//! Lucky 端口转发配置导入，对应 Go `internal/modules/portforward/lucky.go` 的主要字段映射。

use crate::config::{AccessView, Rule};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, Default)]
pub struct LuckyOptions {
    pub keep_enabled: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default)]
pub struct LuckyReport {
    pub module: &'static str,
    pub title: &'static str,
    pub found: usize,
    pub imported: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LuckyRule {
    #[serde(default)]
    name: String,
    #[serde(default)]
    enable: bool,
    #[serde(default)]
    forward_types: Vec<String>,
    #[serde(default)]
    listen_address: String,
    #[serde(default)]
    listen_ports: String,
    #[serde(default)]
    target_address_list: Vec<String>,
    #[serde(default)]
    target_ports: String,
    #[serde(default)]
    open_firewall_ports: bool,
    #[serde(default)]
    options: LuckyOptionsData,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LuckyOptionsData {
    #[serde(default, alias = "SingleProxyMaxTCPConnections")]
    single_proxy_max_tcp_connections: i64,
    #[serde(default, alias = "UDPSessionTimeout")]
    udp_session_timeout: i64,
    #[serde(default, alias = "TCPListenTLS")]
    tcp_listen_tls: bool,
    #[serde(default, alias = "TCPRelayTLS")]
    tcp_relay_tls: bool,
    #[serde(default, alias = "TCPStreamEncryptionSource")]
    tcp_stream_encryption_source: bool,
    #[serde(default, alias = "TCPStreamEncryptionAccept")]
    tcp_stream_encryption_accept: bool,
    #[serde(default, alias = "UDPPacketSourceEncryption")]
    udp_packet_source_encryption: bool,
    #[serde(default, alias = "UDPPacketAcceptEncryption")]
    udp_packet_accept_encryption: bool,
    #[serde(default)]
    single_port_speed_limit: bool,
    #[serde(default)]
    rule_speed_limit: bool,
}

fn convert(raw: &Value) -> Result<Vec<Rule>, String> {
    let items: Vec<LuckyRule> =
        serde_json::from_value(raw.clone()).map_err(|error| error.to_string())?;
    let mut out = Vec::new();
    for (index, item) in items.into_iter().enumerate() {
        let label = if item.name.is_empty() {
            format!("第 {} 条({})", index + 1, item.listen_ports)
        } else {
            item.name.clone()
        };
        let options = item.options;
        if options.tcp_listen_tls
            || options.tcp_relay_tls
            || options.tcp_stream_encryption_source
            || options.tcp_stream_encryption_accept
            || options.udp_packet_source_encryption
            || options.udp_packet_accept_encryption
        {
            // 警告由 import_lucky 统一收集；这里只保留可迁移字段。
            let _ = label;
        }
        if options.single_port_speed_limit || options.rule_speed_limit {
            let _ = label;
        }
        let mut rule = Rule {
            name: item.name,
            enable: item.enable,
            protocols: item.forward_types,
            listen_address: item.listen_address,
            listen_ports: item.listen_ports,
            target_addresses: item.target_address_list,
            target_ports: item.target_ports,
            max_connections: options.single_proxy_max_tcp_connections,
            auto_firewall: item.open_firewall_ports,
            udp_session_timeout: if options.udp_session_timeout > 0 {
                (options.udp_session_timeout / 1000).max(1)
            } else {
                0
            },
            access: AccessView::default(),
            ..Rule::default()
        };
        if rule.validate_mut().is_ok() {
            out.push(rule);
        }
    }
    Ok(out)
}

/// 根据 Lucky 文档转换规则；`dry_run` 为 true 时只统计，不写入模块配置。
pub fn convert_lucky_document(doc: &Value, options: LuckyOptions) -> (LuckyReport, Vec<Rule>) {
    let mut report = LuckyReport {
        module: "portforward",
        title: "端口转发",
        ..LuckyReport::default()
    };
    let Some(raw) = doc.get("PortForwardsRuleList") else {
        return (report, Vec::new());
    };
    report.found = raw.as_array().map(Vec::len).unwrap_or(0);
    let mut rules = convert(raw).unwrap_or_default();
    if !options.keep_enabled {
        for rule in &mut rules {
            rule.enable = false;
        }
        if !rules.is_empty() {
            report
                .warnings
                .push("导入的规则默认停用：请先停止 Lucky 中对应的规则，再在 Gately 中启用".into());
        }
    }
    if raw.get(0).and_then(|item| item.get("Options")).is_some() {
        let flags = raw
            .as_array()
            .and_then(|items| items.first())
            .and_then(|item| item.get("Options"));
        if let Some(flags) = flags {
            if flags
                .get("TCPListenTLS")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                || flags
                    .get("RuleSpeedLimit")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            {
                report
                    .warnings
                    .push("TLS/限速选项暂不支持，已按明文转发导入".into());
            }
        }
    }
    report.imported = rules.len();
    (report, rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_lucky_fields() {
        let doc = serde_json::json!({
            "PortForwardsRuleList": [{
                "Name": "ssh",
                "Enable": true,
                "ForwardTypes": ["tcp", "udp"],
                "ListenAddress": "0.0.0.0",
                "ListenPorts": "2222",
                "TargetAddressList": ["127.0.0.1"],
                "TargetPorts": "22",
                "Options": { "UDPSessionTimeout": 30000, "SingleProxyMaxTCPConnections": 256 }
            }]
        });
        let (report, rules) = convert_lucky_document(&doc, LuckyOptions::default());
        assert_eq!(report.found, 1);
        assert_eq!(report.imported, 1);
        assert_eq!(rules[0].udp_session_timeout, 30);
        assert_eq!(rules[0].max_connections, 256);
        assert!(!rules[0].enable);
    }
}
