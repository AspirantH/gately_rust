//! 旧版端口转发 `sni` 规则迁移，行为对齐 Go `migrate.go`。

use crate::sniff::PROTO_TLS;
use crate::{FileConfig, Route, Rule};
use gately_config::Store;
use serde::Deserialize;
use serde_json::{json, Value};

const PORT_FORWARD_ID: &str = "portforward";
const MODULE_ID: &str = "protoroute";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LegacySettings {
    enable: Option<bool>,
    #[serde(default)]
    default_max_connections: i32,
    #[serde(default)]
    dial_timeout: i32,
}

/// 把 `portforward.json` 中 `mode` 为 `sni` 的规则搬到 `protoroute.json`，返回迁移数量。
/// 先写本模块配置再改写端口转发配置：中途失败时下次启动按 key 覆盖，不会产生重复规则。
pub fn migrate_from_port_forward(store: &Store) -> Result<usize, String> {
    let Some(bytes) = store.load_raw(PORT_FORWARD_ID).map_err(|error| error.0)? else {
        return Ok(0);
    };
    let mut port_forward: Value =
        serde_json::from_slice(&bytes).map_err(|error| format!("解析端口转发配置失败: {error}"))?;
    let Some(rules) = port_forward.get("rules").and_then(Value::as_array).cloned() else {
        return Ok(0);
    };

    let mut keep = Vec::new();
    let mut moved: Vec<Rule> = Vec::new();
    for value in rules {
        if value.get("mode").and_then(Value::as_str) != Some("sni") {
            keep.push(value);
            continue;
        }
        let mut rule_value = value.clone();
        if let Some(object) = rule_value.as_object_mut() {
            object.remove("mode");
            object.remove("sniRoutes");
        }
        let mut rule: Rule = serde_json::from_value(rule_value)
            .map_err(|error| format!("解析端口转发规则失败: {error}"))?;
        let mut routes: Vec<Route> =
            serde_json::from_value(value.get("sniRoutes").cloned().unwrap_or_else(|| json!([])))
                .map_err(|error| format!("解析端口转发规则失败: {error}"))?;
        for route in &mut routes {
            if route.protocol.trim().is_empty() {
                route.protocol = PROTO_TLS.to_owned();
            }
        }
        rule.routes = routes;
        moved.push(rule);
    }
    if moved.is_empty() {
        return Ok(0);
    }

    let exists = store
        .load_raw(MODULE_ID)
        .map_err(|error| error.0)?
        .is_some();
    let bytes = store.load_or_empty(MODULE_ID).map_err(|error| error.0)?;
    let mut config: FileConfig = serde_json::from_slice(&bytes).unwrap_or_default();
    config.settings.normalize();
    if !exists {
        if let Some(settings) = port_forward.get("settings") {
            if let Ok(legacy) = serde_json::from_value::<LegacySettings>(settings.clone()) {
                if let Some(enable) = legacy.enable {
                    config.settings.enable = enable;
                }
                config.settings.default_max_connections = legacy.default_max_connections;
                config.settings.dial_timeout = legacy.dial_timeout;
                config.settings.normalize();
            }
        }
    }
    let migrated = moved.len();
    for rule in moved {
        if let Some(previous) = config
            .rules
            .iter_mut()
            .find(|previous| !rule.key.is_empty() && previous.key == rule.key)
        {
            *previous = rule;
        } else {
            config.rules.push(rule);
        }
    }
    save(store, MODULE_ID, &config, "保存协议分流配置失败")?;

    port_forward["rules"] = Value::Array(keep);
    save(
        store,
        PORT_FORWARD_ID,
        &port_forward,
        "改写端口转发配置失败",
    )?;
    Ok(migrated)
}

fn save(
    store: &Store,
    name: &str,
    value: &impl serde::Serialize,
    prefix: &str,
) -> Result<(), String> {
    let mut bytes =
        serde_json::to_vec_pretty(value).map_err(|error| format!("{prefix}: {error}"))?;
    bytes.push(b'\n');
    store
        .save_raw(name, &bytes)
        .map_err(|error| format!("{prefix}: {}", error.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir() -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("gately-protoroute-migrate-{nanos}"))
    }

    #[test]
    fn moves_sni_rules_and_keeps_others() {
        let dir = temp_dir();
        let store = Store::open(&dir).unwrap();
        let legacy = json!({
            "settings": {"enable": false, "defaultMaxConnections": 12, "dialTimeout": 9},
            "rules": [
                {
                    "key": "old1", "name": "旧分流", "enable": true,
                    "protocols": ["tcp"], "listenPorts": "443",
                    "mode": "sni",
                    "sniRoutes": [{"name": "web", "domains": ["a.example.com"], "targetAddresses": ["127.0.0.1"], "targetPort": 8443}]
                },
                {"key": "plain", "protocols": ["tcp"], "listenPorts": "22", "targetAddresses": ["127.0.0.1"]}
            ]
        });
        let mut bytes = serde_json::to_vec(&legacy).unwrap();
        bytes.push(b'\n');
        store.save_raw(PORT_FORWARD_ID, &bytes).unwrap();

        assert_eq!(migrate_from_port_forward(&store).unwrap(), 1);
        let bytes = store.load_raw(MODULE_ID).unwrap().unwrap();
        let migrated: FileConfig = serde_json::from_slice(&bytes).unwrap();
        assert!(!migrated.settings.enable);
        assert_eq!(migrated.settings.default_max_connections, 12);
        assert_eq!(migrated.settings.dial_timeout, 9);
        assert_eq!(migrated.rules.len(), 1);
        assert_eq!(migrated.rules[0].key, "old1");
        assert_eq!(migrated.rules[0].routes[0].protocol, PROTO_TLS);

        let bytes = store.load_raw(PORT_FORWARD_ID).unwrap().unwrap();
        let remaining: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(remaining["rules"].as_array().unwrap().len(), 1);
        assert_eq!(remaining["rules"][0]["key"], "plain");

        // 再次迁移不会重复追加。
        assert_eq!(migrate_from_port_forward(&store).unwrap(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }
}
