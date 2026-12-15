//! Lucky `lucky_cloudflared.lkcf` 导入辅助逻辑。

use super::{Module, ModuleState, Tunnel};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct LuckyDocument(pub Value);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LuckyReport {
    pub module: String,
    pub title: String,
    pub found: usize,
    pub imported: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn get_field<'a>(value: &'a Value, names: &[&str]) -> Option<&'a Value> {
    value.as_object().and_then(|object| {
        names
            .iter()
            .find_map(|name| {
                object
                    .iter()
                    .find(|(key, _)| key.eq_ignore_ascii_case(name))
            })
            .map(|(_, value)| value)
    })
}

fn string_field(value: &Value, names: &[&str]) -> String {
    get_field(value, names)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

fn bool_field(value: &Value, names: &[&str]) -> bool {
    get_field(value, names)
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

fn u64_field(value: &Value, names: &[&str]) -> u64 {
    get_field(value, names)
        .and_then(Value::as_u64)
        .or_else(|| {
            get_field(value, names)
                .and_then(Value::as_str)
                .and_then(|value| value.parse().ok())
        })
        .unwrap_or(0)
}

fn claimable(document: &LuckyDocument) -> Option<Vec<Value>> {
    let list = get_field(&document.0, &["List", "list"])?.as_array()?;
    if list.iter().any(|item| {
        let kind = string_field(item, &["Type", "type"]).to_lowercase();
        kind != "tunnel" && kind != "access"
    }) {
        return None;
    }
    Some(list.clone())
}

/// 将 Lucky 中令牌模式的隧道迁移到本模块；非本模块认领的文档返回 `None`。
pub fn import(
    document: &LuckyDocument,
    keep_enabled: bool,
    dry_run: bool,
    state: &Arc<Mutex<ModuleState>>,
    apply: &dyn Fn(&mut ModuleState, &Tunnel),
) -> Result<Option<LuckyReport>, String> {
    let Some(list) = claimable(document) else {
        return Ok(None);
    };
    let mut report = LuckyReport {
        module: "cloudflared".into(),
        title: "Cloudflare 隧道".into(),
        found: list.len(),
        ..LuckyReport::default()
    };
    let mut candidates = Vec::new();
    for item in &list {
        let key = string_field(item, &["Key", "key"]);
        let remark = string_field(item, &["Remark", "remark"]);
        let name = if remark.is_empty() { key } else { remark };
        if string_field(item, &["Type", "type"]).eq_ignore_ascii_case("access") {
            report.warnings.push(format!("{name}: 跳过，Cloudflare Access 访问端暂不支持，请在本机直接运行 cloudflared access"));
            continue;
        }
        let params = get_field(item, &["Params", "params"])
            .cloned()
            .unwrap_or(Value::Null);
        let token = string_field(&params, &["Token", "token"]);
        if token.is_empty() {
            report.warnings.push(format!(
                "{name}: 跳过，未填写隧道令牌（仅填写 API 令牌的隧道暂不支持）"
            ));
            continue;
        }
        let connections = u64_field(&params, &["HaConnections", "haConnections"]);
        if connections != 0 && connections != 4 {
            report.warnings.push(format!(
                "{name}: 边缘连接数 {connections} 暂不支持，使用默认值 4"
            ));
        }
        let bind = string_field(&params, &["EdgeBindAddress", "edgeBindAddress"]);
        if !bind.is_empty() {
            report
                .warnings
                .push(format!("{name}: 边缘连接绑定地址 {bind} 暂不支持，已忽略"));
        }
        let mut tunnel = Tunnel {
            name: name.clone(),
            enable: bool_field(item, &["Enable", "enable"]) && keep_enabled,
            mode: "token".into(),
            token,
            api_token: string_field(&params, &["CFApiToken", "cfApiToken"]),
            protocol: string_field(&params, &["Protocol", "protocol"]),
            edge_ip_version: string_field(&params, &["EdgeIpVersion", "edgeIpVersion"]),
            ..Tunnel::default()
        };
        if let Err(error) = tunnel.validate_mut() {
            report.warnings.push(format!("{name}: 跳过，{error}"));
            continue;
        }
        candidates.push(tunnel);
    }

    let mut guard = state.lock().unwrap_or_else(|error| error.into_inner());
    let mut existing: HashSet<String> = guard
        .cfg
        .tunnels
        .iter()
        .map(|tunnel| tunnel.name.clone())
        .collect();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut fresh = Vec::new();
    for (index, mut tunnel) in candidates.into_iter().enumerate() {
        if existing.contains(&tunnel.name) {
            report
                .warnings
                .push(format!("{}: 已存在同名条目，跳过", tunnel.name));
            continue;
        }
        existing.insert(tunnel.name.clone());
        tunnel.key = format!("cf{nanos:x}{index:x}");
        fresh.push(tunnel);
    }
    report.imported = fresh.len();
    if dry_run {
        return Ok(Some(report));
    }
    let old = guard.cfg.tunnels.clone();
    guard.cfg.tunnels.extend(fresh.iter().cloned());
    if let Err(error) = Module::save_locked(&guard) {
        guard.cfg.tunnels = old;
        return Err(error);
    }
    for tunnel in &fresh {
        apply(&mut guard, tunnel);
    }
    Ok(Some(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_only_tunnel_documents() {
        let doc = LuckyDocument(serde_json::json!({"List":[{"Type":"tunnel","Key":"a"}]}));
        assert!(claimable(&doc).is_some());
        let doc = LuckyDocument(serde_json::json!({"List":[{"Type":"other"}]}));
        assert!(claimable(&doc).is_none());
    }
}
