//! Lucky `lucky_frp.lkcf` 导入辅助逻辑。
//!
//! 与 Go `internal/modules/frp/lucky.go` 对应：Lucky 文档 `List` 中的
//! `frpc` / `frps` 实例分别映射为 Gately 的 frpc / frps 实例，代理 JSON
//! （frp v1 原生字段）映射为 Gately 的 Proxy。不支持的字段记录到 warnings。

use super::{Client, ClientSettings, Module, ModuleState, Proxy, Server, ServerSettings};
use serde::Serialize;
use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct LuckyDocument(pub Value);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LuckyOptions {
    #[serde(default)]
    pub keep_enabled: bool,
    #[serde(default)]
    pub dry_run: bool,
}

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

/// Lucky 代理字段到 Gately Proxy 的映射结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LuckyProxy {
    pub proxy: Proxy,
    pub skipped: String,
    pub bad_domains: Vec<String>,
    pub unsupported: Vec<String>,
}

fn get<'a>(value: &'a Value, names: &[&str]) -> Option<&'a Value> {
    value.as_object().and_then(|object| {
        names.iter().find_map(|name| {
            object
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value)
        })
    })
}

fn string_field(value: &Value, names: &[&str]) -> String {
    get(value, names)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned()
}

fn bool_field(value: &Value, names: &[&str]) -> bool {
    get(value, names).and_then(Value::as_bool).unwrap_or(false)
}

fn int_field(value: &Value, names: &[&str]) -> i32 {
    get(value, names)
        .and_then(Value::as_i64)
        .or_else(|| {
            get(value, names)
                .and_then(Value::as_str)
                .and_then(|text| text.parse().ok())
        })
        .unwrap_or(0) as i32
}

fn claimable(document: &LuckyDocument) -> Option<Vec<Value>> {
    let list = get(&document.0, &["List", "list"])?.as_array()?.clone();
    if list.iter().any(|item| {
        let kind = string_field(item, &["Type", "type"]).to_lowercase();
        kind != "frpc" && kind != "frps"
    }) {
        return None;
    }
    Some(list)
}

const MAPPED_PROXY_KEYS: &[&str] = &[
    "name",
    "type",
    "localIP",
    "localPort",
    "remotePort",
    "customDomains",
    "subdomain",
    "secretKey",
    "disabled",
    "enabled",
    "useEncryption",
    "useCompression",
];

/// 将 Lucky 代理 JSON 的 frp v1 字段映射为 Gately Proxy。
pub fn convert_lucky_proxy(raw: &Value) -> LuckyProxy {
    let mut result = LuckyProxy::default();
    let proxy = &mut result.proxy;
    proxy.name = string_field(raw, &["name"]);
    proxy.kind = string_field(raw, &["type"]).to_ascii_lowercase();
    proxy.local_ip = string_field(raw, &["localIP", "localIp"]);
    proxy.local_port = int_field(raw, &["localPort"]);
    proxy.remote_port = int_field(raw, &["remotePort"]);
    proxy.subdomain = string_field(raw, &["subdomain"]);
    proxy.secret_key = string_field(raw, &["secretKey"]);
    proxy.use_encryption = bool_field(raw, &["useEncryption"]);
    proxy.use_compression = bool_field(raw, &["useCompression"]);
    proxy.enable = true;
    if bool_field(raw, &["disabled"]) {
        proxy.enable = false;
    }
    if let Some(false) = get(raw, &["enabled"]).and_then(Value::as_bool) {
        proxy.enable = false;
    }
    if let Some(list) = get(raw, &["customDomains"]).and_then(Value::as_array) {
        proxy.custom_domains = list
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
    }
    if let Some(plugin) = get(raw, &["plugin"]).and_then(Value::as_str) {
        if !plugin.is_empty() {
            result.skipped = format!("插件 {plugin} 暂不支持");
            return result;
        }
    }
    if let Err(error) = proxy.validate_mut() {
        result.skipped = error;
        return result;
    }
    if let Some(object) = raw.as_object() {
        for (key, value) in object {
            if MAPPED_PROXY_KEYS
                .iter()
                .any(|mapped| key.eq_ignore_ascii_case(mapped))
            {
                continue;
            }
            if key.eq_ignore_ascii_case("plugin") || is_zero(value) {
                continue;
            }
            result.unsupported.push(key.clone());
        }
        result.unsupported.sort();
    }
    result
}

/// 将 Lucky 客户端 `Params` 映射为 frpc 连接参数。
pub fn convert_lucky_client(item: &Value, keep_enabled: bool) -> (Client, Vec<String>) {
    let mut warnings = Vec::new();
    let name = {
        let remark = string_field(item, &["Remark", "remark"]);
        if remark.is_empty() {
            string_field(item, &["Key", "key"])
        } else {
            remark
        }
    };
    let params = get(item, &["Params", "params"])
        .cloned()
        .unwrap_or(Value::Null);
    let mut protocol = string_field(&params, &["Protocol", "protocol"]).to_ascii_lowercase();
    if protocol == "tcp" {
        protocol.clear();
    }
    if !matches!(protocol.as_str(), "" | "kcp" | "quic" | "websocket" | "wss") {
        warnings.push(format!("{name}: 不支持的传输协议 {protocol:?}，已改用 tcp"));
        protocol.clear();
    }
    let auth = string_field(&params, &["AuthMethod", "authMethod"]);
    if !auth.is_empty() && auth != "token" {
        warnings.push(format!("{name}: 认证方式 {auth} 暂不支持，仅导入令牌"));
    }
    if let Some(false) = get(&params, &["TLSEnable", "tlsEnable"]).and_then(Value::as_bool) {
        warnings.push(format!(
            "{name}: 原配置关闭了 TLS，Gately 使用 frp 默认的 TLS"
        ));
    }
    let proxy_url = string_field(&params, &["ProxyURL", "proxyUrl"]);
    if !proxy_url.is_empty() {
        warnings.push(format!("{name}: 经代理连接服务端暂不支持，已忽略"));
    }
    if int_field(&params, &["AdminPort", "adminPort"]) != 0 {
        warnings.push(format!("{name}: frpc 管理端口暂不支持，已忽略"));
    }
    let client = Client {
        name,
        enable: bool_field(item, &["Enable", "enable"]) && keep_enabled,
        settings: ClientSettings {
            server_addr: string_field(&params, &["ServerAddr", "serverAddr"]),
            server_port: int_field(&params, &["ServerPort", "serverPort"]),
            token: string_field(&params, &["Token", "token"]),
            user: string_field(&params, &["User", "user"]),
            protocol,
            ..ClientSettings::default()
        },
        ..Client::default()
    };
    (client, warnings)
}

/// 将 Lucky 服务端 `Params` 映射为 frps 连接参数。
pub fn convert_lucky_server(item: &Value, keep_enabled: bool) -> (Server, Vec<String>) {
    let mut warnings = Vec::new();
    let name = {
        let remark = string_field(item, &["Remark", "remark"]);
        if remark.is_empty() {
            string_field(item, &["Key", "key"])
        } else {
            remark
        }
    };
    let params = get(item, &["Params", "params"])
        .cloned()
        .unwrap_or(Value::Null);
    let mut kcp = int_field(&params, &["KCPBindPort", "kcpBindPort"]);
    let mut quic = int_field(&params, &["QUICBindPort", "quicBindPort"]);
    if !(0..=65535).contains(&kcp) {
        warnings.push(format!("{name}: KCP 监听端口无效，已忽略"));
        kcp = 0;
    }
    if !(0..=65535).contains(&quic) {
        warnings.push(format!("{name}: QUIC 监听端口无效，已忽略"));
        quic = 0;
    }
    if kcp != 0 && kcp == quic {
        warnings.push(format!("{name}: KCP 与 QUIC 监听端口相同，已忽略 QUIC"));
        quic = 0;
    }
    let bind_addr_raw = string_field(&params, &["BindAddr", "bindAddr"]);
    let bind_addr = bind_addr_raw.trim_matches(|c| c == '[' || c == ']');
    let mut bind = String::new();
    let mut proxy_bind = String::new();
    if !bind_addr.is_empty()
        && bind_addr != "0.0.0.0"
        && bind_addr != "::"
        && bind_addr.parse::<std::net::IpAddr>().is_ok()
    {
        bind = bind_addr.to_owned();
        proxy_bind = bind_addr.to_owned();
    } else if !bind_addr.is_empty() && bind_addr.parse::<std::net::IpAddr>().is_err() {
        warnings.push(format!(
            "{name}: 监听地址 {bind_addr_raw} 不是 IP 地址，frps 将监听所有地址"
        ));
    }
    let dashboard = int_field(&params, &["DashboardPort", "dashboardPort"]);
    if dashboard != 0 {
        warnings.push(format!(
            "{name}: 控制台未迁移，需要时请在 Gately 中设置端口与账号密码"
        ));
    }
    if bool_field(&params, &["TLSOnly", "tlsOnly"]) {
        warnings.push(format!("{name}: 仅允许 TLS 连接暂不支持，已忽略"));
    }
    let server = Server {
        name,
        enable: bool_field(item, &["Enable", "enable"]) && keep_enabled,
        settings: ServerSettings {
            bind_addr: bind,
            proxy_bind_addr: proxy_bind,
            bind_port: int_field(&params, &["BindPort", "bindPort"]),
            kcp_bind_port: kcp,
            quic_bind_port: quic,
            token: string_field(&params, &["Token", "token"]),
            vhost_http_port: int_field(&params, &["VhostHTTPPort", "vhostHttpPort"]),
            vhost_https_port: int_field(&params, &["VhostHTTPSPort", "vhostHttpsPort"]),
            subdomain_host: string_field(&params, &["SubDomainHost", "subDomainHost"]),
            allow_ports: string_field(&params, &["AllowPorts", "allowPorts"]).replace(' ', ""),
            ..ServerSettings::default()
        },
        ..Server::default()
    };
    (server, warnings)
}

/// 纯字段映射：返回本模块认领的实例数量与提示，不修改配置。
pub fn convert_lucky_document(
    document: &LuckyDocument,
    options: &LuckyOptions,
) -> Option<LuckyReport> {
    let list = claimable(document)?;
    let mut report = LuckyReport {
        module: "frp".into(),
        title: "frp 内网穿透".into(),
        found: list.len(),
        ..LuckyReport::default()
    };
    for item in &list {
        let kind = string_field(item, &["Type", "type"]).to_lowercase();
        match kind.as_str() {
            "frpc" => {
                let (mut client, warnings) = convert_lucky_client(item, options.keep_enabled);
                if let Err(error) = client.settings.validate_mut() {
                    report
                        .warnings
                        .push(format!("{}: 跳过，{error}", client.name));
                    continue;
                }
                report.warnings.extend(warnings);
                report.imported += 1;
            }
            "frps" => {
                let (mut server, warnings) = convert_lucky_server(item, options.keep_enabled);
                if let Err(error) = server.settings.validate_mut() {
                    report
                        .warnings
                        .push(format!("{}: 跳过，{error}", server.name));
                    continue;
                }
                report.warnings.extend(warnings);
                report.imported += 1;
            }
            _ => {}
        }
    }
    Some(report)
}

/// 将 Lucky 文档导入到模块配置；非本模块认领的文档返回 `None`。
pub fn import(
    document: &LuckyDocument,
    options: &LuckyOptions,
    state: &Arc<Mutex<ModuleState>>,
    new_key: &dyn Fn() -> String,
    apply: &dyn Fn(&mut ModuleState, &str, bool),
) -> Result<Option<LuckyReport>, String> {
    let Some(list) = claimable(document) else {
        return Ok(None);
    };
    let mut report = LuckyReport {
        module: "frp".into(),
        title: "frp 内网穿透".into(),
        found: list.len(),
        ..LuckyReport::default()
    };
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut guard = state.lock().unwrap_or_else(|error| error.into_inner());
    let mut clients = guard.cfg.clients.clone();
    let mut servers = guard.cfg.servers.clone();
    let mut proxies = guard.cfg.proxies.clone();
    let mut changed = false;
    for (index, item) in list.iter().enumerate() {
        let kind = string_field(item, &["Type", "type"]).to_lowercase();
        match kind.as_str() {
            "frpc" => {
                let (mut client, warnings) = convert_lucky_client(item, options.keep_enabled);
                report.warnings.extend(warnings);
                if let Err(error) = client.settings.validate_mut() {
                    report
                        .warnings
                        .push(format!("{}: 跳过，{error}", client.name));
                    continue;
                }
                let client_name = client.name.clone();
                let target = clients
                    .iter()
                    .find(|cur| {
                        !cur.settings.server_addr.is_empty()
                            && cur.settings.server_addr == client.settings.server_addr
                            && cur.settings.server_port == client.settings.server_port
                            && cur.settings.user == client.settings.user
                    })
                    .map(|cur| cur.key.clone());
                let owner = if let Some(key) = target {
                    report.warnings.push(format!(
                        "{}: 已存在连接同一服务端的 frpc 实例，代理追加到该实例",
                        client_name
                    ));
                    key
                } else {
                    client.key = format!("fr{nanos:x}c{index:x}");
                    let key = client.key.clone();
                    clients.push(client);
                    key
                };
                let mut existing: Vec<String> = proxies
                    .iter()
                    .filter(|px| px.client == owner)
                    .map(|px| px.name.clone())
                    .collect();
                let raw_proxies = get(item, &["Proxies", "proxies"]).and_then(Value::as_array);
                let mut added = 0;
                if let Some(raw_proxies) = raw_proxies {
                    for raw in raw_proxies {
                        let mapped = convert_lucky_proxy(raw);
                        if !mapped.skipped.is_empty() {
                            report.warnings.push(format!(
                                "代理 {}: 跳过，{}",
                                mapped.proxy.name, mapped.skipped
                            ));
                            continue;
                        }
                        if existing.contains(&mapped.proxy.name) {
                            report
                                .warnings
                                .push(format!("代理 {}: 已存在，跳过", mapped.proxy.name));
                            continue;
                        }
                        if !mapped.bad_domains.is_empty() {
                            report.warnings.push(format!(
                                "代理 {} 的自定义域名 {} 格式不正确，已忽略",
                                mapped.proxy.name,
                                mapped.bad_domains.join("、")
                            ));
                        }
                        for field in mapped.unsupported {
                            report
                                .warnings
                                .push(format!("代理 {}: 字段 {field} 暂不支持", mapped.proxy.name));
                        }
                        let mut proxy = mapped.proxy;
                        proxy.key = new_key();
                        proxy.client = owner.clone();
                        proxies.push(proxy.clone());
                        existing.push(proxy.name);
                        added += 1;
                    }
                }
                report
                    .warnings
                    .push(format!("{client_name}: frpc，导入 {added} 个代理"));
                report.imported += 1;
                changed = true;
                if !owner.is_empty() {
                    apply(&mut guard, &owner, true);
                }
            }
            "frps" => {
                let (mut server, warnings) = convert_lucky_server(item, options.keep_enabled);
                report.warnings.extend(warnings);
                if let Err(error) = server.settings.validate_mut() {
                    report
                        .warnings
                        .push(format!("{}: 跳过，{error}", server.name));
                    continue;
                }
                if servers
                    .iter()
                    .any(|cur| cur.settings.bind_port == server.settings.bind_port)
                {
                    report.warnings.push(format!(
                        "{}: 跳过，Gately 中已有 frps 实例使用端口 {}",
                        server.name, server.settings.bind_port
                    ));
                    continue;
                }
                server.key = format!("fr{nanos:x}s{index:x}");
                servers.push(server);
                report.imported += 1;
                changed = true;
            }
            _ => {}
        }
    }
    if options.dry_run || !changed {
        return Ok(Some(report));
    }
    let old = guard.cfg.clone();
    guard.cfg.clients = clients;
    guard.cfg.servers = servers;
    guard.cfg.proxies = proxies;
    if let Err(error) = Module::save_locked(&guard) {
        guard.cfg = old;
        return Err(error);
    }
    Ok(Some(report))
}

fn is_zero(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(false) => true,
        Value::Bool(true) => false,
        Value::Number(number) => number.as_f64().map(|n| n == 0.0).unwrap_or(false),
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.iter().all(is_zero),
        Value::Object(object) => object.values().all(is_zero),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_client() -> Value {
        serde_json::json!({
            "Type": "frpc", "Key": "abc", "Remark": "my-frpc", "Enable": true,
            "Params": {
                "ServerAddr": "1.2.3.4", "ServerPort": 7000, "Token": "secret",
                "Protocol": "tcp", "AuthMethod": "token"
            },
            "Proxies": [{
                "name": "web", "type": "tcp", "localIP": "127.0.0.1", "localPort": 80,
                "remotePort": 8080, "useEncryption": true
            }]
        })
    }

    #[test]
    fn claims_only_frp_documents() {
        let doc = LuckyDocument(serde_json::json!({"List":[{"Type":"frpc"}]}));
        assert!(claimable(&doc).is_some());
        let doc = LuckyDocument(serde_json::json!({"List":[{"Type":"tunnel"}]}));
        assert!(claimable(&doc).is_none());
    }

    #[test]
    fn client_field_mapping() {
        let (client, warnings) = convert_lucky_client(&sample_client(), true);
        assert_eq!(client.name, "my-frpc");
        assert!(client.enable);
        assert_eq!(client.settings.server_addr, "1.2.3.4");
        assert_eq!(client.settings.server_port, 7000);
        assert_eq!(client.settings.token, "secret");
        assert!(client.settings.protocol.is_empty());
        assert!(warnings.is_empty());
    }

    #[test]
    fn proxy_field_mapping() {
        let raw = &sample_client()["Proxies"][0];
        let mapped = convert_lucky_proxy(raw);
        assert!(mapped.skipped.is_empty());
        assert_eq!(mapped.proxy.name, "web");
        assert_eq!(mapped.proxy.kind, "tcp");
        assert_eq!(mapped.proxy.local_ip, "127.0.0.1");
        assert_eq!(mapped.proxy.local_port, 80);
        assert_eq!(mapped.proxy.remote_port, 8080);
        assert!(mapped.proxy.use_encryption);
    }

    #[test]
    fn proxy_disabled_and_custom_domains() {
        let raw = serde_json::json!({
            "name": "web", "type": "http", "customDomains": ["a.example.com"],
            "disabled": true, "unknownField": 1
        });
        let mapped = convert_lucky_proxy(&raw);
        assert!(!mapped.proxy.enable);
        assert_eq!(mapped.proxy.custom_domains, vec!["a.example.com"]);
        assert_eq!(mapped.unsupported, vec!["unknownField"]);
    }

    #[test]
    fn proxy_plugin_is_skipped() {
        let raw = serde_json::json!({"name": "p", "type": "tcp", "plugin": "http_proxy"});
        let mapped = convert_lucky_proxy(&raw);
        assert!(mapped.skipped.contains("插件"));
    }

    #[test]
    fn server_field_mapping() {
        let item = serde_json::json!({
            "Type": "frps", "Key": "s", "Enable": false,
            "Params": {
                "BindAddr": "10.0.0.1", "BindPort": 7000, "KCPBindPort": 7000,
                "QUICBindPort": 7001, "Token": "t", "VhostHTTPPort": 80
            }
        });
        let (server, warnings) = convert_lucky_server(&item, false);
        assert!(!server.enable);
        assert_eq!(server.settings.bind_addr, "10.0.0.1");
        assert_eq!(server.settings.proxy_bind_addr, "10.0.0.1");
        assert_eq!(server.settings.bind_port, 7000);
        assert_eq!(server.settings.kcp_bind_port, 7000);
        assert_eq!(server.settings.quic_bind_port, 7001);
        assert!(warnings.is_empty());
    }

    #[test]
    fn document_conversion_report() {
        let doc = LuckyDocument(serde_json::json!({"List":[sample_client()]}));
        let report = convert_lucky_document(&doc, &LuckyOptions::default()).unwrap();
        assert_eq!(report.module, "frp");
        assert_eq!(report.found, 1);
        assert_eq!(report.imported, 1);
    }
}
