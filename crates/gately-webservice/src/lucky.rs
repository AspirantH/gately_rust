//! Lucky 反向代理配置导入的纯函数映射，对应 Go `internal/modules/webservice/lucky.go`。

use crate::config::{Listener, Site, TYPE_PROXY, TYPE_REDIRECT, TYPE_TEXT};
use serde::de::{self, Deserializer};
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
    pub trusted_proxies: Vec<String>,
}

fn deserialize_flex<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    match value {
        Value::String(text) => Ok(if text.is_empty() {
            Vec::new()
        } else {
            vec![text]
        }),
        Value::Array(items) => Ok(items
            .into_iter()
            .filter_map(|item| item.as_str().map(ToOwned::to_owned))
            .filter(|item| !item.is_empty())
            .collect()),
        Value::Null => Ok(Vec::new()),
        other => Err(de::Error::custom(format!("字段应为字符串或数组: {other}"))),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LuckySite {
    #[serde(default)]
    remark: String,
    #[serde(default)]
    enable: bool,
    #[serde(default, deserialize_with = "deserialize_flex")]
    domains: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_flex")]
    locations: Vec<String>,
    #[serde(default)]
    web_service_type: String,
    #[serde(default)]
    location_insecure_skip_verify: bool,
    #[serde(default)]
    use_target_host: bool,
    #[serde(default)]
    disable_keep_alives: bool,
    #[serde(default, alias = "AddRemoteIPToHeader")]
    add_remote_ip_to_header: bool,
    #[serde(default)]
    add_proto_to_header: bool,
    #[serde(default)]
    enable_basic_auth: bool,
    #[serde(default)]
    basic_auth_user: String,
    #[serde(default)]
    basic_auth_passwd: String,
    #[serde(default, deserialize_with = "deserialize_flex")]
    basic_auth_user_list: Vec<String>,
    #[serde(default)]
    safe_ip_mode: String,
    #[serde(default)]
    enable_access_log: bool,
    #[serde(default)]
    enable_cross_domain: bool,
    #[serde(default, alias = "CorazaWAFInstance")]
    coraza_waf_instance: String,
    #[serde(default)]
    custom_output_text: String,
    #[serde(default)]
    other_params: Value,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct LuckyListener {
    #[serde(default)]
    rule_name: String,
    #[serde(default)]
    enable: bool,
    #[serde(default, alias = "ListenIP")]
    listen_ip: String,
    #[serde(default)]
    listen_port: i64,
    #[serde(default)]
    auto_options_firewall: bool,
    #[serde(default)]
    network: String,
    #[serde(default, alias = "EnableTLS")]
    enable_tls: bool,
    #[serde(default)]
    http3: bool,
    #[serde(default, alias = "TLSMinVersion")]
    tls_min_version: i64,
    #[serde(default)]
    default_proxy: LuckySite,
    #[serde(default)]
    proxy_list: Vec<LuckySite>,
    #[serde(default, alias = "CorazaWAFInstance")]
    coraza_waf_instance: String,
}

fn resolve_waf(site: &str, listener: &str) -> String {
    if site == "main" {
        listener.to_owned()
    } else {
        site.to_owned()
    }
}

/// Lucky 可能把 `user:pass` 整段按单字符存入数组。
fn lucky_users(site: &LuckySite) -> Vec<String> {
    let mut list = site.basic_auth_user_list.clone();
    let all_chars = list.len() > 1 && list.iter().all(|item| item.chars().count() == 1);
    if all_chars {
        list = vec![list.concat()];
    }
    let mut out = Vec::new();
    for item in list {
        for entry in item.split(['\n', ',', ';']) {
            let entry = entry.trim();
            if !entry.is_empty() && entry.contains(':') && !out.contains(&entry.to_owned()) {
                out.push(entry.to_owned());
            }
        }
    }
    if !site.basic_auth_user.is_empty() && !site.basic_auth_passwd.is_empty() {
        out.push(format!(
            "{}:{}",
            site.basic_auth_user, site.basic_auth_passwd
        ));
    }
    out
}

fn param_bool(params: &Value, key: &str) -> bool {
    params.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn split_domains(domains: Vec<String>) -> (Vec<String>, Vec<String>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for raw in domains {
        let (normalized, valid) = gately_hostname::normalize_pattern(raw.trim());
        if !valid {
            bad.push(raw.trim().to_owned());
        } else if !normalized.is_empty() && !ok.contains(&normalized) {
            ok.push(normalized);
        }
    }
    (ok, bad)
}

fn convert_site(site: &LuckySite, listener_waf: &str) -> (Site, Vec<String>) {
    let mut notes = Vec::new();
    let params = &site.other_params;
    let mut converted = Site {
        enable: site.enable,
        name: site.remark.trim().to_owned(),
        domains: site.domains.clone(),
        targets: site.locations.clone(),
        insecure_skip_verify: site.location_insecure_skip_verify,
        use_target_host: site.use_target_host,
        disable_keep_alives: site.disable_keep_alives,
        forwarded_headers: site.add_remote_ip_to_header || site.add_proto_to_header,
        access_log: site.enable_access_log,
        cors: site.enable_cross_domain,
        waf: resolve_waf(&site.coraza_waf_instance, listener_waf),
        ..Site::default()
    };
    if param_bool(params, "ProxyProtocolV2") && site.web_service_type == "SNIRouting" {
        converted.send_proxy_protocol = true;
    }
    let web_auth = param_bool(params, "WebAuth");
    converted.web_auth = web_auth;
    converted.basic_auth = site.enable_basic_auth;
    if site.safe_ip_mode == "whitelist" {
        notes.push("原规则使用全局 IP 白名单，迁移后未启用访问控制，请注意暴露面".to_owned());
    }
    match site.web_service_type.as_str() {
        "reverseproxy" | "" => converted.type_ = TYPE_PROXY.to_owned(),
        "redirect" | "url" => {
            converted.type_ = TYPE_REDIRECT.to_owned();
            converted.redirect_to = site.locations.first().cloned().unwrap_or_default();
            converted.keep_path = true;
        }
        "textoutput" => {
            converted.type_ = TYPE_TEXT.to_owned();
            converted.text = site.custom_output_text.clone();
        }
        other => {
            notes.push(format!("站点类型 {other:?} 暂不支持"));
        }
    }
    if web_auth || site.enable_basic_auth {
        converted.users = lucky_users(site);
        let missing = converted.users.is_empty();
        if (site.enable_basic_auth && missing)
            || (web_auth
                && missing
                && !param_bool(params, "AllowAllThirdUsers")
                && params
                    .get("AllowThirdUserList")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty))
        {
            converted.web_auth = false;
            converted.basic_auth = false;
            converted.enable = false;
            notes.push("认证停用".to_owned());
        }
    }
    (converted, notes)
}

fn min_tls(version: i64) -> &'static str {
    match version {
        0 => "1.0",
        1 => "1.1",
        2 => "1.2",
        3 => "1.3",
        _ => "",
    }
}

/// 解析 Lucky 文档中的反向代理规则，返回导入报告与监听器列表。
pub fn convert_lucky_document(doc: &Value, options: LuckyOptions) -> (LuckyReport, Vec<Listener>) {
    let mut report = LuckyReport {
        module: "webservice",
        title: "Web 服务",
        ..LuckyReport::default()
    };
    if let Some(trusted) = doc.get("ProxyProtocolTrustedCIDRs") {
        let mut list = match trusted {
            Value::String(text) => text
                .split([',', '\n'])
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
            Value::Array(items) => items
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
            _ => Vec::new(),
        };
        list.retain(|item| gately_iplist::Prefix::parse(item).is_ok());
        report.trusted_proxies = list;
    }
    let Some(raw) = doc.get("ReverseProxyRuleList") else {
        return (report, Vec::new());
    };
    let sources: Vec<LuckyListener> = serde_json::from_value(raw.clone()).unwrap_or_default();
    report.found = sources.len();
    let mut listeners = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        let label = if source.rule_name.is_empty() {
            format!("第 {} 个监听规则", index + 1)
        } else {
            source.rule_name.clone()
        };
        let mut listener = Listener {
            key: format!("lucky{}", index + 1),
            name: source.rule_name.clone(),
            enable: source.enable,
            network: if source.network.is_empty() {
                "tcp".to_owned()
            } else {
                source.network.clone()
            },
            listen_ip: source.listen_ip.clone(),
            port: source.listen_port,
            tls: source.enable_tls,
            min_tls: min_tls(source.tls_min_version).to_owned(),
            http3: source.http3,
            auto_firewall: source.auto_options_firewall,
            ..Listener::default()
        };
        if source.http3 && !source.enable_tls {
            listener.http3 = false;
            report
                .warnings
                .push(format!("{label}: HTTP/3 需要开启 HTTPS，已忽略"));
        }
        let mut features: std::collections::BTreeMap<String, Vec<String>> = Default::default();
        for (site_index, item) in source.proxy_list.iter().enumerate() {
            let (mut site, notes) = convert_site(item, &source.coraza_waf_instance);
            let mut name = site.name.clone();
            if name.is_empty() {
                name = site.domains.first().cloned().unwrap_or_default();
            }
            if name.is_empty() {
                name = format!("站点 {}", site_index + 1);
            }
            let (domains, bad) = split_domains(site.domains.clone());
            if !bad.is_empty() {
                report.warnings.push(format!(
                    "{label}/{name}: 域名 {} 格式不正确，已忽略",
                    bad.join("、")
                ));
            }
            site.domains = domains;
            if site.domains.is_empty() {
                report
                    .warnings
                    .push(format!("{label}/{name}: 没有可用的域名，已跳过"));
                continue;
            }
            let mut skip = false;
            for note in notes {
                if note.contains("站点类型") {
                    report
                        .warnings
                        .push(format!("{label}/{name}: {note}，已跳过"));
                    skip = true;
                } else {
                    features.entry(note).or_default().push(name.clone());
                }
            }
            if !skip {
                listener.sites.push(site);
            }
        }
        if !source.default_proxy.locations.is_empty()
            || !source.default_proxy.web_service_type.is_empty()
                && source.default_proxy.web_service_type != "reverseproxy"
        {
            let (mut site, notes) =
                convert_site(&source.default_proxy, &source.coraza_waf_instance);
            site.enable = !notes.iter().any(|note| note == "认证停用");
            site.domains.clear();
            site.key = "default".to_owned();
            listener.default = site;
            for note in notes {
                features
                    .entry(note)
                    .or_default()
                    .push("默认站点".to_owned());
            }
        }
        for (note, sites) in features {
            report
                .warnings
                .push(format!("{label}: {note}：{}", sites.join("、")));
        }
        if !(1..=65535).contains(&listener.port) {
            report.warnings.push(format!("{label}: 跳过，监听端口无效"));
            continue;
        }
        if !options.keep_enabled {
            listener.enable = false;
        }
        listeners.push(listener);
    }
    if !listeners.is_empty() {
        report.warnings.push(
            "站点引用的 WAF 实例需同时导入 lucky_coraza.lkcf；子规则的 WAF 为 main 时已改为监听规则使用的实例"
                .to_owned(),
        );
        if !options.keep_enabled {
            report.warnings.push(
                "导入的监听规则默认停用：请先停止 Lucky 中对应的规则，再在 Gately 中启用；HTTPS 站点需要先在证书模块中启用对应证书"
                    .to_owned(),
            );
        }
    }
    report.imported = listeners.len();
    (report, listeners)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_basic_lucky_document() {
        let doc = serde_json::json!({
            "ReverseProxyRuleList": [{
                "RuleName": "web",
                "Enable": true,
                "ListenIP": "0.0.0.0",
                "ListenPort": 8443,
                "EnableTLS": true,
                "Http3": true,
                "TLSMinVersion": 2,
                "CorazaWAFInstance": "waf-main",
                "ProxyList": [{
                    "Remark": "app",
                    "Enable": true,
                    "Domains": "APP.EXAMPLE.COM",
                    "Locations": ["http://127.0.0.1:8080"],
                    "WebServiceType": "reverseproxy",
                    "AddRemoteIPToHeader": true,
                    "EnableAccessLog": true,
                    "CorazaWAFInstance": "main"
                }]
            }]
        });
        let (report, listeners) = convert_lucky_document(&doc, LuckyOptions::default());
        assert_eq!(report.found, 1);
        assert_eq!(report.imported, 1);
        assert!(!listeners[0].enable);
        assert_eq!(listeners[0].min_tls, "1.2");
        assert!(listeners[0].http3);
        let site = &listeners[0].sites[0];
        assert_eq!(site.type_, TYPE_PROXY);
        assert_eq!(site.domains, vec!["app.example.com".to_owned()]);
        assert_eq!(site.targets, vec!["http://127.0.0.1:8080".to_owned()]);
        assert!(site.forwarded_headers && site.access_log);
        assert_eq!(site.waf, "waf-main");
    }

    #[test]
    fn maps_users_and_unsupported_types() {
        let doc = serde_json::json!({
            "ReverseProxyRuleList": [{
                "RuleName": "safe",
                "Enable": true,
                "ListenPort": 80,
                "ProxyList": [{
                    "Enable": true,
                    "Domains": ["a.example.com"],
                    "WebServiceType": "textoutput",
                    "CustomOutputText": "hello",
                    "EnableBasicAuth": true,
                    "BasicAuthUser": "alice",
                    "BasicAuthPasswd": "secret",
                    "BasicAuthUserList": ["bob:pw"]
                }]
            }]
        });
        let (report, listeners) = convert_lucky_document(
            &doc,
            LuckyOptions {
                keep_enabled: true,
                dry_run: true,
            },
        );
        assert_eq!(listeners[0].sites[0].type_, TYPE_TEXT);
        assert_eq!(listeners[0].sites[0].text, "hello");
        assert_eq!(listeners[0].sites[0].users, vec!["bob:pw", "alice:secret"]);
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.contains("WAF")));
    }

    #[test]
    fn redirects_and_trusted_proxies() {
        let doc = serde_json::json!({
            "ProxyProtocolTrustedCIDRs": "192.0.2.0/24, bad",
            "ReverseProxyRuleList": [{
                "RuleName": "redirect",
                "Enable": true,
                "ListenPort": 80,
                "ProxyList": [{
                    "Enable": true,
                    "Domains": ["old.example.com"],
                    "Locations": "https://new.example.com",
                    "WebServiceType": "redirect"
                }]
            }]
        });
        let (report, listeners) = convert_lucky_document(&doc, LuckyOptions::default());
        assert_eq!(report.trusted_proxies, vec!["192.0.2.0/24".to_owned()]);
        assert_eq!(listeners[0].sites[0].type_, TYPE_REDIRECT);
        assert!(listeners[0].sites[0].keep_path);
    }
}
