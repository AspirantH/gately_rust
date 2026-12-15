//! Cloudflare API 客户端与隧道远程 ingress 配置。

use crate::rules;
use base64::{engine::general_purpose, Engine as _};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use url::form_urlencoded;

const DEFAULT_ENDPOINT: &str = "https://api.cloudflare.com/client/v4";
const DEFAULT_CATCH_ALL: &str = "http_status:404";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenInfo {
    #[serde(default, rename = "a")]
    pub account_tag: String,
    #[serde(default, rename = "t")]
    pub tunnel_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressRule {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(default)]
    pub service: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_request: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressUpdate {
    #[serde(default)]
    pub version: i64,
    pub rules: Option<Vec<IngressRule>>,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub catch_all: String,
    #[serde(default)]
    pub sync_dns: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsResult {
    pub hostname: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub existing: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngressView {
    pub tunnel_id: String,
    pub version: i64,
    pub source: String,
    pub rules: Vec<IngressRule>,
    pub catch_all: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<DnsResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteConfig {
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub config: Value,
}

fn hostname_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])$",
        )
        .expect("固定的正则应能编译")
    })
}

/// 解析隧道令牌中的账号与隧道 ID；令牌是四种 base64 编码之一的 JSON。
pub fn parse_token(token: &str) -> Result<TokenInfo, String> {
    let token = token.trim();
    let engines = [
        general_purpose::STANDARD,
        general_purpose::STANDARD_NO_PAD,
        general_purpose::URL_SAFE,
        general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        let Ok(bytes) = engine.decode(token) else {
            continue;
        };
        let Ok(info) = serde_json::from_slice::<TokenInfo>(&bytes) else {
            continue;
        };
        if !info.account_tag.is_empty() && !info.tunnel_id.is_empty() {
            return Ok(info);
        }
    }
    Err("无法从隧道令牌解析账号与隧道 ID，请确认令牌完整".into())
}

pub fn normalize_rules(rules: &mut [IngressRule]) -> Result<(), String> {
    for (index, rule) in rules.iter_mut().enumerate() {
        rule.hostname = rule.hostname.trim().to_lowercase();
        if rule.hostname.ends_with('.') {
            rule.hostname.pop();
        }
        rule.path = rule.path.trim().to_owned();
        rule.service = rules::normalize_service(&rule.service);
        if rule.hostname.is_empty() && rule.path.is_empty() {
            return Err(format!("第 {} 条规则需要填写主机名或路径", index + 1));
        }
        if !rule.hostname.is_empty() && !hostname_re().is_match(&rule.hostname) {
            return Err(format!(
                "第 {} 条规则的主机名 {} 格式不正确",
                index + 1,
                rule.hostname
            ));
        }
        if !rule.path.is_empty() && Regex::new(&rule.path).is_err() {
            return Err(format!("第 {} 条规则的路径不是有效的正则表达式", index + 1));
        }
        if rule.service.is_empty() {
            return Err(format!("第 {} 条规则需要填写服务", index + 1));
        }
        if let Err(error) = rules::validate_service(&rule.service) {
            return Err(format!("第 {} 条规则: {error}", index + 1));
        }
        if rule.origin_request.as_ref().is_some_and(|value| {
            value.is_null() || value.as_object().is_some_and(|map| map.is_empty())
        }) {
            rule.origin_request = None;
        }
    }
    Ok(())
}

pub fn normalize_catch_all(value: &str) -> String {
    let normalized = rules::normalize_service(value);
    if normalized.is_empty() {
        DEFAULT_CATCH_ALL.to_owned()
    } else {
        normalized
    }
}

pub fn validate_service(value: &str) -> Result<(), String> {
    rules::validate_service(value)
}

pub fn split_ingress(config: &Value) -> Result<(Vec<IngressRule>, IngressRule), String> {
    let mut catch_all = IngressRule {
        service: DEFAULT_CATCH_ALL.to_owned(),
        ..IngressRule::default()
    };
    let Some(raw) = config.get("ingress").filter(|value| !value.is_null()) else {
        return Ok((Vec::new(), catch_all));
    };
    let mut rules: Vec<IngressRule> = serde_json::from_value(raw.clone())
        .map_err(|error| format!("无法解析隧道的路由规则: {error}"))?;
    if let Some(last) = rules.pop_if(|rule| rule.hostname.is_empty() && rule.path.is_empty()) {
        catch_all = last;
    }
    Ok((rules, catch_all))
}

pub fn build_view(info: &TokenInfo, config: &RemoteConfig) -> Result<IngressView, String> {
    let (mut rules, catch_all) = split_ingress(&config.config)?;
    if rules.is_empty() {
        rules = Vec::new();
    }
    Ok(IngressView {
        tunnel_id: info.tunnel_id.clone(),
        version: config.version,
        source: config.source.clone(),
        rules,
        catch_all: catch_all.service,
        dns: Vec::new(),
    })
}

fn escape_segment(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn escape_query(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn config_path(info: &TokenInfo) -> String {
    format!(
        "/accounts/{}/cfd_tunnel/{}/configurations",
        escape_segment(&info.account_tag),
        escape_segment(&info.tunnel_id)
    )
}

/// 可替换的 HTTP 边界，便于测试 Cloudflare API 的读写流程。
pub trait Transport: Send + Sync {
    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<(u16, Value), String>;
}

struct CurlTransport {
    endpoint: String,
    token: String,
}

impl Transport for CurlTransport {
    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<(u16, Value), String> {
        let mut args: Vec<String> = vec![
            "-sS".into(),
            "-X".into(),
            method.to_owned(),
            "-H".into(),
            format!("Authorization: Bearer {}", self.token),
            "-H".into(),
            "Content-Type: application/json".into(),
            "--max-time".into(),
            "30".into(),
            "-w".into(),
            "\n%{http_code}".into(),
        ];
        if body.is_some() {
            args.push("--data-binary".into());
            args.push("@-".into());
        }
        args.push(format!("{}{}", self.endpoint, path));
        let mut command = Command::new("curl");
        command
            .args(&args)
            .stdin(if body.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|error| format!("访问 Cloudflare API 失败: {error}"))?;
        if let (Some(payload), Some(stdin)) = (body, child.stdin.take()) {
            let mut stdin = stdin;
            let _ = stdin.write_all(payload.to_string().as_bytes());
        }
        let output = child
            .wait_with_output()
            .map_err(|error| format!("访问 Cloudflare API 失败: {error}"))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            return Err(format!(
                "访问 Cloudflare API 失败: {}",
                if stderr.is_empty() {
                    output.status.to_string()
                } else {
                    stderr
                }
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let (body, status) = match text.rfind('\n') {
            Some(index) => (&text[..index], &text[index + 1..]),
            None => ("", text.as_ref()),
        };
        let status = status.trim().parse::<u16>().unwrap_or(0);
        let value = serde_json::from_str(body).unwrap_or(Value::Null);
        Ok((status, value))
    }
}

pub struct Client {
    transport: Box<dyn Transport>,
}

impl Client {
    pub fn new(token: &str) -> Self {
        Self::with_endpoint(token, DEFAULT_ENDPOINT)
    }

    pub fn with_endpoint(token: &str, endpoint: &str) -> Self {
        Self {
            transport: Box::new(CurlTransport {
                endpoint: endpoint.trim_end_matches('/').to_owned(),
                token: token.to_owned(),
            }),
        }
    }

    #[cfg(test)]
    pub fn with_transport(transport: Box<dyn Transport>) -> Self {
        Self { transport }
    }

    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<Value, String> {
        let (status, envelope) = self.transport.call(method, path, body)?;
        if !envelope.is_object() {
            return Err(format!("Cloudflare API 返回 HTTP {status}"));
        }
        let success = envelope
            .get("success")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !success {
            let mut messages = Vec::new();
            if let Some(errors) = envelope.get("errors").and_then(Value::as_array) {
                for error in errors {
                    let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
                    let message = error
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    messages.push(format!("{code} {message}"));
                }
            }
            if messages.is_empty() {
                messages.push(format!("HTTP {status}"));
            }
            return Err(format!("Cloudflare: {}", messages.join("; ")));
        }
        Ok(envelope.get("result").cloned().unwrap_or(Value::Null))
    }

    pub fn get_config(&self, info: &TokenInfo) -> Result<RemoteConfig, String> {
        let result = self.call("GET", &config_path(info), None)?;
        let mut config: RemoteConfig =
            serde_json::from_value(result).map_err(|error| format!("解析远程配置失败: {error}"))?;
        if !config.config.is_object() {
            config.config = json!({});
        }
        Ok(config)
    }

    pub fn put_config(&self, info: &TokenInfo, config: Value) -> Result<RemoteConfig, String> {
        let result = self.call("PUT", &config_path(info), Some(json!({"config": config})))?;
        serde_json::from_value(result).map_err(|error| format!("解析远程配置失败: {error}"))
    }

    fn zone_for(
        &self,
        account: &str,
        host: &str,
        cache: &mut HashMap<String, String>,
    ) -> Result<String, String> {
        let labels: Vec<&str> = host.trim_start_matches("*.").split('.').collect();
        for index in 0..labels.len().saturating_sub(1) {
            let name = labels[index..].join(".");
            if let Some(id) = cache.get(&name) {
                if !id.is_empty() {
                    return Ok(id.clone());
                }
                continue;
            }
            let path = format!(
                "/zones?name={}&account.id={}",
                escape_query(&name),
                escape_query(account)
            );
            let result = self.call("GET", &path, None)?;
            let mut found = String::new();
            if let Some(zones) = result.as_array() {
                for zone in zones {
                    if zone
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|value| value.eq_ignore_ascii_case(&name))
                    {
                        found = zone
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        if !found.is_empty() {
                            break;
                        }
                    }
                }
            }
            cache.insert(name, found.clone());
            if !found.is_empty() {
                return Ok(found);
            }
        }
        Err(format!("API 令牌可访问的域名中没有 {host}，请确认域名托管在 Cloudflare 且令牌有该域名的 DNS 编辑权限"))
    }

    fn ensure_cname(
        &self,
        account: &str,
        host: &str,
        target: &str,
        cache: &mut HashMap<String, String>,
    ) -> DnsResult {
        let mut result = DnsResult {
            hostname: host.to_owned(),
            status: String::new(),
            existing: String::new(),
            error: String::new(),
        };
        let zone = match self.zone_for(account, host, cache) {
            Ok(zone) => zone,
            Err(error) => {
                result.status = "failed".into();
                result.error = error;
                return result;
            }
        };
        let path = format!(
            "/zones/{}/dns_records?name={}",
            escape_segment(&zone),
            escape_query(host)
        );
        let records = match self.call("GET", &path, None) {
            Ok(value) => value,
            Err(error) => {
                result.status = "failed".into();
                result.error = error;
                return result;
            }
        };
        if let Some(records) = records.as_array() {
            for record in records {
                let name = record
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !name.eq_ignore_ascii_case(host) {
                    continue;
                }
                let kind = record
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let content = record
                    .get("content")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let proxied = record
                    .get("proxied")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if kind.eq_ignore_ascii_case("CNAME")
                    && content.trim_end_matches('.').eq_ignore_ascii_case(target)
                {
                    if proxied {
                        result.status = "unchanged".into();
                    } else {
                        result.status = "conflict".into();
                        result.existing = format!("{kind} {content} (DNS only)");
                    }
                    return result;
                }
                result.status = "conflict".into();
                result.existing = format!("{kind} {content}");
                return result;
            }
        }
        let path = format!("/zones/{}/dns_records", escape_segment(&zone));
        let record = json!({
            "type": "CNAME",
            "name": host,
            "content": target,
            "ttl": 1,
            "proxied": true,
            "comment": "Gately cloudflared",
        });
        match self.call("POST", &path, Some(record)) {
            Ok(_) => result.status = "created".into(),
            Err(error) => {
                result.status = "failed".into();
                result.error = error;
            }
        }
        result
    }

    pub fn sync_dns(&self, info: &TokenInfo, rules: &[IngressRule]) -> Vec<DnsResult> {
        let target = format!("{}.cfargotunnel.com", info.tunnel_id);
        let mut cache = HashMap::new();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for rule in rules {
            if rule.hostname.is_empty() || !seen.insert(rule.hostname.clone()) {
                continue;
            }
            out.push(self.ensure_cname(&info.account_tag, &rule.hostname, &target, &mut cache));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_token_with_standard_and_url_base64() {
        let raw = r#"{"a":"account","t":"tunnel","s":"secret"}"#;
        let standard = general_purpose::STANDARD.encode(raw);
        let url_safe = general_purpose::URL_SAFE_NO_PAD.encode(raw);
        for token in [standard, url_safe] {
            let info = parse_token(&token).unwrap();
            assert_eq!(info.account_tag, "account");
            assert_eq!(info.tunnel_id, "tunnel");
        }
        assert!(parse_token("not-base64").is_err());
    }

    #[test]
    fn normalizes_and_validates_rules() {
        let mut rules = vec![IngressRule {
            hostname: "  WWW.Example.COM. ".into(),
            path: "^/api".into(),
            service: "http://127.0.0.1:8080/".into(),
            origin_request: Some(json!({})),
        }];
        normalize_rules(&mut rules).unwrap();
        assert_eq!(rules[0].hostname, "www.example.com");
        assert!(rules[0].origin_request.is_none());
        let (split, catch_all) = split_ingress(&json!({
            "ingress": [
                {"hostname":"a.example.com","service":"http_status:200"},
                {"service":"http_status:503"}
            ]
        }))
        .unwrap();
        assert_eq!(split.len(), 1);
        assert_eq!(catch_all.service, "http_status:503");
    }

    struct FakeTransport {
        config: Value,
        put_calls: std::sync::atomic::AtomicUsize,
    }

    impl Transport for FakeTransport {
        fn call(
            &self,
            method: &str,
            _path: &str,
            _body: Option<Value>,
        ) -> Result<(u16, Value), String> {
            if method == "PUT" {
                self.put_calls
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            Ok((200, json!({"success": true, "result": self.config})))
        }
    }

    #[test]
    fn client_reads_and_writes_remote_config() {
        let config = json!({
            "version": 7,
            "source": "cloudflare",
            "config": {"ingress":[{"service":"http_status:404"}]}
        });
        let transport = Box::new(FakeTransport {
            config: config.clone(),
            put_calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let client = Client::with_transport(transport);
        let info = TokenInfo {
            account_tag: "account".into(),
            tunnel_id: "tunnel".into(),
        };
        let loaded = client.get_config(&info).unwrap();
        assert_eq!(loaded.version, 7);
        let view = build_view(&info, &loaded).unwrap();
        assert_eq!(view.catch_all, "http_status:404");
        let mut object = loaded.config.clone();
        object["ingress"] = json!([{"service":"http_status:404"}]);
        client.put_config(&info, object).unwrap();
    }
}
