//! Go `internal/dnsprovider` 的 Rust 对应物：DNS 服务商同步与删除协议。
//!
//! 服务商实现只依赖这里定义的同步 HTTP 抽象，便于用本地 fake 客户端覆盖请求细节；
//! 生产环境使用 [`Http`]。

pub mod http;
pub mod providers;

use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{LazyLock, Mutex, Once};
use std::thread;
use std::time::Duration;

pub use http::{Client, Http, Request, Response};

pub const ACTION_UNCHANGED: &str = "unchanged";
pub const ACTION_UPDATED: &str = "updated";
pub const ACTION_CREATED: &str = "created";
pub const DELETE_UNSUPPORTED: &str = "该 DNS 服务商不支持删除解析记录";

/// 要同步到服务商的一条解析记录。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Record {
    pub zone: String,
    pub sub: String,
    pub r#type: String,
    pub value: String,
    pub ttl: i32,
    pub line: String,
    pub remark: String,
}

impl Record {
    pub fn fqdn(&self) -> String {
        if self.sub.is_empty() || self.sub == "@" {
            self.zone.clone()
        } else {
            format!("{}.{}", self.sub, self.zone)
        }
    }

    pub fn rr(&self) -> String {
        if self.sub.is_empty() {
            "@".to_owned()
        } else {
            self.sub.clone()
        }
    }
}

/// 服务商凭据；不同服务商对 ID/Secret 的含义不同，额外字段放在 `extra`。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub id: String,
    pub secret: String,
    pub extra: HashMap<String, String>,
}

/// 服务商配置字段的界面描述，与 Go `dnsprovider.Field` 对应。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Field {
    pub key: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub placeholder: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub multiline: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub required: bool,
}

/// 服务商描述，与 Go `dnsprovider.Meta` 对应。
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    pub name: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id_label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret_label: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra: Vec<Field>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub supports_line: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub doc_url: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub supports_acme: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub supports_remark: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub supports_delete: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError {
    pub status: u16,
    pub body: String,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP {}: {}", self.status, truncate(&self.body, 300))
    }
}

#[derive(Debug)]
pub enum ProviderError {
    Http(HttpError),
    Transport(String),
    Unsupported(String),
    Other(String),
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(error) => write!(f, "{error}"),
            Self::Transport(message) => write!(f, "{message}"),
            Self::Unsupported(message) => write!(f, "{message}"),
            Self::Other(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for ProviderError {}

impl From<HttpError> for ProviderError {
    fn from(error: HttpError) -> Self {
        Self::Http(error)
    }
}

/// 服务商处与待删除记录同名、同类型（同线路）的一条解析。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RemoteRecord {
    pub id: String,
    pub scope: String,
    pub values: Vec<String>,
    pub ttl: i32,
}

/// 已配置凭据的服务商客户端。
pub trait Provider: Send + Sync {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError>;

    fn find_records(
        &self,
        _client: &dyn Client,
        _record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        Err(ProviderError::Unsupported(DELETE_UNSUPPORTED.to_owned()))
    }

    fn remove_record(
        &self,
        _client: &dyn Client,
        _record: &Record,
        _remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        Err(ProviderError::Unsupported(DELETE_UNSUPPORTED.to_owned()))
    }
}

/// 删除服务商处由 Gately 同步的记录；值未知或可能被修改时不删，返回明确错误。
pub fn delete(
    client: &dyn Client,
    provider: &dyn Provider,
    record: &Record,
) -> Result<usize, ProviderError> {
    let found = provider.find_records(client, record)?;
    let targets = pick_targets(&found, record)?;
    for (index, remote) in targets.iter().enumerate() {
        if let Err(error) = provider.remove_record(client, record, remote) {
            return Err(if index == 0 {
                error
            } else {
                ProviderError::Other(format!("已删除 {index} 条，剩余失败: {error}"))
            });
        }
    }
    Ok(targets.len())
}

fn pick_targets(
    found: &[RemoteRecord],
    record: &Record,
) -> Result<Vec<RemoteRecord>, ProviderError> {
    if found.is_empty() {
        return Ok(Vec::new());
    }
    if record.value.is_empty() {
        return Err(ProviderError::Other(format!(
            "Gately 还没有同步过 {} {}，无法确认服务商处的记录由 Gately 写入，未删除；请先同步一次，或到服务商控制台删除",
            record.r#type,
            record.fqdn()
        )));
    }
    let mut targets = Vec::new();
    for remote in found {
        if !remote
            .values
            .iter()
            .any(|value| same_value(&record.r#type, value, &record.value))
        {
            continue;
        }
        if remote.values.len() > 1 {
            return Err(ProviderError::Other(format!(
                "服务商处的 {} {} 记录集还有其他 {} 个值，删除会一并删掉它们，未删除",
                record.r#type,
                record.fqdn(),
                remote.values.len() - 1
            )));
        }
        targets.push(remote.clone());
    }
    if targets.is_empty() {
        return Err(ProviderError::Other(format!(
            "服务商处的 {} {} 记录值与 Gately 最近同步的 {} 不一致，可能已被修改，未删除",
            record.r#type,
            record.fqdn(),
            record.value
        )));
    }
    Ok(targets)
}

/// A/AAAA 按解析后的地址比较；CNAME 忽略大小写与结尾点；TXT 去掉两侧引号。
pub fn same_value(kind: &str, left: &str, right: &str) -> bool {
    if kind == "A" || kind == "AAAA" {
        if let (Ok(a), Ok(b)) = (
            IpAddr::from_str(left.trim()),
            IpAddr::from_str(right.trim()),
        ) {
            return unmap(a) == unmap(b);
        }
    }
    let normalize = |value: &str| {
        let value = value.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap_or(value);
        value.strip_suffix('.').unwrap_or(value).to_owned()
    };
    if kind == "CNAME" {
        normalize(left).eq_ignore_ascii_case(&normalize(right))
    } else {
        normalize(left) == normalize(right)
    }
}

fn unmap(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => v6.to_ipv4().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

pub fn is_retryable(error: &ProviderError) -> bool {
    match error {
        ProviderError::Http(http) => http.status >= 500,
        ProviderError::Transport(_) => true,
        ProviderError::Unsupported(_) | ProviderError::Other(_) => false,
    }
}

const RETRY_DELAYS_MS: [u64; 2] = [500, 1500];

/// 遇到 5xx、超时或连接错误时短退避重试，与 Go `UpsertWithRetry` 一致。
pub fn upsert_with_retry(
    client: &dyn Client,
    provider: &dyn Provider,
    record: &Record,
) -> Result<String, ProviderError> {
    let mut result = provider.upsert(client, record);
    for delay in RETRY_DELAYS_MS {
        match &result {
            Ok(_) => break,
            Err(error) if !is_retryable(error) => break,
            Err(_) => thread::sleep(Duration::from_millis(delay)),
        }
        result = provider.upsert(client, record);
    }
    result
}

type Factory = fn(&Credentials, Option<&str>) -> Result<Box<dyn Provider>, ProviderError>;

#[derive(Clone, Copy)]
struct RegistryEntry {
    factory: Factory,
    supports_delete: bool,
}

static REGISTRY: LazyLock<Mutex<HashMap<String, RegistryEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static REGISTERED: Once = Once::new();

fn registry() -> std::sync::MutexGuard<'static, HashMap<String, RegistryEntry>> {
    REGISTRY.lock().unwrap_or_else(|error| error.into_inner())
}

pub fn register(
    name: &'static str,
    supports_delete: bool,
    factory: Factory,
) -> Result<(), ProviderError> {
    let mut entries = registry();
    if entries.contains_key(name) {
        return Err(ProviderError::Other(format!("重复注册 DNS 服务商: {name}")));
    }
    entries.insert(
        name.to_owned(),
        RegistryEntry {
            factory,
            supports_delete,
        },
    );
    Ok(())
}

/// 是否支持从服务商删除解析记录。
pub fn supports_delete(name: &str) -> bool {
    REGISTERED.call_once(|| {
        if let Err(error) = providers::register_all() {
            eprintln!("注册 DNS 服务商失败: {error}");
        }
    });
    matches!(
        name,
        "alidns"
            | "cloudflare"
            | "tencentcloud"
            | "dnspod"
            | "dnspodcom"
            | "huaweicloud"
            | "godaddy"
            | "porkbun"
            | "dynv6"
            | "route53"
            | "gandi"
            | "ns1"
            | "bunny"
            | "ovh"
    ) || registry()
        .get(name)
        .is_some_and(|entry| entry.supports_delete)
}

/// 创建已配置凭据的服务商客户端；`endpoint` 仅供测试替换接口地址。
pub fn create(
    name: &str,
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    REGISTERED.call_once(|| {
        if let Err(error) = providers::register_all() {
            eprintln!("注册 DNS 服务商失败: {error}");
        }
    });
    let Some(entry) = registry().get(name).copied() else {
        return Err(ProviderError::Other(format!(
            "不支持的 DNS 服务商 {name:?}"
        )));
    };
    (entry.factory)(credentials, endpoint)
}

pub fn registered_names() -> Vec<String> {
    REGISTERED.call_once(|| {
        if let Err(error) = providers::register_all() {
            eprintln!("注册 DNS 服务商失败: {error}");
        }
    });
    let mut names = registry().keys().cloned().collect::<Vec<_>>();
    names.sort();
    names
}

pub fn require_credentials(
    credentials: &Credentials,
    need_id: bool,
    need_secret: bool,
) -> Result<(), ProviderError> {
    if need_id && credentials.id.trim().is_empty() {
        return Err(ProviderError::Other("缺少凭据 ID".to_owned()));
    }
    if need_secret && credentials.secret.trim().is_empty() {
        return Err(ProviderError::Other("缺少凭据 Secret".to_owned()));
    }
    Ok(())
}

/// 检查响应状态并把正文解析为 JSON。
pub fn parse_response<T: DeserializeOwned>(response: &Response) -> Result<T, ProviderError> {
    if !(200..300).contains(&response.status) {
        return Err(HttpError {
            status: response.status,
            body: truncate(&String::from_utf8_lossy(&response.body), 4 << 20),
        }
        .into());
    }
    if response.body.is_empty() {
        return Err(ProviderError::Other("服务商返回空响应".to_owned()));
    }
    serde_json::from_slice(&response.body).map_err(|error| {
        ProviderError::Other(format!(
            "解析响应失败: {error}: {}",
            truncate(&String::from_utf8_lossy(&response.body), 300)
        ))
    })
}

pub fn ensure_success(response: &Response) -> Result<(), ProviderError> {
    if !(200..300).contains(&response.status) {
        return Err(HttpError {
            status: response.status,
            body: truncate(&String::from_utf8_lossy(&response.body), 4 << 20),
        }
        .into());
    }
    Ok(())
}

pub fn truncate(value: &str, limit: usize) -> String {
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = collapsed.chars();
    let kept = chars.by_ref().take(limit).collect::<String>();
    if chars.next().is_some() {
        format!("{kept}...")
    } else {
        kept
    }
}

pub fn redact_secret(message: &str, secret: &str) -> String {
    if secret.is_empty() {
        return message.to_owned();
    }
    let encoded: String = url::form_urlencoded::byte_serialize(secret.as_bytes()).collect();
    message.replace(secret, "***").replace(&encoded, "***")
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
    mac.update(data);
    hex::encode(mac.finalize().into_bytes())
}

pub fn hmac_sha256_base64(key: &[u8], data: &[u8]) -> String {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
    mac.update(data);
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}

pub fn hmac_sha1_base64(key: &[u8], data: &[u8]) -> String {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
    mac.update(data);
    base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
}

pub fn base64_encode(data: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(data)
}

pub fn unix_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

/// UTC 时间格式化，支持 `YYYYMMDDTHHMMSSZ` 与 `YYYY-MM-DDTHH:MM:SSZ`。
pub fn format_utc(seconds: i64, compact: bool) -> String {
    let days = seconds.div_euclid(86_400);
    let day_seconds = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = day_seconds / 3600;
    let minute = (day_seconds % 3600) / 60;
    let second = day_seconds % 60;
    if compact {
        format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    }
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_helpers_match_go() {
        let root = Record {
            zone: "example.com".into(),
            sub: "@".into(),
            ..Record::default()
        };
        assert_eq!(root.fqdn(), "example.com");
        assert_eq!(root.rr(), "@");
        let child = Record {
            zone: "example.com".into(),
            sub: "www".into(),
            ..Record::default()
        };
        assert_eq!(child.fqdn(), "www.example.com");
        assert_eq!(child.rr(), "www");
    }

    #[test]
    fn compares_dns_values_like_go() {
        assert!(same_value("A", " 203.0.113.7 ", "203.0.113.7"));
        assert!(same_value("AAAA", "2001:0DB8::1", "2001:db8::1"));
        assert!(same_value("CNAME", "WWW.Example.com.", "www.example.com"));
        assert!(same_value("TXT", "\"token\"", "token"));
        assert!(!same_value("A", "203.0.113.8", "203.0.113.7"));
    }

    struct FixedProvider {
        found: Vec<RemoteRecord>,
    }

    impl Provider for FixedProvider {
        fn upsert(&self, _client: &dyn Client, _record: &Record) -> Result<String, ProviderError> {
            Ok(ACTION_UNCHANGED.to_owned())
        }

        fn find_records(
            &self,
            _client: &dyn Client,
            _record: &Record,
        ) -> Result<Vec<RemoteRecord>, ProviderError> {
            Ok(self.found.clone())
        }

        fn remove_record(
            &self,
            _client: &dyn Client,
            _record: &Record,
            _remote: &RemoteRecord,
        ) -> Result<(), ProviderError> {
            Ok(())
        }
    }

    struct NoopClient;

    impl Client for NoopClient {
        fn execute(&self, _request: &Request) -> Result<Response, ProviderError> {
            Ok(Response {
                status: 200,
                body: Vec::new(),
            })
        }
    }

    #[test]
    fn delete_refuses_unknown_or_ambiguous_values() {
        let client = NoopClient;
        let record = Record {
            zone: "example.com".into(),
            sub: "www".into(),
            r#type: "A".into(),
            value: "203.0.113.7".into(),
            ttl: 600,
            ..Record::default()
        };
        let missing = FixedProvider { found: Vec::new() };
        assert_eq!(delete(&client, &missing, &record).unwrap(), 0);

        let unknown = FixedProvider {
            found: vec![RemoteRecord {
                id: "1".into(),
                values: vec!["203.0.113.7".into()],
                ..RemoteRecord::default()
            }],
        };
        let no_value = Record {
            value: String::new(),
            ..record.clone()
        };
        assert!(delete(&client, &unknown, &no_value).is_err());

        let shared = FixedProvider {
            found: vec![RemoteRecord {
                id: "1".into(),
                values: vec!["203.0.113.7".into(), "203.0.113.8".into()],
                ..RemoteRecord::default()
            }],
        };
        assert!(delete(&client, &shared, &record).is_err());
        assert_eq!(delete(&client, &unknown, &record).unwrap(), 1);
    }

    #[test]
    fn retry_only_transient_errors() {
        let http_500 = ProviderError::Http(HttpError {
            status: 500,
            body: "busy".into(),
        });
        let http_400 = ProviderError::Http(HttpError {
            status: 400,
            body: "bad".into(),
        });
        assert!(is_retryable(&http_500));
        assert!(!is_retryable(&http_400));
        assert!(is_retryable(&ProviderError::Transport("timeout".into())));
    }

    #[test]
    fn registry_matches_go_names_and_delete_capabilities() {
        let names = registered_names();
        assert_eq!(names.len(), 36, "Go 注册 36 家服务商");
        let expected_no_delete = ["callback", "duckdns", "dynadot", "dyndns2", "namecheap"];
        for name in &names {
            assert_eq!(
                supports_delete(name),
                !expected_no_delete.contains(&name.as_str()),
                "服务商 {name} 的删除能力与 Go 不一致"
            );
        }
        for name in expected_no_delete {
            assert!(names.iter().any(|registered| registered == name));
        }
    }
}
