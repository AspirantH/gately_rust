//! 华为云 DNS，AK/SK 签名（SDK-HMAC-SHA256）。
//! 文档：https://support.huaweicloud.com/api-dns/dns_api_64001.html

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{
    format_utc, hmac_sha256_hex, require_credentials, sha256_hex, truncate, unix_seconds, Client,
    Credentials, HttpError, Provider, ProviderError, Record, RemoteRecord, Request, ACTION_CREATED,
    ACTION_UNCHANGED, ACTION_UPDATED,
};

const DEFAULT_ENDPOINT: &str = "https://dns.myhuaweicloud.com";
const SIGNED_HEADERS: &str = "host;x-sdk-date";

pub fn register() -> Result<(), ProviderError> {
    crate::register("huaweicloud", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(HuaweiCloud::new(credentials, endpoint)?))
}

pub struct HuaweiCloud {
    ak: String,
    sk: String,
    endpoint: String,
}

impl HuaweiCloud {
    pub fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Self, ProviderError> {
        require_credentials(credentials, true, true)?;
        Ok(Self {
            ak: credentials.id.clone(),
            sk: credentials.secret.clone(),
            endpoint: endpoint.unwrap_or(DEFAULT_ENDPOINT).to_owned(),
        })
    }

    fn call<T: DeserializeOwned + Default>(
        &self,
        client: &dyn Client,
        method: &str,
        path: &str,
        query: &BTreeMap<String, String>,
        body: Option<&serde_json::Value>,
    ) -> Result<T, ProviderError> {
        let payload = body
            .map(|value| serde_json::to_vec(value).unwrap_or_default())
            .unwrap_or_default();
        let mut url = format!("{}{}", self.endpoint, path);
        if !query.is_empty() {
            url.push('?');
            url.push_str(&query_string(query));
        }
        let date = format_utc(unix_seconds(), true);
        let authorization = sign(&url, method, &payload, &self.ak, &self.sk, &date);
        let request = Request::new(method, url)
            .header("Content-Type", "application/json")
            .header("X-Sdk-Date", date)
            .header("Authorization", authorization)
            .body(payload);
        let response = client.execute(&request)?;
        if !(200..300).contains(&response.status) {
            if let Ok(api_error) = serde_json::from_slice::<HwError>(&response.body) {
                if !api_error.code.is_empty() {
                    return Err(ProviderError::Other(format!(
                        "华为云: {} ({})",
                        api_error.message, api_error.code
                    )));
                }
            }
            return Err(HttpError {
                status: response.status,
                body: truncate(&String::from_utf8_lossy(&response.body), 4 << 20),
            }
            .into());
        }
        if response.body.is_empty() {
            return Ok(T::default());
        }
        serde_json::from_slice(&response.body).map_err(|error| {
            ProviderError::Other(format!(
                "解析响应失败: {error}: {}",
                truncate(&String::from_utf8_lossy(&response.body), 300)
            ))
        })
    }

    /// 按名称查找域名 ID；匹配不到时返回明确错误。
    fn zone_id(&self, client: &dyn Client, zone: &str) -> Result<String, ProviderError> {
        let query = BTreeMap::from([
            ("name".to_owned(), format!("{zone}.")),
            ("search_mode".to_owned(), "equal".to_owned()),
        ]);
        let zones: HwZones = self.call(client, "GET", "/v2/zones", &query, None)?;
        let mut zid = String::new();
        for item in zones.zones {
            if item.name.trim_end_matches('.').eq_ignore_ascii_case(zone) {
                zid = item.id;
            }
        }
        if zid.is_empty() {
            return Err(ProviderError::Other(format!(
                "华为云账号下未找到域名 {zone}"
            )));
        }
        Ok(zid)
    }

    fn recordsets(
        &self,
        client: &dyn Client,
        zid: &str,
        fqdn: &str,
        typ: &str,
    ) -> Result<Vec<HwRecordset>, ProviderError> {
        let query = BTreeMap::from([
            ("name".to_owned(), fqdn.to_owned()),
            ("search_mode".to_owned(), "equal".to_owned()),
            ("type".to_owned(), typ.to_owned()),
        ]);
        let sets: HwRecordsets = self.call(
            client,
            "GET",
            &format!("/v2/zones/{zid}/recordsets"),
            &query,
            None,
        )?;
        Ok(sets.recordsets)
    }
}

impl Provider for HuaweiCloud {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let zid = self.zone_id(client, &record.zone)?;
        let fqdn = format!("{}.", record.fqdn());
        let sets = self.recordsets(client, &zid, &fqdn, &record.r#type)?;
        let mut body = HwRecordset {
            name: fqdn.clone(),
            r#type: record.r#type.clone(),
            ttl: record.ttl,
            records: vec![record.value.clone()],
            description: record.remark.clone(),
            ..HwRecordset::default()
        };
        for set in sets {
            if !set.name.eq_ignore_ascii_case(&fqdn) || set.r#type != record.r#type {
                continue;
            }
            if record.ttl <= 0 {
                // 未指定 TTL 时更新为默认的 300
                body.ttl = 300;
            }
            let value_same = set.records.len() == 1
                && set.records[0] == record.value
                && (record.ttl == 0 || set.ttl == record.ttl);
            if value_same && (record.remark.is_empty() || set.description == record.remark) {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            let body_value = serde_json::to_value(&body).unwrap_or_default();
            self.call::<serde_json::Value>(
                client,
                "PUT",
                &format!("/v2/zones/{zid}/recordsets/{}", set.id),
                &BTreeMap::new(),
                Some(&body_value),
            )?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        let body_value = serde_json::to_value(&body).unwrap_or_default();
        self.call::<serde_json::Value>(
            client,
            "POST",
            &format!("/v2/zones/{zid}/recordsets"),
            &BTreeMap::new(),
            Some(&body_value),
        )?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let zid = self.zone_id(client, &record.zone)?;
        let fqdn = format!("{}.", record.fqdn());
        let sets = self.recordsets(client, &zid, &fqdn, &record.r#type)?;
        let mut out = Vec::new();
        for set in sets {
            if set.name.eq_ignore_ascii_case(&fqdn) && set.r#type == record.r#type {
                out.push(RemoteRecord {
                    id: set.id,
                    scope: zid.clone(),
                    values: set.records,
                    ..RemoteRecord::default()
                });
            }
        }
        Ok(out)
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        _record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        self.call::<serde_json::Value>(
            client,
            "DELETE",
            &format!("/v2/zones/{}/recordsets/{}", remote.scope, remote.id),
            &BTreeMap::new(),
            None,
        )?;
        Ok(())
    }
}

/// 按 RFC3986 编码，与华为云 APIG SDK 的 huaweiEscape 保持一致。
fn huawei_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn query_string(query: &BTreeMap<String, String>) -> String {
    query
        .iter()
        .map(|(key, value)| format!("{}={}", huawei_escape(key), huawei_escape(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// 对请求签名并设置 X-Sdk-Date 与 Authorization 头。
fn sign(url: &str, method: &str, body: &[u8], ak: &str, sk: &str, date: &str) -> String {
    let parsed = url::Url::parse(url);
    let host = parsed
        .as_ref()
        .ok()
        .map(|url| {
            let host = url.host_str().unwrap_or_default();
            match url.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_owned(),
            }
        })
        .unwrap_or_default();
    let mut path = parsed
        .as_ref()
        .ok()
        .map(|url| url.path().to_owned())
        .unwrap_or_default();
    if !path.ends_with('/') {
        path.push('/');
    }
    let canonical_query = parsed
        .as_ref()
        .ok()
        .map(|url| {
            let mut pairs = url
                .query_pairs()
                .map(|(key, value)| (huawei_escape(&key), huawei_escape(&value)))
                .collect::<Vec<_>>();
            pairs.sort();
            pairs
        })
        .unwrap_or_default()
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&");
    let canonical_headers = format!("host:{host}\nx-sdk-date:{date}\n");
    let canonical_request = format!(
        "{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{SIGNED_HEADERS}\n{}",
        sha256_hex(body)
    );
    let string_to_sign = format!(
        "SDK-HMAC-SHA256\n{date}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let signature = hmac_sha256_hex(sk.as_bytes(), string_to_sign.as_bytes());
    format!("SDK-HMAC-SHA256 Access={ak}, SignedHeaders={SIGNED_HEADERS}, Signature={signature}")
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HwError {
    code: String,
    message: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HwZone {
    id: String,
    name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HwZones {
    zones: Vec<HwZone>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HwRecordsets {
    recordsets: Vec<HwRecordset>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct HwRecordset {
    #[serde(skip_serializing_if = "String::is_empty")]
    id: String,
    name: String,
    r#type: String,
    #[serde(skip_serializing_if = "is_zero")]
    ttl: i32,
    records: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    description: String,
}

fn is_zero(value: &i32) -> bool {
    *value == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeClient {
        requests: Mutex<Vec<Request>>,
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            let body = if request.url.contains("/v2/zones?") {
                r#"{"zones":[{"id":"z1","name":"example.com."}]}"#
            } else if request.url.contains("/v2/zones/z1/recordsets?") && request.method == "GET" {
                r#"{"recordsets":[]}"#
            } else {
                r#"{}"#
            };
            Ok(Response {
                status: 200,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    fn provider() -> HuaweiCloud {
        HuaweiCloud::new(
            &Credentials {
                id: "ak".into(),
                secret: "sk".into(),
                ..Credentials::default()
            },
            Some("http://127.0.0.1:8080"),
        )
        .unwrap()
    }

    fn record() -> Record {
        Record {
            zone: "example.com".into(),
            sub: "home".into(),
            r#type: "A".into(),
            value: "203.0.113.2".into(),
            ttl: 300,
            remark: "note".into(),
            ..Record::default()
        }
    }

    #[test]
    fn signature_headers_query_and_create_body() {
        let client = FakeClient::default();
        assert_eq!(
            provider().upsert(&client, &record()).unwrap(),
            ACTION_CREATED
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        let zones = &requests[0];
        assert_eq!(zones.method, "GET");
        assert_eq!(
            zones.url,
            "http://127.0.0.1:8080/v2/zones?name=example.com.&search_mode=equal"
        );
        let auth = zones
            .headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .map(|(_, v)| v)
            .unwrap();
        assert!(auth
            .starts_with("SDK-HMAC-SHA256 Access=ak, SignedHeaders=host;x-sdk-date, Signature="));
        assert!(zones.headers.iter().any(|(k, _)| k == "X-Sdk-Date"));
        let create = &requests[2];
        assert_eq!(create.method, "POST");
        let body: serde_json::Value = serde_json::from_slice(&create.body).unwrap();
        assert_eq!(body["name"], "home.example.com.");
        assert_eq!(body["ttl"], 300);
        assert_eq!(body["records"][0], "203.0.113.2");
        assert_eq!(body["description"], "note");
        assert!(body.get("id").is_none());
    }

    #[test]
    fn find_and_remove_use_zone_scope() {
        struct Sets;
        impl Client for Sets {
            fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
                let body = if request.url.contains("/v2/zones?") {
                    r#"{"zones":[{"id":"z1","name":"example.com."}]}"#
                } else if request.method == "GET" {
                    r#"{"recordsets":[{"id":"rs1","name":"home.example.com.","type":"A","ttl":300,"records":["203.0.113.2"]}]}"#
                } else {
                    r#"{}"#
                };
                Ok(Response {
                    status: 200,
                    body: body.as_bytes().to_vec(),
                })
            }
        }
        let provider = provider();
        let found = provider.find_records(&Sets, &record()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "rs1");
        assert_eq!(found[0].scope, "z1");
        assert_eq!(found[0].values, vec!["203.0.113.2"]);
        provider.remove_record(&Sets, &record(), &found[0]).unwrap();
    }

    #[test]
    fn api_error_code_is_translated() {
        struct Fail;
        impl Client for Fail {
            fn execute(&self, _: &Request) -> Result<Response, ProviderError> {
                Ok(Response {
                    status: 403,
                    body: br#"{"code":"DNS.0001","message":"forbidden"}"#.to_vec(),
                })
            }
        }
        let error = provider().upsert(&Fail, &record()).unwrap_err();
        assert_eq!(error.to_string(), "华为云: forbidden (DNS.0001)");
    }
}
