//! OVHcloud DNS。Application Key / Secret 存于 ID / Secret，Consumer Key 与接入点存于 extra。

use crate::{
    ensure_success, require_credentials, truncate, unix_seconds, Client, Credentials, Provider,
    ProviderError, Record, RemoteRecord, Request, Response, ACTION_CREATED, ACTION_UNCHANGED,
    ACTION_UPDATED,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use sha1::{Digest, Sha1};
use std::sync::Mutex;
use url::Url;

pub fn register() -> Result<(), ProviderError> {
    crate::register("ovh", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(new(credentials, endpoint)?))
}

fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Ovh, ProviderError> {
    require_credentials(credentials, true, true)?;
    let consumer = credentials
        .extra
        .get("consumerKey")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ProviderError::Other("缺少 Consumer Key".to_owned()))?
        .to_owned();
    let configured = endpoint
        .filter(|value| !value.trim().is_empty())
        .or_else(|| {
            credentials
                .extra
                .get("endpoint")
                .map(|value| value.as_str())
        })
        .unwrap_or("");
    Ok(Ovh {
        app: credentials.id.clone(),
        secret: credentials.secret.clone(),
        consumer,
        endpoint: ovh_endpoint(configured)?,
        clock: Mutex::new((0, false)),
    })
}

fn ovh_endpoint(name: &str) -> Result<String, ProviderError> {
    let name = name.trim();
    let endpoint = match name {
        "" | "ovh-eu" => "https://eu.api.ovh.com/1.0".to_owned(),
        "ovh-ca" => "https://ca.api.ovh.com/1.0".to_owned(),
        "ovh-us" => "https://api.us.ovhcloud.com/1.0".to_owned(),
        other => {
            let parsed =
                Url::parse(other).map_err(|_| ProviderError::Other("OVH 接入点无效".to_owned()))?;
            if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                return Err(ProviderError::Other("OVH 接入点无效".to_owned()));
            }
            other.trim_end_matches('/').to_owned()
        }
    };
    Ok(endpoint)
}

struct Ovh {
    app: String,
    secret: String,
    consumer: String,
    endpoint: String,
    /// (本机与服务器的时间差秒数，是否已校准)
    clock: Mutex<(i64, bool)>,
}

/// OVH 记录响应结构；`fieldType`/`subDomain` 对应 Go 返回字段，保留以完整描述响应，当前逻辑不读取。
#[allow(dead_code)]
#[derive(Debug, Default, Deserialize)]
struct OvhRecord {
    #[serde(default)]
    id: i64,
    #[serde(default, rename = "fieldType")]
    field_type: String,
    #[serde(default, rename = "subDomain")]
    sub_domain: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    ttl: i32,
}

fn with_context(error: ProviderError, prefix: &str) -> ProviderError {
    match error {
        ProviderError::Http(mut http) => {
            http.body = format!("{prefix}: {}", http.body);
            ProviderError::Http(http)
        }
        ProviderError::Transport(message) => {
            ProviderError::Transport(format!("{prefix}: {message}"))
        }
        ProviderError::Other(message) => ProviderError::Other(format!("{prefix}: {message}")),
        other => other,
    }
}

/// Go `json.Marshal` 会转义 `<`、`>`、`&` 与 U+2028/U+2029，签名必须覆盖同一字节串。
fn go_json(value: &JsonValue) -> Vec<u8> {
    let encoded = serde_json::to_string(value).unwrap_or_default();
    let mut escaped = String::with_capacity(encoded.len());
    for ch in encoded.chars() {
        match ch {
            '<' => escaped.push_str("\\u003c"),
            '>' => escaped.push_str("\\u003e"),
            '&' => escaped.push_str("\\u0026"),
            '\u{2028}' => escaped.push_str("\\u2028"),
            '\u{2029}' => escaped.push_str("\\u2029"),
            other => escaped.push(other),
        }
    }
    escaped.into_bytes()
}

/// 与 Go `url.Values.Encode()` 一致：按 key 排序，同一 key 的值保持插入顺序。
fn go_query(values: &[(&str, &str)]) -> String {
    let mut sorted = values.to_vec();
    sorted.sort_by(|left, right| left.0.cmp(right.0));
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in sorted {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

fn parse_body<T: DeserializeOwned + Default>(response: &Response) -> Result<T, ProviderError> {
    let end = response.body.len().min(4 << 20);
    let body = &response.body[..end];
    if body.is_empty() {
        return Ok(T::default());
    }
    let text = String::from_utf8_lossy(body);
    if text.trim() == "null" {
        return Ok(T::default());
    }
    serde_json::from_slice(body).map_err(|error| {
        ProviderError::Other(format!("解析响应失败: {error}: {}", truncate(&text, 300)))
    })
}

fn ovh_sub(sub: &str) -> &str {
    if sub == "@" {
        ""
    } else {
        sub
    }
}

impl Ovh {
    fn sync(&self, client: &dyn Client) -> Result<(), ProviderError> {
        if self
            .clock
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .1
        {
            return Ok(());
        }
        let request = Request::new("GET", format!("{}/auth/time", self.endpoint));
        let response = client
            .execute(&request)
            .map_err(|error| with_context(error, "OVH: 获取服务器时间失败"))?;
        ensure_success(&response)
            .map_err(|error| with_context(error, "OVH: 获取服务器时间失败"))?;
        let server = parse_body::<JsonValue>(&response)
            .map_err(|error| with_context(error, "OVH: 获取服务器时间失败"))?
            .as_i64()
            .unwrap_or(0);
        let delta = server - unix_seconds();
        *self.clock.lock().unwrap_or_else(|error| error.into_inner()) = (delta, true);
        Ok(())
    }

    fn call(
        &self,
        client: &dyn Client,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&JsonValue>,
    ) -> Result<Response, ProviderError> {
        self.sync(client)?;
        let query = go_query(query);
        let full = if query.is_empty() {
            format!("{}{}", self.endpoint, path)
        } else {
            format!("{}{}?{}", self.endpoint, path, query)
        };
        let payload = body.map(go_json).unwrap_or_default();
        let payload_text = String::from_utf8_lossy(&payload).into_owned();
        let timestamp = unix_seconds()
            + self
                .clock
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .0;
        let material = format!(
            "{}+{}+{}+{}+{}+{}",
            self.secret, self.consumer, method, full, payload_text, timestamp
        );
        let signature = format!("$1${}", hex::encode(Sha1::digest(material.as_bytes())));
        let request = Request::new(method, full)
            .header("X-Ovh-Application", &self.app)
            .header("X-Ovh-Consumer", &self.consumer)
            .header("X-Ovh-Timestamp", timestamp.to_string())
            .header("X-Ovh-Signature", signature)
            .header("Content-Type", "application/json")
            .body(payload);
        let response = client
            .execute(&request)
            .map_err(|error| with_context(error, "OVH"))?;
        ensure_success(&response).map_err(|error| with_context(error, "OVH"))?;
        Ok(response)
    }

    fn find(
        &self,
        client: &dyn Client,
        zone: &str,
        sub: &str,
        kind: &str,
    ) -> Result<Vec<OvhRecord>, ProviderError> {
        let path = format!("/domain/zone/{zone}/record");
        let response = self.call(
            client,
            "GET",
            &path,
            &[("fieldType", kind), ("subDomain", ovh_sub(sub))],
            None,
        )?;
        let ids = parse_body::<Vec<i64>>(&response)?;
        let mut records = Vec::with_capacity(ids.len());
        for id in ids {
            let detail_path = format!("{path}/{id}");
            let detail = self.call(client, "GET", &detail_path, &[], None)?;
            records.push(parse_body::<OvhRecord>(&detail)?);
        }
        Ok(records)
    }

    fn refresh(&self, client: &dyn Client, zone: &str) -> Result<(), ProviderError> {
        let path = format!("/domain/zone/{zone}/refresh");
        self.call(client, "POST", &path, &[], None)?;
        Ok(())
    }
}

impl Provider for Ovh {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let path = format!("/domain/zone/{}/record", record.zone);
        let found = self.find(client, &record.zone, &record.rr(), &record.r#type)?;
        if let Some(current) = found.first() {
            if current.target == record.value && (record.ttl <= 0 || current.ttl == record.ttl) {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            let mut body = json!({"target": &record.value});
            if record.ttl > 0 {
                body["ttl"] = json!(record.ttl);
            }
            let detail_path = format!("{}/{}", path, current.id);
            self.call(client, "PUT", &detail_path, &[], Some(&body))?;
            self.refresh(client, &record.zone)?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        let mut body = json!({
            "fieldType": &record.r#type,
            "subDomain": ovh_sub(&record.rr()),
            "target": &record.value,
        });
        if record.ttl > 0 {
            body["ttl"] = json!(record.ttl);
        }
        self.call(client, "POST", &path, &[], Some(&body))?;
        self.refresh(client, &record.zone)?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let found = self.find(client, &record.zone, &record.rr(), &record.r#type)?;
        Ok(found
            .into_iter()
            .map(|item| RemoteRecord {
                id: item.id.to_string(),
                values: vec![item.target],
                ..RemoteRecord::default()
            })
            .collect())
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        let path = format!("/domain/zone/{}/record/{}", record.zone, remote.id);
        self.call(client, "DELETE", &path, &[], None)?;
        self.refresh(client, &record.zone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct FakeClient {
        requests: Mutex<Vec<Request>>,
        server_time: i64,
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(request.clone());
            let body = if request.url.ends_with("/auth/time") {
                self.server_time.to_string().into_bytes()
            } else if request.url.contains("/record?") {
                br#"[101]"#.to_vec()
            } else if request.method == "GET" && request.url.ends_with("/record/101") {
                br#"{"id":101,"fieldType":"A","subDomain":"www","target":"203.0.113.7","ttl":600}"#
                    .to_vec()
            } else {
                Vec::new()
            };
            Ok(Response { status: 200, body })
        }
    }

    fn credentials() -> Credentials {
        let mut extra = HashMap::new();
        extra.insert("consumerKey".to_owned(), "consumer".to_owned());
        extra.insert("endpoint".to_owned(), "ovh-eu".to_owned());
        Credentials {
            id: "app".to_owned(),
            secret: "secret".to_owned(),
            extra,
        }
    }

    fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
        request
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn endpoint_selection_matches_go() {
        assert_eq!(ovh_endpoint("").unwrap(), "https://eu.api.ovh.com/1.0");
        assert_eq!(
            ovh_endpoint("ovh-ca").unwrap(),
            "https://ca.api.ovh.com/1.0"
        );
        assert_eq!(
            ovh_endpoint("https://example.test/1.0/").unwrap(),
            "https://example.test/1.0"
        );
        assert!(ovh_endpoint("ftp://example.test").is_err());
    }

    #[test]
    fn upsert_unchanged_signs_all_requests() {
        let client = FakeClient {
            server_time: 1_700_000_000,
            ..FakeClient::default()
        };
        let provider = new(&credentials(), None).unwrap();
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "203.0.113.7".to_owned(),
            ttl: 0,
            ..Record::default()
        };
        assert_eq!(provider.upsert(&client, &record).unwrap(), ACTION_UNCHANGED);

        let requests = client.requests.lock().unwrap();
        let signed = requests
            .iter()
            .find(|request| request.url.contains("/record?"))
            .expect("记录查询请求");
        assert!(signed.url.contains("fieldType=A"));
        assert!(signed.url.contains("subDomain=www"));
        assert_eq!(header(signed, "X-Ovh-Application"), Some("app"));
        assert_eq!(header(signed, "X-Ovh-Consumer"), Some("consumer"));
        let signature = header(signed, "X-Ovh-Signature").unwrap();
        assert!(signature.starts_with("$1$"));
        assert_eq!(signature.len(), 43);
        assert!(header(signed, "X-Ovh-Timestamp").is_some());
        assert!(!requests
            .iter()
            .any(|request| request.method == "POST" && request.url.contains("/refresh")));
    }

    #[test]
    fn delete_removes_found_record_and_refreshes() {
        let client = FakeClient {
            server_time: 1_700_000_000,
            ..FakeClient::default()
        };
        let provider = new(&credentials(), None).unwrap();
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "203.0.113.7".to_owned(),
            ..Record::default()
        };
        let found = provider.find_records(&client, &record).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "101");
        provider.remove_record(&client, &record, &found[0]).unwrap();

        let requests = client.requests.lock().unwrap();
        assert!(requests
            .iter()
            .any(|request| { request.method == "DELETE" && request.url.ends_with("/record/101") }));
        assert!(requests
            .iter()
            .any(|request| { request.method == "POST" && request.url.ends_with("/refresh") }));
    }

    #[test]
    fn query_encoding_sorts_keys_like_go() {
        assert_eq!(
            go_query(&[("subDomain", "a b"), ("fieldType", "A")]),
            "fieldType=A&subDomain=a+b"
        );
    }
}
