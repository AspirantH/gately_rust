//! 雨云 DNS。API 密钥通过 `x-api-key` 传递，响应统一为 `{code, message, data}`。

use crate::{
    ensure_success, require_credentials, truncate, Client, Credentials, Provider, ProviderError,
    Record, RemoteRecord, Request, Response, ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};

pub fn register() -> Result<(), ProviderError> {
    crate::register("rainyun", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(new(credentials, endpoint)?))
}

fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Rainyun, ProviderError> {
    require_credentials(credentials, false, true)?;
    let endpoint = endpoint
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("https://api.v2.rainyun.com/product");
    Ok(Rainyun {
        key: credentials.secret.trim().to_owned(),
        endpoint: endpoint.trim_end_matches('/').to_owned(),
    })
}

struct Rainyun {
    key: String,
    endpoint: String,
}

#[derive(Debug, Default, Deserialize)]
struct Envelope {
    #[serde(default)]
    code: i32,
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: JsonValue,
}

#[derive(Debug, Default, Deserialize)]
struct DomainPage {
    #[serde(default, rename = "TotalRecords")]
    total_records: i32,
    #[serde(default, rename = "Records")]
    records: Vec<DomainItem>,
}

#[derive(Debug, Default, Deserialize)]
struct DomainItem {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    domain: String,
}

#[derive(Debug, Default, Deserialize)]
struct RainyunPage {
    #[serde(default, rename = "TotalRecords")]
    total_records: i32,
    #[serde(default, rename = "Records")]
    records: JsonValue,
}

#[derive(Debug, Default, Clone, Deserialize)]
struct RainyunRecord {
    #[serde(default, rename = "record_id")]
    id: i64,
    #[serde(default)]
    host: String,
    #[serde(default, rename = "type")]
    r#type: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    line: String,
    #[serde(default)]
    ttl: i32,
    #[serde(default)]
    level: i32,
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

fn same_host(left: &str, right: &str) -> bool {
    let left = if left.is_empty() { "@" } else { left };
    let right = if right.is_empty() { "@" } else { right };
    left.eq_ignore_ascii_case(right)
}

fn rainyun_line(line: &str) -> String {
    if line.is_empty() {
        "DEFAULT".to_owned()
    } else {
        line.to_uppercase()
    }
}

impl Rainyun {
    fn call<T: DeserializeOwned + Default>(
        &self,
        client: &dyn Client,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        body: Option<&JsonValue>,
        expect_data: bool,
    ) -> Result<T, ProviderError> {
        let query = go_query(query);
        let full = if query.is_empty() {
            format!("{}{}", self.endpoint, path)
        } else {
            format!("{}{}?{}", self.endpoint, path, query)
        };
        let mut request = Request::new(method, full).header("x-api-key", &self.key);
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(go_json(body));
        }
        let response = client
            .execute(&request)
            .map_err(|error| with_context(error, "雨云"))?;
        ensure_success(&response).map_err(|error| with_context(error, "雨云"))?;
        let envelope =
            parse_body::<Envelope>(&response).map_err(|error| with_context(error, "雨云"))?;
        if envelope.code != 200 {
            if envelope.message.is_empty() {
                return Err(ProviderError::Other(format!(
                    "雨云: 接口返回错误 code={}",
                    envelope.code
                )));
            }
            return Err(ProviderError::Other(format!(
                "雨云: {} (code {})",
                envelope.message, envelope.code
            )));
        }
        if !expect_data || envelope.data.is_null() {
            return Ok(T::default());
        }
        serde_json::from_value(envelope.data)
            .map_err(|error| ProviderError::Other(format!("雨云: 解析响应失败: {error}")))
    }

    fn dns_path(&self, domain_id: i64) -> String {
        format!("/domain/{domain_id}/dns")
    }

    /// 与 Go `rainyun.remove` 一致：DELETE 域名 DNS 路径，record_id 走查询参数。
    fn remove(
        &self,
        client: &dyn Client,
        domain_id: i64,
        record_id: i64,
    ) -> Result<(), ProviderError> {
        let record_id = record_id.to_string();
        self.call::<()>(
            client,
            "DELETE",
            &self.dns_path(domain_id),
            &[("record_id", record_id.as_str())],
            None,
            false,
        )
    }

    fn domain_id(&self, client: &dyn Client, zone: &str) -> Result<i64, ProviderError> {
        const PER_PAGE: usize = 100;
        let mut total = 0usize;
        for page in 1..=50 {
            let options = json!({
                "columnFilters": {"domains.Domain": zone},
                "sort": Vec::<JsonValue>::new(),
                "page": page,
                "perPage": PER_PAGE,
            });
            let options = String::from_utf8_lossy(&go_json(&options)).into_owned();
            let result: DomainPage = self.call(
                client,
                "GET",
                "/domain",
                &[("options", options.as_str())],
                None,
                true,
            )?;
            let count = result.records.len();
            for domain in result.records {
                if domain.domain.eq_ignore_ascii_case(zone) {
                    return Ok(domain.id);
                }
            }
            total += count;
            if count < PER_PAGE
                || (result.total_records > 0 && total >= result.total_records as usize)
            {
                break;
            }
        }
        Err(ProviderError::Other(format!("雨云账号下未找到域名 {zone}")))
    }

    fn list(
        &self,
        client: &dyn Client,
        domain_id: i64,
    ) -> Result<Vec<RainyunRecord>, ProviderError> {
        const LIMIT: usize = 100;
        let mut all = Vec::new();
        for page in 1..=50 {
            let limit = LIMIT.to_string();
            let page_no = page.to_string();
            let result: RainyunPage = self.call(
                client,
                "GET",
                &format!("{}/", self.dns_path(domain_id)),
                &[("limit", limit.as_str()), ("page_no", page_no.as_str())],
                None,
                true,
            )?;
            let mut records = Vec::new();
            match &result.records {
                JsonValue::Array(_) => {
                    records = serde_json::from_value(result.records.clone()).map_err(|error| {
                        ProviderError::Other(format!("雨云: 解析记录列表失败: {error}"))
                    })?;
                }
                JsonValue::Null => {}
                other => {
                    return Err(ProviderError::Other(format!(
                        "雨云: 解析记录列表失败: 期望数组，得到 {other}"
                    )))
                }
            }
            let count = records.len();
            all.extend(records);
            if count < LIMIT
                || (result.total_records > 0 && all.len() >= result.total_records as usize)
            {
                break;
            }
        }
        Ok(all)
    }

    fn matches<'a>(
        &self,
        records: &'a [RainyunRecord],
        host: &str,
        kind: &str,
        line: &str,
    ) -> Vec<&'a RainyunRecord> {
        records
            .iter()
            .filter(|record| {
                same_host(&record.host, host)
                    && record.r#type.eq_ignore_ascii_case(kind)
                    && rainyun_line(&record.line) == line
            })
            .collect()
    }
}

impl Provider for Rainyun {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let domain_id = self.domain_id(client, &record.zone)?;
        let records = self.list(client, domain_id)?;
        let host = record.rr();
        let line = rainyun_line(&record.line);
        let found = self.matches(&records, &host, &record.r#type, &line);
        let mut ttl = record.ttl;
        if let Some(current) = found.first() {
            if ttl <= 0 {
                ttl = current.ttl;
            }
            if ttl <= 0 {
                ttl = 600;
            }
            if current.value == record.value && (record.ttl <= 0 || current.ttl == ttl) {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            let level = if current.level <= 0 {
                10
            } else {
                current.level
            };
            let body = json!({
                "record_id": current.id,
                "host": host,
                "line": line,
                "level": level,
                "ttl": ttl,
                "type": &record.r#type,
                "value": &record.value,
            });
            self.call::<()>(
                client,
                "PATCH",
                &self.dns_path(domain_id),
                &[],
                Some(&body),
                false,
            )?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        if ttl <= 0 {
            ttl = 600;
        }
        let body = json!({
            "host": host,
            "line": line,
            "level": 10,
            "ttl": ttl,
            "type": &record.r#type,
            "value": &record.value,
        });
        self.call::<()>(
            client,
            "POST",
            &self.dns_path(domain_id),
            &[],
            Some(&body),
            false,
        )?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let domain_id = self.domain_id(client, &record.zone)?;
        let records = self.list(client, domain_id)?;
        let host = record.rr();
        let line = rainyun_line(&record.line);
        let mut out = Vec::new();
        for current in self.matches(&records, &host, &record.r#type, &line) {
            out.push(RemoteRecord {
                id: current.id.to_string(),
                scope: domain_id.to_string(),
                values: vec![current.value.clone()],
                ttl: current.ttl,
            });
        }
        Ok(out)
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        _record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        let domain_id = remote
            .scope
            .parse::<i64>()
            .map_err(|error| ProviderError::Other(error.to_string()))?;
        let record_id = remote
            .id
            .parse::<i64>()
            .map_err(|error| ProviderError::Other(error.to_string()))?;
        self.remove(client, domain_id, record_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct FakeClient {
        requests: Mutex<Vec<Request>>,
        with_record: bool,
        delete_status: u16,
    }

    impl FakeClient {
        fn new(with_record: bool) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                with_record,
                delete_status: 200,
            }
        }

        fn failing_delete(mut self) -> Self {
            self.delete_status = 500;
            self
        }
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(request.clone());
            if request.method == "DELETE" && self.delete_status != 200 {
                return Ok(Response {
                    status: self.delete_status,
                    body: br#"{"code":500,"message":"boom"}"#.to_vec(),
                });
            }
            let body = if request.url.contains("/domain?") {
                br#"{"code":200,"message":"","data":{"TotalRecords":1,"Records":[{"id":7,"domain":"example.com"}]}}"#
                    .to_vec()
            } else if request.url.contains("/dns/") {
                if self.with_record {
                    br#"{"code":200,"message":"","data":{"TotalRecords":1,"Records":[{"record_id":11,"host":"www","type":"A","value":"203.0.113.7","line":"DEFAULT","ttl":600,"level":10}]}}"#.to_vec()
                } else {
                    br#"{"code":200,"message":"","data":{"TotalRecords":0,"Records":[]}}"#.to_vec()
                }
            } else {
                br#"{"code":200,"message":"","data":null}"#.to_vec()
            };
            Ok(Response { status: 200, body })
        }
    }

    fn credentials() -> Credentials {
        Credentials {
            id: String::new(),
            secret: "api-key".to_owned(),
            extra: HashMap::new(),
        }
    }

    fn record(value: &str) -> Record {
        Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: value.to_owned(),
            ..Record::default()
        }
    }

    #[test]
    fn unchanged_does_not_write() {
        let client = FakeClient::new(true);
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(
            provider.upsert(&client, &record("203.0.113.7")).unwrap(),
            ACTION_UNCHANGED
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].url.contains("options="));
        assert!(requests[1].url.contains("limit=100&page_no=1"));
        assert_eq!(header(&requests[0], "x-api-key"), Some("api-key"));
    }

    #[test]
    fn create_uses_default_line_level_and_ttl() {
        let client = FakeClient::new(false);
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(
            provider.upsert(&client, &record("203.0.113.8")).unwrap(),
            ACTION_CREATED
        );
        let requests = client.requests.lock().unwrap();
        let create = requests
            .iter()
            .find(|request| request.method == "POST" && request.url.contains("/domain/7/dns"))
            .expect("创建请求");
        let body = String::from_utf8_lossy(&create.body);
        assert!(body.contains("\"host\":\"www\""));
        assert!(body.contains("\"line\":\"DEFAULT\""));
        assert!(body.contains("\"level\":10"));
        assert!(body.contains("\"ttl\":600"));
        assert!(body.contains("\"value\":\"203.0.113.8\""));
    }

    #[test]
    fn delete_removes_matching_record() {
        let client = FakeClient::new(true);
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(
            crate::delete(&client, &provider, &record("203.0.113.7")).unwrap(),
            1
        );
        let requests = client.requests.lock().unwrap();
        let delete = requests
            .iter()
            .find(|request| request.method == "DELETE")
            .expect("删除请求");
        assert!(delete.url.contains("/domain/7/dns?record_id=11"));
        assert!(delete.body.is_empty());
        assert_eq!(header(delete, "x-api-key"), Some("api-key"));
    }

    #[test]
    fn delete_without_provider_record_returns_zero() {
        let client = FakeClient::new(false);
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(
            crate::delete(&client, &provider, &record("203.0.113.8")).unwrap(),
            0
        );
        let requests = client.requests.lock().unwrap();
        assert!(!requests.iter().any(|request| request.method == "DELETE"));
    }

    #[test]
    fn delete_rejects_unknown_or_mismatched_value() {
        let client = FakeClient::new(true);
        let provider = new(&credentials(), None).unwrap();
        let unknown = crate::delete(&client, &provider, &record("")).unwrap_err();
        assert!(unknown
            .to_string()
            .contains("无法确认服务商处的记录由 Gately 写入"));
        let mismatch = crate::delete(&client, &provider, &record("203.0.113.9")).unwrap_err();
        assert!(mismatch.to_string().contains("可能已被修改，未删除"));
        let requests = client.requests.lock().unwrap();
        assert!(!requests.iter().any(|request| request.method == "DELETE"));
    }

    #[test]
    fn delete_http_error_is_reported() {
        let client = FakeClient::new(true).failing_delete();
        let provider = new(&credentials(), None).unwrap();
        let error = crate::delete(&client, &provider, &record("203.0.113.7")).unwrap_err();
        match error {
            ProviderError::Http(http) => {
                assert_eq!(http.status, 500);
                assert!(http.body.contains("雨云"));
            }
            other => panic!("期望 HTTP 错误，得到 {other}"),
        }
    }

    fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
        request
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}
