//! DNS.LA：Basic 认证，响应统一为 `{code, msg, data}`，code=200 表示成功。

use crate::{
    base64_encode, parse_response, require_credentials, ACTION_CREATED, ACTION_UNCHANGED,
    ACTION_UPDATED,
};
use crate::{
    Client, Credentials, HttpError, Provider, ProviderError, Record, RemoteRecord, Request,
};
use serde::Deserialize;
use serde_json::{json, Value};

struct DnsLa {
    id: String,
    secret: String,
    endpoint: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct DnsLaRecord {
    #[serde(default, deserialize_with = "deserialize_id")]
    id: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    #[serde(rename = "type")]
    kind: i32,
    #[serde(default)]
    data: String,
    #[serde(default)]
    ttl: i32,
}

fn record_type(kind: &str) -> Result<i32, ProviderError> {
    match kind.to_ascii_uppercase().as_str() {
        "A" => Ok(1),
        "CNAME" => Ok(5),
        "TXT" => Ok(16),
        "AAAA" => Ok(28),
        other => Err(ProviderError::Other(format!(
            "DNS.LA 不支持记录类型 {other}"
        ))),
    }
}

/// ID 可能是数字或字符串。
fn id_string(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.trim().trim_matches('"').to_owned(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

fn deserialize_id<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Value::deserialize(deserializer)?;
    Ok(id_string(Some(&value)))
}

fn form_encode(pairs: &[(&str, String)]) -> String {
    let mut sorted: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(b.1)));
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in sorted {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

fn same_host(a: &str, b: &str) -> bool {
    let a = if a.is_empty() { "@" } else { a };
    let b = if b.is_empty() { "@" } else { b };
    a.eq_ignore_ascii_case(b)
}

impl DnsLa {
    fn call(
        &self,
        client: &dyn Client,
        method: &str,
        path: &str,
        query: &[(&str, String)],
        body: Option<&Value>,
    ) -> Result<Value, ProviderError> {
        let mut url = format!("{}{}", self.endpoint, path);
        if !query.is_empty() {
            url.push('?');
            url.push_str(&form_encode(query));
        }
        let credentials = format!("{}:{}", self.id, self.secret);
        let mut request = Request::new(method, url).header(
            "Authorization",
            format!("Basic {}", base64_encode(credentials.as_bytes())),
        );
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json;charset=utf-8")
                .body(serde_json::to_vec(body).unwrap_or_default());
        }
        let response = client.execute(&request)?;
        let parsed: Value = parse_response(&response).map_err(|error| match error {
            ProviderError::Http(http) => ProviderError::Http(HttpError {
                status: http.status,
                body: format!("DNS.LA: {}", http.body),
            }),
            other => other,
        })?;
        let code = parsed.get("code").and_then(Value::as_i64).unwrap_or(0);
        if code != 200 {
            let message = parsed.get("msg").and_then(Value::as_str).unwrap_or("");
            return Err(ProviderError::Other(format!(
                "DNS.LA: {message} (code {code})"
            )));
        }
        Ok(parsed.get("data").cloned().unwrap_or(Value::Null))
    }

    fn domain_id(&self, client: &dyn Client, zone: &str) -> Result<String, ProviderError> {
        let query = vec![("domain", zone.to_owned())];
        let data = self.call(client, "GET", "/domain", &query, None)?;
        let id = id_string(data.get("id"));
        if !id.is_empty() {
            return Ok(id);
        }
        if let Some(results) = data.get("results").and_then(Value::as_array) {
            for item in results {
                let domain = item.get("domain").and_then(Value::as_str).unwrap_or("");
                let id = id_string(item.get("id"));
                if domain.eq_ignore_ascii_case(zone) && !id.is_empty() {
                    return Ok(id);
                }
            }
        }
        Err(ProviderError::Other(format!(
            "DNS.LA 账号下未找到域名 {zone}"
        )))
    }

    fn list(
        &self,
        client: &dyn Client,
        domain_id: &str,
        host_name: &str,
        kind: i32,
    ) -> Result<Vec<DnsLaRecord>, ProviderError> {
        const PAGE_SIZE: usize = 100;
        let mut out: Vec<DnsLaRecord> = Vec::new();
        for page in 1..=50 {
            let query = vec![
                ("domainId", domain_id.to_owned()),
                ("host", host_name.to_owned()),
                ("type", kind.to_string()),
                ("pageIndex", page.to_string()),
                ("pageSize", PAGE_SIZE.to_string()),
            ];
            let data = self.call(client, "GET", "/recordList", &query, None)?;
            let total = data.get("total").and_then(Value::as_i64).unwrap_or(0) as usize;
            let results: Vec<DnsLaRecord> = data
                .get("results")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| serde_json::from_value(item.clone()).ok())
                        .collect()
                })
                .unwrap_or_default();
            let count = results.len();
            out.extend(results);
            if count < PAGE_SIZE || (total > 0 && out.len() >= total) {
                break;
            }
        }
        Ok(out
            .into_iter()
            .filter(|record| record.kind == kind && same_host(&record.host, host_name))
            .collect())
    }

    fn update(
        &self,
        client: &dyn Client,
        id: &str,
        host_name: &str,
        kind: i32,
        value: &str,
        record_ttl: i32,
    ) -> Result<(), ProviderError> {
        let body = json!({
            "id": id, "host": host_name, "type": kind, "data": value, "ttl": record_ttl,
        });
        self.call(client, "PUT", "/record", &[], Some(&body))?;
        Ok(())
    }

    fn create(
        &self,
        client: &dyn Client,
        domain_id: &str,
        host_name: &str,
        kind: i32,
        value: &str,
        record_ttl: i32,
    ) -> Result<(), ProviderError> {
        let body = json!({
            "domainId": domain_id, "host": host_name, "type": kind,
            "data": value, "ttl": record_ttl,
        });
        self.call(client, "POST", "/record", &[], Some(&body))?;
        Ok(())
    }

    fn remove(&self, client: &dyn Client, id: &str) -> Result<(), ProviderError> {
        let query = vec![("id", id.to_owned())];
        self.call(client, "DELETE", "/record", &query, None)?;
        Ok(())
    }
}

impl Provider for DnsLa {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let kind = record_type(&record.r#type)?;
        let domain_id = self.domain_id(client, &record.zone)?;
        let host_name = record.rr();
        let records = self.list(client, &domain_id, &host_name, kind)?;
        let mut ttl = record.ttl;
        if let Some(current) = records.first() {
            if ttl <= 0 {
                ttl = current.ttl;
            }
            if ttl <= 0 {
                ttl = 600;
            }
            // 接口未返回 TTL（为 0）时无法比较，只按值判断
            if current.data == record.value
                && (record.ttl <= 0 || current.ttl == 0 || current.ttl == ttl)
            {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            self.update(client, &current.id, &host_name, kind, &record.value, ttl)?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        if ttl <= 0 {
            ttl = 600;
        }
        self.create(client, &domain_id, &host_name, kind, &record.value, ttl)?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let kind = record_type(&record.r#type)?;
        let domain_id = self.domain_id(client, &record.zone)?;
        let records = self.list(client, &domain_id, &record.rr(), kind)?;
        Ok(records
            .into_iter()
            .map(|item| RemoteRecord {
                id: item.id,
                scope: domain_id.clone(),
                values: vec![item.data],
                ttl: item.ttl,
            })
            .collect())
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        _record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        self.remove(client, &remote.id)
    }
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, true, true)?;
    Ok(Box::new(DnsLa {
        id: credentials.id.trim().to_owned(),
        secret: credentials.secret.trim().to_owned(),
        endpoint: endpoint.unwrap_or("https://api.dns.la/api").to_owned(),
    }))
}

pub fn register() -> Result<(), ProviderError> {
    crate::register("dnsla", true, constructor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeClient {
        requests: Mutex<Vec<Request>>,
        responses: Mutex<Vec<&'static str>>,
    }

    impl FakeClient {
        fn new(responses: Vec<&'static str>) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                responses: Mutex::new(responses),
            }
        }
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<crate::Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            let body = if self.responses.lock().unwrap().is_empty() {
                r#"{"code":200,"msg":"ok","data":{}}"#
            } else {
                self.responses.lock().unwrap().remove(0)
            };
            Ok(crate::Response {
                status: 200,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    fn provider() -> DnsLa {
        DnsLa {
            id: "id".to_owned(),
            secret: "secret".to_owned(),
            endpoint: "https://api.dns.la/api".to_owned(),
        }
    }

    #[test]
    fn record_type_enum() {
        assert_eq!(record_type("a").unwrap(), 1);
        assert_eq!(record_type("CNAME").unwrap(), 5);
        assert_eq!(record_type("TXT").unwrap(), 16);
        assert_eq!(record_type("AAAA").unwrap(), 28);
        assert!(record_type("MX").is_err());
    }

    #[test]
    fn create_uses_default_ttl() {
        let client = FakeClient::new(vec![
            r#"{"code":200,"msg":"ok","data":{"id":7,"domain":"example.com"}}"#,
            r#"{"code":200,"msg":"ok","data":{"total":0,"results":[]}}"#,
            r#"{"code":200,"msg":"ok","data":{}}"#,
        ]);
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "1.1.1.1".to_owned(),
            ..Record::default()
        };
        assert_eq!(provider().upsert(&client, &record).unwrap(), ACTION_CREATED);
        let requests = client.requests.lock().unwrap();
        assert_eq!(
            requests[0].url,
            "https://api.dns.la/api/domain?domain=example.com"
        );
        assert!(requests[1].url.contains("domainId=7"));
        assert!(requests[1].url.contains("type=1"));
        let posted: Value = serde_json::from_slice(&requests[2].body).unwrap();
        assert_eq!(posted["ttl"], 600);
        assert_eq!(posted["domainId"], "7");
        assert!(
            requests[2]
                .headers
                .iter()
                .any(|(key, value)| key == "Content-Type"
                    && value == "application/json;charset=utf-8")
        );
    }

    #[test]
    fn business_error_is_reported() {
        let client = FakeClient::new(vec![r#"{"code":403,"msg":"bad auth","data":null}"#]);
        let record = Record {
            zone: "example.com".to_owned(),
            r#type: "A".to_owned(),
            ..Record::default()
        };
        assert!(provider().upsert(&client, &record).is_err());
    }

    #[test]
    fn find_and_remove_record() {
        let client = FakeClient::new(vec![
            r#"{"code":200,"msg":"ok","data":{"id":"7","domain":"example.com"}}"#,
            r#"{"code":200,"msg":"ok","data":{"total":1,"results":[{"id":"42","host":"www","type":1,"data":"1.1.1.1","ttl":600}]}}"#,
            r#"{"code":200,"msg":"ok","data":{}}"#,
        ]);
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "1.1.1.1".to_owned(),
            ..Record::default()
        };
        let found = provider().find_records(&client, &record).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "42");
        assert_eq!(found[0].scope, "7");
        assert!(provider()
            .remove_record(&client, &record, &found[0])
            .is_ok());
        let requests = client.requests.lock().unwrap();
        assert!(requests[2].url.ends_with("/record?id=42"));
        assert_eq!(requests[2].method, "DELETE");
    }
}
