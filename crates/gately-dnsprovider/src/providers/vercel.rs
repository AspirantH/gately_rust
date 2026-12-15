//! Vercel DNS：https://vercel.com/docs/rest-api/reference/endpoints/dns
//!
//! 凭据 Secret 为 Access Token；团队域名通过额外字段 teamId 指定。

use crate::{
    require_credentials, truncate, Client, Credentials, HttpError, Provider, ProviderError, Record,
    RemoteRecord, Request, Response, ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const DEFAULT_ENDPOINT: &str = "https://api.vercel.com";

pub fn register() -> Result<(), ProviderError> {
    crate::register("vercel", true, |credentials, endpoint| {
        Ok(Box::new(Vercel::new(credentials, endpoint)?))
    })
}

struct Vercel {
    token: String,
    team: String,
    endpoint: String,
}

impl Vercel {
    fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Self, ProviderError> {
        require_credentials(credentials, false, true)?;
        Ok(Self {
            token: credentials.secret.trim().to_owned(),
            team: credentials
                .extra
                .get("teamId")
                .map(|value| value.trim().to_owned())
                .unwrap_or_default(),
            endpoint: endpoint
                .unwrap_or(DEFAULT_ENDPOINT)
                .trim_end_matches('/')
                .to_owned(),
        })
    }

    fn call(
        &self,
        client: &dyn Client,
        method: &str,
        path: &str,
        mut query: BTreeMap<String, String>,
        body: Option<Value>,
    ) -> Result<Response, ProviderError> {
        if !self.team.is_empty() {
            query.insert("teamId".to_owned(), self.team.clone());
        }
        let mut url = format!("{}{}", self.endpoint, path);
        if !query.is_empty() {
            url.push('?');
            url.push_str(&query_string(&query));
        }
        let mut request = Request::new(method, url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/json");
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = client.execute(&request)?;
        if !(200..300).contains(&response.status) {
            let raw = String::from_utf8_lossy(&response.body);
            if let Ok(error) = serde_json::from_str::<VercelErrorResponse>(&raw) {
                if !error.error.message.is_empty() {
                    return Err(ProviderError::Other(format!(
                        "Vercel: HTTP {}: {} ({})",
                        response.status, error.error.message, error.error.code
                    )));
                }
            }
            return Err(ProviderError::Http(HttpError {
                status: response.status,
                body: format!("Vercel: {raw}"),
            }));
        }
        Ok(response)
    }

    fn list(&self, client: &dyn Client, zone: &str) -> Result<Vec<VercelRecord>, ProviderError> {
        let mut all = Vec::new();
        let mut query = BTreeMap::new();
        query.insert("limit".to_owned(), "100".to_owned());
        let mut last_until = String::new();
        for _ in 0..200 {
            let path = format!("/v5/domains/{}/records", path_escape(zone));
            let response = self.call(client, "GET", &path, query.clone(), None)?;
            let parsed = parse_list(&response)?;
            let page_len = parsed.records.len();
            all.extend(parsed.records);
            let next = pagination_next(&parsed.pagination);
            if page_len == 0 || next.is_empty() || next == last_until {
                break;
            }
            last_until = next.clone();
            query.insert("until".to_owned(), next);
        }
        Ok(all)
    }
}

impl Provider for Vercel {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let records = self.list(client, &record.zone)?;
        let ttl = vercel_ttl(record.ttl);
        let host = record.rr();
        let current: Vec<&VercelRecord> = records
            .iter()
            .filter(|item| {
                item.record_type == record.r#type
                    && vercel_name(&item.name).eq_ignore_ascii_case(&vercel_name(&host))
            })
            .collect();
        if current.is_empty() {
            let mut body = json!({
                "name": vercel_name(&host),
                "type": record.r#type,
                "value": record.value,
                "comment": "Created by Gately",
            });
            if ttl > 0 {
                body["ttl"] = json!(ttl);
            }
            let path = format!("/v2/domains/{}/records", path_escape(&record.zone));
            self.call(client, "POST", &path, BTreeMap::new(), Some(body))?;
            return Ok(ACTION_CREATED.to_owned());
        }
        let mut target = current[0];
        for item in &current {
            if item.value.eq_ignore_ascii_case(&record.value) {
                target = *item;
                break;
            }
        }
        if target.value.eq_ignore_ascii_case(&record.value) && (ttl == 0 || target.ttl == ttl) {
            return Ok(ACTION_UNCHANGED.to_owned());
        }
        let mut body = json!({"type": record.r#type, "value": record.value});
        if ttl > 0 {
            body["ttl"] = json!(ttl);
        }
        let path = format!("/v1/domains/records/{}", path_escape(&target.id));
        self.call(client, "PATCH", &path, BTreeMap::new(), Some(body))?;
        Ok(ACTION_UPDATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let records = self.list(client, &record.zone)?;
        let want = vercel_name(&record.rr());
        Ok(records
            .into_iter()
            .filter(|item| {
                item.record_type == record.r#type
                    && vercel_name(&item.name).eq_ignore_ascii_case(&want)
            })
            .map(|item| RemoteRecord {
                id: item.id,
                values: vec![item.value],
                ttl: item.ttl,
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
        let path = format!(
            "/v2/domains/{}/records/{}",
            path_escape(&record.zone),
            path_escape(&remote.id)
        );
        self.call(client, "DELETE", &path, BTreeMap::new(), None)?;
        Ok(())
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct VercelRecord {
    id: String,
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    value: String,
    ttl: i32,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct VercelPagination {
    next: Option<Value>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct VercelListResponse {
    records: Vec<VercelRecord>,
    pagination: Option<VercelPagination>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct VercelErrorResponse {
    error: VercelErrorDetail,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct VercelErrorDetail {
    code: String,
    message: String,
}

fn parse_list(response: &Response) -> Result<VercelListResponse, ProviderError> {
    let raw = String::from_utf8_lossy(&response.body);
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(VercelListResponse::default());
    }
    serde_json::from_slice(&response.body).map_err(|error| {
        ProviderError::Other(format!(
            "Vercel: 解析响应失败: {error}: {}",
            truncate(&String::from_utf8_lossy(&response.body), 300)
        ))
    })
}

fn pagination_next(pagination: &Option<VercelPagination>) -> String {
    let Some(pagination) = pagination else {
        return String::new();
    };
    let Some(next) = &pagination.next else {
        return String::new();
    };
    match next {
        Value::String(value) => value.clone(),
        Value::Number(value) => value.to_string(),
        _ => String::new(),
    }
}

fn vercel_name(sub: &str) -> String {
    if sub == "@" {
        String::new()
    } else {
        sub.to_owned()
    }
}

fn vercel_ttl(ttl: i32) -> i32 {
    if ttl > 0 && ttl < 60 {
        60
    } else {
        ttl
    }
}

fn form_encode(value: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
    encoded.replace('*', "%2A").replace("%7E", "~")
}

fn query_string(query: &BTreeMap<String, String>) -> String {
    query
        .iter()
        .map(|(key, value)| format!("{}={}", form_encode(key), form_encode(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn path_escape(value: &str) -> String {
    let mut out = String::new();
    for byte in value.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Client;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake {
        requests: Mutex<Vec<Request>>,
        responses: Mutex<VecDeque<Response>>,
    }

    impl Fake {
        fn push(&self, status: u16, body: &str) {
            self.responses.lock().unwrap().push_back(Response {
                status,
                body: body.as_bytes().to_vec(),
            });
        }
    }

    impl Client for Fake {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Response {
                    status: 200,
                    body: Vec::new(),
                }))
        }
    }

    fn credentials() -> Credentials {
        Credentials {
            secret: " token ".to_owned(),
            extra: [("teamId".to_owned(), " team_1 ".to_owned())]
                .into_iter()
                .collect(),
            ..Credentials::default()
        }
    }

    fn record() -> Record {
        Record {
            zone: "example.com".to_owned(),
            sub: "@".to_owned(),
            r#type: "A".to_owned(),
            value: "203.0.113.7".to_owned(),
            ttl: 30,
            ..Record::default()
        }
    }

    #[test]
    fn creates_record_with_team_and_minimum_ttl() {
        let fake = Fake::default();
        fake.push(200, r#"{"records":[],"pagination":null}"#);
        fake.push(200, "{}");
        let provider = Vercel::new(&credentials(), Some("https://api.test")).unwrap();
        assert_eq!(provider.upsert(&fake, &record()).unwrap(), ACTION_CREATED);
        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].url,
            "https://api.test/v5/domains/example.com/records?limit=100&teamId=team_1"
        );
        assert_eq!(
            requests[1].url,
            "https://api.test/v2/domains/example.com/records?teamId=team_1"
        );
        let body: Value = serde_json::from_slice(&requests[1].body).unwrap();
        assert_eq!(body["name"].as_str(), Some(""));
        assert_eq!(body["ttl"].as_i64(), Some(60));
        assert_eq!(body["comment"].as_str(), Some("Created by Gately"));
    }

    #[test]
    fn follows_pagination_and_keeps_matching_record() {
        let fake = Fake::default();
        fake.push(
            200,
            r#"{"records":[{"id":"r1","name":"@","type":"A","value":"203.0.113.7","ttl":300}],"pagination":{"next":123}}"#,
        );
        fake.push(200, r#"{"records":[],"pagination":null}"#);
        let provider = Vercel::new(&credentials(), Some("https://api.test")).unwrap();
        let mut target = record();
        target.ttl = 0;
        assert_eq!(provider.upsert(&fake, &target).unwrap(), ACTION_UNCHANGED);
        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[1].url.contains("until=123"));
    }

    #[test]
    fn delete_removes_matching_record_by_id() {
        let fake = Fake::default();
        fake.push(
            200,
            r#"{"records":[{"id":"r1","name":"@","type":"A","value":"203.0.113.7","ttl":300}],"pagination":null}"#,
        );
        fake.push(200, "{}");
        let provider = Vercel::new(&credentials(), Some("https://api.test")).unwrap();
        assert_eq!(crate::delete(&fake, &provider, &record()).unwrap(), 1);
        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].method, "DELETE");
        assert_eq!(
            requests[1].url,
            "https://api.test/v2/domains/example.com/records/r1?teamId=team_1"
        );
    }

    #[test]
    fn delete_returns_zero_when_no_records() {
        let fake = Fake::default();
        fake.push(200, r#"{"records":[],"pagination":null}"#);
        let provider = Vercel::new(&credentials(), Some("https://api.test")).unwrap();
        assert_eq!(crate::delete(&fake, &provider, &record()).unwrap(), 0);
        assert_eq!(fake.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn delete_refuses_value_mismatch() {
        let fake = Fake::default();
        fake.push(
            200,
            r#"{"records":[{"id":"r1","name":"@","type":"A","value":"203.0.113.8","ttl":300}],"pagination":null}"#,
        );
        let provider = Vercel::new(&credentials(), Some("https://api.test")).unwrap();
        assert!(crate::delete(&fake, &provider, &record()).is_err());
        // 值不匹配时不应发起删除请求
        assert_eq!(fake.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn delete_reports_http_error() {
        let fake = Fake::default();
        fake.push(
            200,
            r#"{"records":[{"id":"r1","name":"@","type":"A","value":"203.0.113.7","ttl":300}],"pagination":null}"#,
        );
        fake.push(
            403,
            r#"{"error":{"code":"forbidden","message":"Access denied"}}"#,
        );
        let provider = Vercel::new(&credentials(), Some("https://api.test")).unwrap();
        let error = crate::delete(&fake, &provider, &record()).unwrap_err();
        assert!(
            matches!(&error, ProviderError::Other(message) if message.contains("Access denied")),
            "unexpected error: {error}"
        );
    }
}
