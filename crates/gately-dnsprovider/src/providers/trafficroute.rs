//! 火山引擎 DNS（TrafficRoute），接口版本 2018-08-01，HMAC-SHA256 签名。

use crate::{
    format_utc, require_credentials, same_value, sha256_hex, truncate, unix_seconds, Client,
    Credentials, HttpError, Provider, ProviderError, Record, RemoteRecord, Request, ACTION_CREATED,
    ACTION_UNCHANGED, ACTION_UPDATED,
};
use hmac::{Hmac, Mac};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::BTreeMap;

const DEFAULT_ENDPOINT: &str = "https://open.volcengineapi.com";
const VERSION: &str = "2018-08-01";
const SERVICE: &str = "DNS";
const REGION: &str = "cn-north-1";
const DEFAULT_TTL: i32 = 600;
const PAGE_SIZE: i32 = 500;
const MAX_PAGES: i32 = 50;

pub fn register() -> Result<(), ProviderError> {
    crate::register("trafficroute", true, |credentials, endpoint| {
        Ok(Box::new(TrafficRoute::new(credentials, endpoint)?))
    })
}

struct TrafficRoute {
    id: String,
    secret: String,
    endpoint: String,
}

impl TrafficRoute {
    fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Self, ProviderError> {
        require_credentials(credentials, true, true)?;
        Ok(Self {
            id: credentials.id.clone(),
            secret: credentials.secret.clone(),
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
        action: &str,
        query: BTreeMap<String, String>,
        body: Option<Value>,
    ) -> Result<TrafficEnvelope, ProviderError> {
        let parsed = url::Url::parse(&self.endpoint).map_err(|error| {
            ProviderError::Other(format!("火山引擎 DNS endpoint 无效: {error}"))
        })?;
        let mut host = parsed.host_str().unwrap_or("").to_owned();
        if let Some(port) = parsed.port() {
            host.push(':');
            host.push_str(&port.to_string());
        }
        let mut parameters = query;
        parameters.insert("Action".to_owned(), action.to_owned());
        parameters.insert("Version".to_owned(), VERSION.to_owned());
        let raw_query = query_string(&parameters).replace('+', "%20");
        let payload = body
            .map(|value| serde_json::to_vec(&value).unwrap_or_default())
            .unwrap_or_default();
        let url = format!("{}/?{}", self.endpoint, raw_query);
        let xdate = format_utc(unix_seconds(), true);
        let body_hash = sha256_hex(&payload);
        const CONTENT_TYPE: &str = "application/json";
        let authorization = authorization(
            &self.id,
            &self.secret,
            method,
            &host,
            &raw_query,
            CONTENT_TYPE,
            &body_hash,
            &xdate,
        );
        let request = Request::new(method, url)
            .header("Content-Type", CONTENT_TYPE)
            .header("X-Date", xdate.as_str())
            .header("X-Content-Sha256", body_hash.as_str())
            .header("Authorization", authorization)
            .body(payload);
        let response = client.execute(&request)?;
        if !(200..300).contains(&response.status) {
            let raw = String::from_utf8_lossy(&response.body);
            if let Ok(envelope) = serde_json::from_str::<TrafficEnvelope>(&raw) {
                if let Some(error) = envelope.response_metadata.error {
                    if !error.code.is_empty() {
                        return Err(ProviderError::Other(format!(
                            "火山引擎 DNS {}: {} ({})",
                            action, error.message, error.code
                        )));
                    }
                }
            }
            return Err(ProviderError::Http(HttpError {
                status: response.status,
                body: format!("火山引擎 DNS {action}: {raw}"),
            }));
        }
        let raw = String::from_utf8_lossy(&response.body);
        if raw.trim().is_empty() || raw.trim() == "null" {
            return Ok(TrafficEnvelope::default());
        }
        let envelope =
            serde_json::from_slice::<TrafficEnvelope>(&response.body).map_err(|error| {
                ProviderError::Other(format!(
                    "火山引擎 DNS {}: 解析响应失败: {error}: {}",
                    action,
                    truncate(&raw, 300)
                ))
            })?;
        if let Some(ref error) = envelope.response_metadata.error {
            if !error.code.is_empty() {
                return Err(ProviderError::Other(format!(
                    "火山引擎 DNS {}: {} ({})",
                    action, error.message, error.code
                )));
            }
        }
        Ok(envelope)
    }

    fn zone_id(&self, client: &dyn Client, zone: &str) -> Result<i64, ProviderError> {
        let mut name = zone.trim().to_owned();
        if name.ends_with('.') {
            name.pop();
        }
        for page in 1..=MAX_PAGES {
            let mut query = BTreeMap::new();
            query.insert("Key".to_owned(), name.clone());
            query.insert("PageNumber".to_owned(), page.to_string());
            query.insert("PageSize".to_owned(), PAGE_SIZE.to_string());
            let envelope = self.call(client, "GET", "ListZones", query, None)?;
            let response: ZonesResponse = parse_result("ListZones", envelope.result)?;
            let zones_len = response.zones.len();
            for item in response.zones {
                if item.zone_name.eq_ignore_ascii_case(&name) {
                    return Ok(item.zid);
                }
            }
            if zones_len < PAGE_SIZE as usize || page * PAGE_SIZE >= response.total as i32 {
                break;
            }
        }
        Err(ProviderError::Other(format!(
            "火山引擎 DNS 账号下未找到域名 {zone}"
        )))
    }

    fn list_records(
        &self,
        client: &dyn Client,
        zid: i64,
        record: &Record,
    ) -> Result<Vec<TrafficRecord>, ProviderError> {
        let host = record.rr();
        let mut out = Vec::new();
        for page in 1..=MAX_PAGES {
            let mut query = BTreeMap::new();
            query.insert("ZID".to_owned(), zid.to_string());
            query.insert("Host".to_owned(), host.clone());
            query.insert("Type".to_owned(), record.r#type.clone());
            query.insert("SearchMode".to_owned(), "exact".to_owned());
            query.insert("PageNumber".to_owned(), page.to_string());
            query.insert("PageSize".to_owned(), PAGE_SIZE.to_string());
            let envelope = self.call(client, "GET", "ListRecords", query, None)?;
            let response: RecordsResponse = parse_result("ListRecords", envelope.result)?;
            let records_len = response.records.len();
            for item in response.records {
                if item.host.eq_ignore_ascii_case(&host)
                    && item.record_type == record.r#type
                    && line_matches(&item.line, &record.line, "default")
                {
                    out.push(item);
                }
            }
            if records_len < PAGE_SIZE as usize || page * PAGE_SIZE >= response.total_count as i32 {
                break;
            }
        }
        Ok(out)
    }

    fn create_record(
        &self,
        client: &dyn Client,
        zid: i64,
        record: &Record,
        mut ttl: i32,
    ) -> Result<(), ProviderError> {
        let line = if record.line.is_empty() {
            "default"
        } else {
            &record.line
        };
        if ttl <= 0 {
            ttl = DEFAULT_TTL;
        }
        let body = json!({
            "ZID": zid,
            "Host": record.rr(),
            "Type": record.r#type,
            "Value": record.value,
            "Line": line,
            "TTL": ttl,
        });
        self.call(client, "POST", "CreateRecord", BTreeMap::new(), Some(body))?;
        Ok(())
    }
}

impl Provider for TrafficRoute {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let zid = self.zone_id(client, &record.zone)?;
        let records = self.list_records(client, zid, record)?;
        if records.is_empty() {
            self.create_record(client, zid, record, record.ttl)?;
            return Ok(ACTION_CREATED.to_owned());
        }
        let current = &records[0];
        if same_value(&record.r#type, &current.value, &record.value)
            && (record.ttl == 0 || current.ttl == record.ttl)
        {
            return Ok(ACTION_UNCHANGED.to_owned());
        }
        let mut ttl = record.ttl;
        if ttl <= 0 {
            ttl = current.ttl;
        }
        if ttl <= 0 {
            ttl = DEFAULT_TTL;
        }
        let body = json!({
            "RecordID": current.record_id,
            "Host": current.host,
            "Line": current.line,
            "Type": record.r#type,
            "Value": record.value,
            "TTL": ttl,
        });
        self.call(client, "POST", "UpdateRecord", BTreeMap::new(), Some(body))?;
        Ok(ACTION_UPDATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let zid = self.zone_id(client, &record.zone)?;
        let records = self.list_records(client, zid, record)?;
        Ok(records
            .into_iter()
            .map(|item| RemoteRecord {
                id: item.record_id,
                scope: zid.to_string(),
                values: vec![item.value],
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
        self.call(
            client,
            "POST",
            "DeleteRecord",
            BTreeMap::new(),
            Some(json!({"RecordID": remote.id})),
        )?;
        Ok(())
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TrafficEnvelope {
    #[serde(rename = "ResponseMetadata")]
    response_metadata: TrafficMetadata,
    #[serde(rename = "Result")]
    result: Value,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TrafficMetadata {
    #[serde(rename = "Error")]
    error: Option<TrafficError>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TrafficError {
    #[serde(rename = "Code")]
    code: String,
    #[serde(rename = "Message")]
    message: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct TrafficRecord {
    #[serde(rename = "RecordID")]
    record_id: String,
    #[serde(rename = "Host")]
    host: String,
    #[serde(rename = "Type")]
    record_type: String,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "TTL")]
    ttl: i32,
    #[serde(rename = "Line")]
    line: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ZoneItem {
    #[serde(rename = "ZID")]
    zid: i64,
    #[serde(rename = "ZoneName")]
    zone_name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ZonesResponse {
    #[serde(rename = "Total")]
    total: i64,
    #[serde(rename = "Zones")]
    zones: Vec<ZoneItem>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RecordsResponse {
    #[serde(rename = "TotalCount")]
    total_count: i64,
    #[serde(rename = "Records")]
    records: Vec<TrafficRecord>,
}

fn parse_result<T: DeserializeOwned + Default>(
    action: &str,
    value: Value,
) -> Result<T, ProviderError> {
    if value.is_null() {
        return Ok(T::default());
    }
    serde_json::from_value(value).map_err(|error| {
        ProviderError::Other(format!("火山引擎 DNS {action}: 解析响应失败: {error}"))
    })
}

fn line_matches(got: &str, want: &str, default: &str) -> bool {
    if want.is_empty() {
        got.is_empty() || got == default
    } else {
        got == want
    }
}

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC 接受任意长度密钥");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[allow(clippy::too_many_arguments)]
fn authorization(
    ak: &str,
    sk: &str,
    method: &str,
    host: &str,
    query: &str,
    content_type: &str,
    body_hash: &str,
    xdate: &str,
) -> String {
    let short = &xdate[..8];
    let signed_headers = "content-type;host;x-content-sha256;x-date";
    let canonical = format!(
        "{method}\n/\n{query}\ncontent-type:{content_type}\nhost:{host}\nx-content-sha256:{body_hash}\nx-date:{xdate}\n\n{signed_headers}\n{body_hash}"
    );
    let scope = format!("{short}/{REGION}/{SERVICE}/request");
    let string_to_sign = format!(
        "HMAC-SHA256\n{xdate}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let k_date = hmac_sha256(sk.as_bytes(), short.as_bytes());
    let k_region = hmac_sha256(&k_date, REGION.as_bytes());
    let k_service = hmac_sha256(&k_region, SERVICE.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    format!(
        "HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake {
        requests: Mutex<Vec<Request>>,
        responses: Mutex<VecDeque<Response>>,
    }

    impl Fake {
        fn push(&self, status: u16, result: Value) {
            self.responses.lock().unwrap().push_back(Response {
                status,
                body: json!({"ResponseMetadata": {}, "Result": result})
                    .to_string()
                    .into_bytes(),
            });
        }

        fn push_raw(&self, status: u16, body: &str) {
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
            id: "AK".to_owned(),
            secret: "SK".to_owned(),
            ..Credentials::default()
        }
    }

    fn record() -> Record {
        Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "203.0.113.7".to_owned(),
            ttl: 0,
            ..Record::default()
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
    fn creates_record_with_default_line_and_ttl() {
        let fake = Fake::default();
        fake.push(
            200,
            json!({"Total": 1, "Zones": [{"ZID": 42, "ZoneName": "Example.com"}]}),
        );
        fake.push(200, json!({"TotalCount": 0, "Records": []}));
        fake.push(200, json!({}));
        let provider = TrafficRoute::new(&credentials(), Some("https://api.test")).unwrap();
        assert_eq!(provider.upsert(&fake, &record()).unwrap(), ACTION_CREATED);
        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(
            requests[0].url,
            "https://api.test/?Action=ListZones&Key=example.com&PageNumber=1&PageSize=500&Version=2018-08-01"
        );
        let authorization = header(&requests[0], "Authorization").unwrap();
        assert!(authorization.starts_with("HMAC-SHA256 Credential=AK/"));
        assert!(authorization.contains("/cn-north-1/DNS/request"));
        assert!(header(&requests[0], "X-Date").is_some());
        let body: Value = serde_json::from_slice(&requests[2].body).unwrap();
        assert_eq!(body["ZID"].as_i64(), Some(42));
        assert_eq!(body["Line"].as_str(), Some("default"));
        assert_eq!(body["TTL"].as_i64(), Some(600));
    }

    #[test]
    fn keeps_matching_record_unchanged() {
        let fake = Fake::default();
        fake.push(
            200,
            json!({"Total": 1, "Zones": [{"ZID": 42, "ZoneName": "example.com"}]}),
        );
        fake.push(
            200,
            json!({"TotalCount": 1, "Records": [{
                "RecordID": "r1",
                "Host": "www",
                "Type": "A",
                "Value": "203.0.113.7",
                "TTL": 600,
                "Line": "default"
            }]}),
        );
        let provider = TrafficRoute::new(&credentials(), Some("https://api.test")).unwrap();
        let mut target = record();
        target.ttl = 600;
        assert_eq!(provider.upsert(&fake, &target).unwrap(), ACTION_UNCHANGED);
        assert_eq!(fake.requests.lock().unwrap().len(), 2);
    }

    fn zone_result() -> Value {
        json!({"Total": 1, "Zones": [{"ZID": 42, "ZoneName": "example.com"}]})
    }

    fn one_record(value: &str) -> Value {
        json!({"TotalCount": 1, "Records": [{
            "RecordID": "r1",
            "Host": "www",
            "Type": "A",
            "Value": value,
            "TTL": 600,
            "Line": "default"
        }]})
    }

    #[test]
    fn delete_removes_record_with_zone_id_scope() {
        let fake = Fake::default();
        fake.push(200, zone_result());
        fake.push(200, one_record("203.0.113.7"));
        fake.push(200, json!({}));
        let provider = TrafficRoute::new(&credentials(), Some("https://api.test")).unwrap();
        assert_eq!(crate::delete(&fake, &provider, &record()).unwrap(), 1);
        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert!(requests[2].url.contains("Action=DeleteRecord"));
        let body: Value = serde_json::from_slice(&requests[2].body).unwrap();
        assert_eq!(body["RecordID"].as_str(), Some("r1"));
    }

    #[test]
    fn delete_returns_zero_when_no_records() {
        let fake = Fake::default();
        fake.push(200, zone_result());
        fake.push(200, json!({"TotalCount": 0, "Records": []}));
        let provider = TrafficRoute::new(&credentials(), Some("https://api.test")).unwrap();
        assert_eq!(crate::delete(&fake, &provider, &record()).unwrap(), 0);
        // 没有待删记录时不应发起 DeleteRecord
        assert_eq!(fake.requests.lock().unwrap().len(), 2);
    }

    #[test]
    fn delete_refuses_value_mismatch() {
        let fake = Fake::default();
        fake.push(200, zone_result());
        fake.push(200, one_record("203.0.113.8"));
        let provider = TrafficRoute::new(&credentials(), Some("https://api.test")).unwrap();
        assert!(crate::delete(&fake, &provider, &record()).is_err());
        assert_eq!(fake.requests.lock().unwrap().len(), 2);
    }

    #[test]
    fn delete_reports_http_error() {
        let fake = Fake::default();
        fake.push(200, zone_result());
        fake.push(200, one_record("203.0.113.7"));
        fake.push_raw(500, "boom");
        let provider = TrafficRoute::new(&credentials(), Some("https://api.test")).unwrap();
        let error = crate::delete(&fake, &provider, &record()).unwrap_err();
        assert!(
            matches!(&error, ProviderError::Http(http) if http.status == 500),
            "unexpected error: {error}"
        );
    }
}
