//! Tnet.hk / 新网互联共用的“域名独立解析 API”实现。
//!
//! 所有接口使用 GET，查询串按阿里云 RPC 风格用 HMAC-SHA1 签名。

use crate::{
    format_utc, hmac_sha1_base64, require_credentials, truncate, unix_seconds, Client, Credentials,
    HttpError, Provider, ProviderError, Record, RemoteRecord, Request, ACTION_CREATED,
    ACTION_UNCHANGED, ACTION_UPDATED,
};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_TTL: i32 = 600;

pub fn register() -> Result<(), ProviderError> {
    crate::register("tnethk", true, |credentials, endpoint| {
        new_nowcn_provider("Tnet.hk", "https://www.tnet.hk", credentials, endpoint)
    })
}

pub(crate) fn new_nowcn_provider(
    name: &str,
    endpoint: &str,
    credentials: &Credentials,
    endpoint_override: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, true, true)?;
    Ok(Box::new(NowcnProvider {
        api: NowcnApi {
            name: name.to_owned(),
            id: credentials.id.trim().to_owned(),
            secret: credentials.secret.trim().to_owned(),
            endpoint: endpoint_override
                .unwrap_or(endpoint)
                .trim_end_matches('/')
                .to_owned(),
        },
    }))
}

struct NowcnProvider {
    api: NowcnApi,
}

impl Provider for NowcnProvider {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        self.api.upsert(client, record)
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        self.api.find_records(client, record)
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        self.api.remove(client, &record.zone, &remote.id)
    }
}

struct NowcnApi {
    name: String,
    id: String,
    secret: String,
    endpoint: String,
}

impl NowcnApi {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let host = record.rr();
        let records = self.list(client, &record.zone, &host, &record.r#type)?;
        let mut ttl = record.ttl;
        if let Some(current) = records.first() {
            if ttl <= 0 {
                ttl = current.ttl.int();
            }
            if ttl <= 0 {
                ttl = DEFAULT_TTL;
            }
            if current.value == record.value
                && (record.ttl <= 0 || current.ttl.int() == 0 || current.ttl.int() == ttl)
            {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            let params = params(&[
                ("Id", &current.id.0),
                ("Domain", &record.zone),
                ("Host", &host),
                ("Type", &record.r#type),
                ("Value", &record.value),
                ("Ttl", &ttl.to_string()),
            ]);
            self.call(client, "UpdateDomainRecord", params)?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        if ttl <= 0 {
            ttl = DEFAULT_TTL;
        }
        let params = params(&[
            ("Domain", &record.zone),
            ("Host", &host),
            ("Type", &record.r#type),
            ("Value", &record.value),
            ("Ttl", &ttl.to_string()),
        ]);
        self.call(client, "AddDomainRecord", params)?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let records = self.list(client, &record.zone, &record.rr(), &record.r#type)?;
        Ok(records
            .into_iter()
            .map(|item| RemoteRecord {
                id: item.id.0,
                values: vec![item.value],
                ttl: item.ttl.int(),
                ..RemoteRecord::default()
            })
            .collect())
    }

    fn remove(&self, client: &dyn Client, zone: &str, id: &str) -> Result<(), ProviderError> {
        let params = params(&[("Domain", zone), ("Id", id)]);
        self.call(client, "DeleteDomainRecord", params)?;
        Ok(())
    }

    fn list(
        &self,
        client: &dyn Client,
        zone: &str,
        host: &str,
        record_type: &str,
    ) -> Result<Vec<NowcnRecord>, ProviderError> {
        let params = params(&[("Domain", zone), ("Host", host), ("Type", record_type)]);
        let response = self.call(client, "DescribeRecordIndex", params)?;
        Ok(response
            .data
            .into_iter()
            .filter(|item| {
                same_host(&item.host, host) && item.record_type.eq_ignore_ascii_case(record_type)
            })
            .collect())
    }

    fn call(
        &self,
        client: &dyn Client,
        action: &str,
        parameters: BTreeMap<String, String>,
    ) -> Result<NowcnResult, ProviderError> {
        let url = format!(
            "{}/api/dns/{}?{}",
            self.endpoint,
            action,
            self.signed_query(&parameters)
        );
        let request = Request::new("GET", url).header("Accept", "application/json");
        let response = client.execute(&request)?;
        if !(200..300).contains(&response.status) {
            let raw = String::from_utf8_lossy(&response.body);
            return Err(ProviderError::Http(HttpError {
                status: response.status,
                body: format!("{}: {}", self.name, raw),
            }));
        }
        let raw = String::from_utf8_lossy(&response.body).into_owned();
        if raw.trim().is_empty() {
            return Err(ProviderError::Other(format!(
                "{}: 响应为空，请检查 AccessInstanceID 与 AccessKeySecret",
                self.name
            )));
        }
        if raw.trim() == "null" {
            return Ok(NowcnResult::default());
        }
        match serde_json::from_str::<NowcnResult>(&raw) {
            Ok(result) => {
                if !result.error.is_empty() {
                    return Err(ProviderError::Other(format!(
                        "{}: {}",
                        self.name, result.error
                    )));
                }
                Ok(result)
            }
            Err(error) => {
                if action == "DescribeRecordIndex" {
                    Err(ProviderError::Other(format!(
                        "{}: 解析响应失败: {error}: {}",
                        self.name,
                        truncate(&raw, 200)
                    )))
                } else {
                    Ok(NowcnResult::default())
                }
            }
        }
    }

    fn signed_query(&self, parameters: &BTreeMap<String, String>) -> String {
        let mut all = BTreeMap::new();
        all.insert("AccessInstanceID".to_owned(), self.id.clone());
        all.insert("SignatureMethod".to_owned(), "HMAC-SHA1".to_owned());
        all.insert("SignatureNonce".to_owned(), nonce_hex());
        all.insert("Timestamp".to_owned(), format_utc(unix_seconds(), false));
        for (key, value) in parameters {
            all.insert(key.clone(), value.clone());
        }
        let signature = sign(&self.secret, &all);
        all.insert("Signature".to_owned(), signature);
        all.iter()
            .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
            .collect::<Vec<_>>()
            .join("&")
    }
}

#[derive(Debug, Clone, Default)]
struct NowcnNum(String);

impl NowcnNum {
    fn int(&self) -> i32 {
        self.0.parse().unwrap_or(0)
    }
}

impl<'de> Deserialize<'de> for NowcnNum {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let inner = match value {
            Value::String(value) => value,
            Value::Number(value) => value.to_string(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        Ok(Self(inner))
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NowcnRecord {
    id: NowcnNum,
    #[serde(rename = "Host")]
    host: String,
    #[serde(rename = "Type")]
    record_type: String,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "Ttl")]
    ttl: NowcnNum,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NowcnResult {
    error: String,
    #[serde(rename = "Data")]
    data: Vec<NowcnRecord>,
}

fn params(values: &[(&str, &str)]) -> BTreeMap<String, String> {
    values
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn percent_encode(value: &str) -> String {
    let encoded: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
    encoded
        .replace('+', "%20")
        .replace('*', "%2A")
        .replace("%7E", "~")
}

fn sign(secret: &str, parameters: &BTreeMap<String, String>) -> String {
    let joined = parameters
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    let to_sign = format!("GET&{}&{}", percent_encode("/"), percent_encode(&joined));
    let key = format!("{secret}&");
    hmac_sha1_base64(key.as_bytes(), to_sign.as_bytes())
}

fn nonce_hex() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let mut bytes = [0u8; 12];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = (nanos >> ((index % 16) * 8)) as u8;
    }
    hex::encode(bytes)
}

fn same_host(got: &str, want: &str) -> bool {
    let got = if got.is_empty() { "@" } else { got };
    let want = if want.is_empty() { "@" } else { want };
    got.eq_ignore_ascii_case(want)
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
        fn push(&self, body: &str) {
            self.push_status(200, body);
        }

        fn push_status(&self, status: u16, body: &str) {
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
            id: " ID ".to_owned(),
            secret: " SECRET ".to_owned(),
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

    #[test]
    fn creates_record_with_signed_query() {
        let fake = Fake::default();
        fake.push(r#"{"error":"","Data":[]}"#);
        fake.push("true");
        let provider = new_nowcn_provider(
            "Tnet.hk",
            "https://www.tnet.hk",
            &credentials(),
            Some("https://tnet.test"),
        )
        .unwrap();
        assert_eq!(provider.upsert(&fake, &record()).unwrap(), ACTION_CREATED);
        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].method, "GET");
        assert!(requests[0]
            .url
            .starts_with("https://tnet.test/api/dns/DescribeRecordIndex?"));
        assert!(requests[0].url.contains("AccessInstanceID=ID"));
        assert!(requests[0].url.contains("Domain=example.com"));
        assert!(requests[0].url.contains("Host=www"));
        assert!(requests[0].url.contains("Type=A"));
        assert!(requests[0].url.contains("Signature="));
        assert!(requests[1].url.contains("/api/dns/AddDomainRecord?"));
        assert!(requests[1].url.contains("Ttl=600"));
    }

    #[test]
    fn keeps_matching_record_unchanged() {
        let fake = Fake::default();
        fake.push(
            r#"{"error":"","Data":[{"id":12,"Host":"www","Type":"A","Value":"203.0.113.7","Ttl":"600"}]}"#,
        );
        let provider = new_nowcn_provider(
            "Tnet.hk",
            "https://www.tnet.hk",
            &credentials(),
            Some("https://tnet.test"),
        )
        .unwrap();
        assert_eq!(provider.upsert(&fake, &record()).unwrap(), ACTION_UNCHANGED);
        assert_eq!(fake.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn delete_removes_record_by_id_with_signed_query() {
        let fake = Fake::default();
        fake.push(r#"{"error":"","Data":[{"id":12,"Host":"www","Type":"A","Value":"203.0.113.7","Ttl":"600"}]}"#);
        fake.push("true");
        let provider = new_nowcn_provider(
            "Tnet.hk",
            "https://www.tnet.hk",
            &credentials(),
            Some("https://tnet.test"),
        )
        .unwrap();
        assert_eq!(
            crate::delete(&fake, provider.as_ref(), &record()).unwrap(),
            1
        );
        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[1].url.contains("/api/dns/DeleteDomainRecord?"));
        assert!(requests[1].url.contains("Id=12"));
        assert!(requests[1].url.contains("Domain=example.com"));
        assert!(requests[1].url.contains("Signature="));
    }

    #[test]
    fn delete_returns_zero_when_no_records() {
        let fake = Fake::default();
        fake.push(r#"{"error":"","Data":[]}"#);
        let provider = new_nowcn_provider(
            "Tnet.hk",
            "https://www.tnet.hk",
            &credentials(),
            Some("https://tnet.test"),
        )
        .unwrap();
        assert_eq!(
            crate::delete(&fake, provider.as_ref(), &record()).unwrap(),
            0
        );
        assert_eq!(fake.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn delete_refuses_value_mismatch() {
        let fake = Fake::default();
        fake.push(r#"{"error":"","Data":[{"id":12,"Host":"www","Type":"A","Value":"203.0.113.8","Ttl":"600"}]}"#);
        let provider = new_nowcn_provider(
            "Tnet.hk",
            "https://www.tnet.hk",
            &credentials(),
            Some("https://tnet.test"),
        )
        .unwrap();
        assert!(crate::delete(&fake, provider.as_ref(), &record()).is_err());
        // 值不匹配时不应发起删除请求
        assert_eq!(fake.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn delete_reports_http_error() {
        let fake = Fake::default();
        fake.push(r#"{"error":"","Data":[{"id":12,"Host":"www","Type":"A","Value":"203.0.113.7","Ttl":"600"}]}"#);
        fake.push_status(500, "boom");
        let provider = new_nowcn_provider(
            "Tnet.hk",
            "https://www.tnet.hk",
            &credentials(),
            Some("https://tnet.test"),
        )
        .unwrap();
        let error = crate::delete(&fake, provider.as_ref(), &record()).unwrap_err();
        assert!(
            matches!(&error, ProviderError::Http(http) if http.status == 500),
            "unexpected error: {error}"
        );
    }
}
