//! 时代互联 Now.cn（nowcn）：域名独立解析 API，GET + HMAC-SHA1 签名。

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::Deserializer;
use serde::Deserialize;

use crate::{
    ensure_success, format_utc, hmac_sha1_base64, require_credentials, truncate, unix_seconds,
    Client, Credentials, Provider, ProviderError, Record, RemoteRecord, Request, ACTION_CREATED,
    ACTION_UNCHANGED, ACTION_UPDATED,
};

const DEFAULT_ENDPOINT: &str = "https://www.now.cn";
const PROVIDER_NAME: &str = "时代互联";

pub fn register() -> Result<(), ProviderError> {
    crate::register("nowcn", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(Nowcn::new(credentials, endpoint)?))
}

pub struct Nowcn {
    id: String,
    secret: String,
    endpoint: String,
}

impl Nowcn {
    pub fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Self, ProviderError> {
        require_credentials(credentials, true, true)?;
        Ok(Self {
            id: credentials.id.trim().to_owned(),
            secret: credentials.secret.trim().to_owned(),
            endpoint: endpoint.unwrap_or(DEFAULT_ENDPOINT).to_owned(),
        })
    }

    fn signed_query(&self, params: &BTreeMap<String, String>) -> String {
        let mut all = BTreeMap::new();
        all.insert("AccessInstanceID".to_owned(), self.id.clone());
        all.insert("SignatureMethod".to_owned(), "HMAC-SHA1".to_owned());
        all.insert("SignatureNonce".to_owned(), nonce_hex());
        all.insert("Timestamp".to_owned(), format_utc(unix_seconds(), false));
        for (key, value) in params {
            all.insert(key.clone(), value.clone());
        }
        let signature = nowcn_sign(&self.secret, &all);
        all.insert("Signature".to_owned(), signature);
        all.iter()
            .map(|(key, value)| {
                format!(
                    "{}={}",
                    nowcn_percent_encode(key),
                    nowcn_percent_encode(value)
                )
            })
            .collect::<Vec<_>>()
            .join("&")
    }

    fn call(
        &self,
        client: &dyn Client,
        action: &str,
        params: &BTreeMap<String, String>,
    ) -> Result<NowcnResult, ProviderError> {
        let url = format!(
            "{}/api/dns/{}?{}",
            self.endpoint,
            action,
            self.signed_query(params)
        );
        let request = Request::new("GET", url).header("Accept", "application/json");
        let response = client
            .execute(&request)
            .map_err(|error| ProviderError::Other(format!("{PROVIDER_NAME}: {error}")))?;
        if !(200..300).contains(&response.status) {
            match ensure_success(&response) {
                Ok(()) => unreachable!(),
                Err(error) => {
                    return Err(ProviderError::Other(format!("{PROVIDER_NAME}: {error}")))
                }
            }
        }
        if response.body.is_empty() || response.body.iter().all(|byte| byte.is_ascii_whitespace()) {
            return Err(ProviderError::Other(format!(
                "{PROVIDER_NAME}: 响应为空，请检查 AccessInstanceID 与 AccessKeySecret"
            )));
        }
        let body = String::from_utf8_lossy(&response.body);
        let parsed = match serde_json::from_slice::<serde_json::Value>(&response.body) {
            Ok(value) => value,
            Err(error) => {
                if action == "DescribeRecordIndex" {
                    return Err(ProviderError::Other(format!(
                        "{PROVIDER_NAME}: 解析响应失败: {error}: {}",
                        truncate(&body, 200)
                    )));
                }
                // 增删改可能返回 `true` 等非对象 JSON，按成功处理
                return Ok(NowcnResult::default());
            }
        };
        if !parsed.is_object() {
            if action == "DescribeRecordIndex" {
                return Err(ProviderError::Other(format!(
                    "{PROVIDER_NAME}: 解析响应失败: 非对象响应: {}",
                    truncate(&body, 200)
                )));
            }
            return Ok(NowcnResult::default());
        }
        let result = match serde_json::from_value::<NowcnResult>(parsed) {
            Ok(result) => result,
            Err(error) => {
                if action == "DescribeRecordIndex" {
                    return Err(ProviderError::Other(format!(
                        "{PROVIDER_NAME}: 解析响应失败: {error}: {}",
                        truncate(&body, 200)
                    )));
                }
                return Ok(NowcnResult::default());
            }
        };
        if !result.error.is_empty() {
            return Err(ProviderError::Other(format!(
                "{PROVIDER_NAME}: {}",
                result.error
            )));
        }
        Ok(result)
    }

    fn list(
        &self,
        client: &dyn Client,
        zone: &str,
        host: &str,
        typ: &str,
    ) -> Result<Vec<NowcnRecord>, ProviderError> {
        let mut params = BTreeMap::new();
        params.insert("Domain".to_owned(), zone.to_owned());
        params.insert("Host".to_owned(), host.to_owned());
        params.insert("Type".to_owned(), typ.to_owned());
        let result = self.call(client, "DescribeRecordIndex", &params)?;
        let mut out = Vec::new();
        for rec in result.data {
            if same_host(&rec.host, host) && rec.r#type.eq_ignore_ascii_case(typ) {
                out.push(rec);
            }
        }
        Ok(out)
    }

    fn remove(&self, client: &dyn Client, zone: &str, id: &str) -> Result<(), ProviderError> {
        let mut params = BTreeMap::new();
        params.insert("Domain".to_owned(), zone.to_owned());
        params.insert("Id".to_owned(), id.to_owned());
        let _: NowcnResult = self.call(client, "DeleteDomainRecord", &params)?;
        Ok(())
    }
}

impl Provider for Nowcn {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let host = record.rr();
        let recs = self.list(client, &record.zone, &host, &record.r#type)?;
        let mut ttl = record.ttl;
        if let Some(cur) = recs.first() {
            if ttl <= 0 {
                ttl = cur.ttl.int();
            }
            if ttl <= 0 {
                ttl = 600;
            }
            if cur.value == record.value
                && (record.ttl <= 0 || cur.ttl.int() == 0 || cur.ttl.int() == ttl)
            {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            let mut params = BTreeMap::new();
            params.insert("Id".to_owned(), cur.id.0.clone());
            params.insert("Domain".to_owned(), record.zone.clone());
            params.insert("Host".to_owned(), host);
            params.insert("Type".to_owned(), record.r#type.clone());
            params.insert("Value".to_owned(), record.value.clone());
            params.insert("Ttl".to_owned(), ttl.to_string());
            let _: NowcnResult = self.call(client, "UpdateDomainRecord", &params)?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        if ttl <= 0 {
            ttl = 600;
        }
        let mut params = BTreeMap::new();
        params.insert("Domain".to_owned(), record.zone.clone());
        params.insert("Host".to_owned(), host);
        params.insert("Type".to_owned(), record.r#type.clone());
        params.insert("Value".to_owned(), record.value.clone());
        params.insert("Ttl".to_owned(), ttl.to_string());
        let _: NowcnResult = self.call(client, "AddDomainRecord", &params)?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let recs = self.list(client, &record.zone, &record.rr(), &record.r#type)?;
        Ok(recs
            .into_iter()
            .map(|rec| RemoteRecord {
                id: rec.id.0,
                values: vec![rec.value],
                ttl: rec.ttl.int(),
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
        self.remove(client, &record.zone, &remote.id)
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
        let value = serde_json::Value::deserialize(deserializer)?;
        let text = match value {
            serde_json::Value::String(value) => value,
            serde_json::Value::Number(value) => value.to_string(),
            serde_json::Value::Null => String::new(),
            _ => return Err(serde::de::Error::custom("无效的整数字段")),
        };
        Ok(Self(text))
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NowcnRecord {
    #[serde(rename = "id")]
    id: NowcnNum,
    #[serde(rename = "Host")]
    host: String,
    #[serde(rename = "Type")]
    r#type: String,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "Ttl")]
    ttl: NowcnNum,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NowcnResult {
    #[serde(rename = "error")]
    error: String,
    #[serde(rename = "Data")]
    data: Vec<NowcnRecord>,
}

fn same_host(left: &str, right: &str) -> bool {
    let left = if left.is_empty() { "@" } else { left };
    let right = if right.is_empty() { "@" } else { right };
    left.eq_ignore_ascii_case(right)
}

fn nonce_hex() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    hex::encode(&nanos.to_be_bytes()[4..16])
}

fn nowcn_percent_encode(value: &str) -> String {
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

fn nowcn_sign(secret: &str, params: &BTreeMap<String, String>) -> String {
    let canonical = params
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                nowcn_percent_encode(key),
                nowcn_percent_encode(value)
            )
        })
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("GET&%2F&{}", nowcn_percent_encode(&canonical));
    hmac_sha1_base64(format!("{secret}&").as_bytes(), string_to_sign.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;

    #[test]
    fn signature_encodes_rfc3986_and_ignores_order() {
        let first = BTreeMap::from([
            ("AccessInstanceID".to_owned(), "inst".to_owned()),
            ("Domain".to_owned(), "example.com".to_owned()),
            ("Host".to_owned(), "a b*".to_owned()),
        ]);
        let second = BTreeMap::from([
            ("Host".to_owned(), "a b*".to_owned()),
            ("Domain".to_owned(), "example.com".to_owned()),
            ("AccessInstanceID".to_owned(), "inst".to_owned()),
        ]);
        assert_eq!(nowcn_sign("sk", &first), nowcn_sign("sk", &second));
        assert_ne!(nowcn_sign("sk", &first), nowcn_sign("other", &first));
        assert_eq!(nowcn_percent_encode("a b*~/"), "a%20b%2A~%2F");
    }

    #[test]
    fn numeric_fields_accept_both_json_representations() {
        let from_number: NowcnNum = serde_json::from_str("123").unwrap();
        let from_string: NowcnNum = serde_json::from_str("\"123\"").unwrap();
        assert_eq!(from_number.int(), 123);
        assert_eq!(from_string.int(), 123);
    }

    struct FakeClient {
        requests: std::sync::Mutex<Vec<Request>>,
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            let body = if request.url.contains("/api/dns/DescribeRecordIndex?") {
                br#"{"error":"","Data":[{"id":11,"Host":"home","Type":"A","Value":"1.1.1.1","Ttl":"600"},{"id":12,"Host":"homex","Type":"A","Value":"9.9.9.9","Ttl":600},{"id":13,"Host":"home","Type":"AAAA","Value":"::1","Ttl":600}]}"#.to_vec()
            } else {
                br#"{"RequestId":"r"}"#.to_vec()
            };
            self.requests.lock().unwrap().push(request.clone());
            Ok(Response { status: 200, body })
        }
    }

    #[test]
    fn find_and_remove_use_exact_host_and_type() {
        let client = FakeClient {
            requests: std::sync::Mutex::new(Vec::new()),
        };
        let provider = Nowcn::new(
            &Credentials {
                id: "inst".into(),
                secret: "sk".into(),
                ..Credentials::default()
            },
            Some("http://local"),
        )
        .unwrap();
        let record = Record {
            zone: "example.com".into(),
            sub: "home".into(),
            r#type: "A".into(),
            value: "1.1.1.1".into(),
            ..Record::default()
        };
        let found = provider.find_records(&client, &record).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "11");
        assert_eq!(found[0].ttl, 600);
        provider.remove_record(&client, &record, &found[0]).unwrap();
        let requests = client.requests.lock().unwrap();
        let last = requests.last().unwrap();
        assert!(last.url.contains("/api/dns/DeleteDomainRecord?"));
        assert!(last.url.contains("Id=11"));
        assert!(last.url.contains("Signature="));
    }
}
