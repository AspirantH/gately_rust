//! 腾讯云 DNSPod API 3.0，签名算法 TC3-HMAC-SHA256。

use crate::{
    ensure_success, format_utc, require_credentials, sha256_hex, truncate, unix_seconds, Client,
    Credentials, Provider, ProviderError, Record, RemoteRecord, Request, Response, ACTION_CREATED,
    ACTION_UNCHANGED, ACTION_UPDATED,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value as JsonValue};
use url::Url;

pub fn register() -> Result<(), ProviderError> {
    crate::register("tencentcloud", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(new(credentials, endpoint)?))
}

fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<TencentCloud, ProviderError> {
    require_credentials(credentials, true, true)?;
    let endpoint = endpoint
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("https://dnspod.tencentcloudapi.com");
    Ok(TencentCloud {
        id: credentials.id.clone(),
        secret: credentials.secret.clone(),
        endpoint: endpoint.trim_end_matches('/').to_owned(),
    })
}

struct TencentCloud {
    id: String,
    secret: String,
    endpoint: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct TcError {
    #[serde(default, rename = "Code")]
    code: String,
    #[serde(default, rename = "Message")]
    message: String,
}

#[derive(Debug, Default, Deserialize)]
struct ErrorEnvelope {
    #[serde(default, rename = "Error")]
    error: Option<TcError>,
}

#[derive(Debug, Default, Deserialize)]
struct Envelope {
    #[serde(default, rename = "Response")]
    response: JsonValue,
}

#[derive(Debug, Default, Deserialize)]
struct RecordList {
    #[serde(default, rename = "RecordList")]
    records: Vec<TcRecord>,
}

#[derive(Debug, Default, Clone, Deserialize)]
struct TcRecord {
    #[serde(default, rename = "RecordId")]
    record_id: u64,
    #[serde(default, rename = "Value")]
    value: String,
    #[serde(default, rename = "Type")]
    r#type: String,
    #[serde(default, rename = "Name")]
    name: String,
    #[serde(default, rename = "Line")]
    line: String,
    #[serde(default, rename = "TTL")]
    ttl: i32,
    #[serde(default, rename = "Remark")]
    remark: String,
}

fn hmac_bytes(key: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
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

fn body_slice(response: &Response) -> &[u8] {
    let end = response.body.len().min(4 << 20);
    &response.body[..end]
}

fn tc3_authorization(
    secret_id: &str,
    secret_key: &str,
    service: &str,
    host: &str,
    action: &str,
    payload: &[u8],
    timestamp: i64,
) -> String {
    let formatted = format_utc(timestamp, false);
    let date = &formatted[..10];
    let canonical_headers = format!(
        "content-type:application/json; charset=utf-8\nhost:{host}\nx-tc-action:{}\n",
        action.to_lowercase()
    );
    let signed_headers = "content-type;host;x-tc-action";
    let canonical_request = format!(
        "POST\n/\n\n{canonical_headers}\n{signed_headers}\n{}",
        sha256_hex(payload)
    );
    let scope = format!("{date}/{service}/tc3_request");
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{timestamp}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let mut key = hmac_bytes(format!("TC3{secret_key}").as_bytes(), date.as_bytes());
    key = hmac_bytes(&key, service.as_bytes());
    key = hmac_bytes(&key, b"tc3_request");
    let signature = hex::encode(hmac_bytes(&key, string_to_sign.as_bytes()));
    format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

impl TencentCloud {
    #[allow(clippy::type_complexity)]
    fn call<T: DeserializeOwned + Default>(
        &self,
        client: &dyn Client,
        action: &str,
        params: &JsonValue,
        expect_response: bool,
    ) -> Result<(Option<TcError>, Option<T>), ProviderError> {
        let payload = go_json(params);
        let parsed =
            Url::parse(&self.endpoint).map_err(|error| ProviderError::Other(error.to_string()))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| ProviderError::Other("腾讯云接口地址缺少主机".to_owned()))?
            .to_owned();
        let timestamp = unix_seconds();
        let authorization = tc3_authorization(
            &self.id,
            &self.secret,
            "dnspod",
            &host,
            action,
            &payload,
            timestamp,
        );
        let request = Request::new("POST", &self.endpoint)
            .header("Content-Type", "application/json; charset=utf-8")
            .header("X-TC-Action", action)
            .header("X-TC-Version", "2021-03-23")
            .header("X-TC-Timestamp", timestamp.to_string())
            .header("Authorization", authorization)
            .body(payload);
        let response = client.execute(&request)?;
        ensure_success(&response)?;
        let raw = String::from_utf8_lossy(body_slice(&response));
        if raw.is_empty() {
            if expect_response {
                return Err(ProviderError::Other(
                    "unexpected end of JSON input".to_owned(),
                ));
            }
            return Ok((None, None));
        }
        let envelope: Envelope = serde_json::from_slice(raw.as_bytes()).map_err(|error| {
            ProviderError::Other(format!("解析响应失败: {error}: {}", truncate(&raw, 300)))
        })?;
        let response = envelope.response;
        let api_error = if response.is_null() {
            None
        } else {
            serde_json::from_value::<ErrorEnvelope>(response.clone())
                .ok()
                .and_then(|envelope| envelope.error)
        };
        let data = if expect_response {
            if response.is_null() {
                Some(T::default())
            } else {
                Some(
                    serde_json::from_value(response)
                        .map_err(|error| ProviderError::Other(error.to_string()))?,
                )
            }
        } else {
            None
        };
        Ok((api_error, data))
    }
}

impl Provider for TencentCloud {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let rr = record.rr();
        let list_params = json!({
            "Domain": &record.zone,
            "Subdomain": &rr,
            "RecordType": &record.r#type,
        });
        let (api_error, list) =
            self.call::<RecordList>(client, "DescribeRecordList", &list_params, true)?;
        let list = list.unwrap_or_default();
        if let Some(error) = api_error {
            if error.code != "ResourceNotFound.NoDataOfRecord" {
                return Err(ProviderError::Other(format!(
                    "腾讯云 DescribeRecordList: {} ({})",
                    error.message, error.code
                )));
            }
        }
        let line = if record.line.is_empty() {
            "默认".to_owned()
        } else {
            record.line.clone()
        };
        let mut params = json!({
            "Domain": &record.zone,
            "SubDomain": &rr,
            "RecordType": &record.r#type,
            "RecordLine": &line,
            "Value": &record.value,
        });
        if record.ttl > 0 {
            params["TTL"] = json!(record.ttl);
        }
        if !record.remark.is_empty() {
            params["Remark"] = json!(&record.remark);
        }
        for current in &list.records {
            if current.r#type != record.r#type
                || current.line != line
                || !current.name.eq_ignore_ascii_case(&rr)
            {
                continue;
            }
            let value_same =
                current.value == record.value && (record.ttl == 0 || current.ttl == record.ttl);
            let remark_same = record.remark.is_empty() || current.remark == record.remark;
            if value_same && remark_same {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            let mut action = "ModifyRecord".to_owned();
            let mut update_params = params.clone();
            if record.ttl <= 0 {
                update_params["TTL"] = json!(600);
            }
            if value_same {
                action = "ModifyRecordRemark".to_owned();
                update_params = json!({"Domain": &record.zone, "Remark": &record.remark});
            }
            update_params["RecordId"] = json!(current.record_id);
            let (api_error, _) = self.call::<()>(client, &action, &update_params, false)?;
            if let Some(error) = api_error {
                return Err(ProviderError::Other(format!(
                    "腾讯云 {action}: {} ({})",
                    error.message, error.code
                )));
            }
            return Ok(ACTION_UPDATED.to_owned());
        }
        let (api_error, _) = self.call::<()>(client, "CreateRecord", &params, false)?;
        if let Some(error) = api_error {
            return Err(ProviderError::Other(format!(
                "腾讯云 CreateRecord: {} ({})",
                error.message, error.code
            )));
        }
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let rr = record.rr();
        let list_params = json!({
            "Domain": &record.zone,
            "Subdomain": &rr,
            "RecordType": &record.r#type,
        });
        let (api_error, list) =
            self.call::<RecordList>(client, "DescribeRecordList", &list_params, true)?;
        let list = list.unwrap_or_default();
        if let Some(error) = api_error {
            if error.code == "ResourceNotFound.NoDataOfRecord" {
                return Ok(Vec::new());
            }
            return Err(ProviderError::Other(format!(
                "腾讯云 DescribeRecordList: {} ({})",
                error.message, error.code
            )));
        }
        let line = if record.line.is_empty() {
            "默认".to_owned()
        } else {
            record.line.clone()
        };
        let mut out = Vec::new();
        for current in &list.records {
            // Subdomain 是模糊匹配，需再按名称、类型与线路过滤。
            if current.r#type != record.r#type
                || current.line != line
                || !current.name.eq_ignore_ascii_case(&rr)
            {
                continue;
            }
            out.push(RemoteRecord {
                id: current.record_id.to_string(),
                values: vec![current.value.clone()],
                ..RemoteRecord::default()
            });
        }
        Ok(out)
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        // Go `strconv.ParseUint` 忽略解析错误，解析失败时为 0。
        let id: u64 = remote.id.parse().unwrap_or_default();
        let params = json!({"Domain": &record.zone, "RecordId": id});
        let (api_error, _) = self.call::<()>(client, "DeleteRecord", &params, false)?;
        if let Some(error) = api_error {
            return Err(ProviderError::Other(format!(
                "腾讯云 DeleteRecord: {} ({})",
                error.message, error.code
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Clone, Copy, PartialEq)]
    enum Scenario {
        Normal,
        NoRecord,
        DescribeApiError,
    }

    struct FakeClient {
        requests: Mutex<Vec<Request>>,
        scenario: Scenario,
        delete_fails: bool,
    }

    impl FakeClient {
        fn new(with_record: bool) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                scenario: if with_record {
                    Scenario::Normal
                } else {
                    Scenario::NoRecord
                },
                delete_fails: false,
            }
        }

        fn describe_api_error() -> Self {
            Self::new(true).with_scenario(Scenario::DescribeApiError)
        }

        fn failing_delete() -> Self {
            let mut client = Self::new(true);
            client.delete_fails = true;
            client
        }

        fn with_scenario(mut self, scenario: Scenario) -> Self {
            self.scenario = scenario;
            self
        }
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(request.clone());
            let action = header(request, "X-TC-Action").unwrap_or("");
            if action == "DeleteRecord" && self.delete_fails {
                return Ok(Response {
                    status: 500,
                    body: br#"{"Response":{"Error":{"Code":"InternalError","Message":"boom"}}}"#
                        .to_vec(),
                });
            }
            let body = if action == "DescribeRecordList" {
                match self.scenario {
                    // 原始字节串只能包含 ASCII，中文默认线路用普通字符串转字节。
                    Scenario::Normal => r#"{"Response":{"RecordList":[{"RecordId":42,"Value":"203.0.113.7","Type":"A","Name":"www","Line":"默认","TTL":600,"Remark":""}]}}"#.as_bytes().to_vec(),
                    Scenario::DescribeApiError => br#"{"Response":{"Error":{"Code":"AuthFailure","Message":"bad token"}}}"#.to_vec(),
                    _ => br#"{"Response":{"Error":{"Code":"ResourceNotFound.NoDataOfRecord","Message":"no data"}}}"#.to_vec(),
                }
            } else {
                br#"{"Response":{}}"#.to_vec()
            };
            Ok(Response { status: 200, body })
        }
    }

    fn credentials() -> Credentials {
        Credentials {
            id: "sid".to_owned(),
            secret: "skey".to_owned(),
            extra: HashMap::new(),
        }
    }

    fn record() -> Record {
        Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "203.0.113.7".to_owned(),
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
    fn unchanged_keeps_existing_record() {
        let client = FakeClient::new(true);
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(
            provider.upsert(&client, &record()).unwrap(),
            ACTION_UNCHANGED
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let authorization = header(&requests[0], "Authorization").unwrap();
        assert!(authorization.starts_with("TC3-HMAC-SHA256 Credential=sid/"));
        assert!(authorization.contains("SignedHeaders=content-type;host;x-tc-action"));
        assert_eq!(header(&requests[0], "X-TC-Version"), Some("2021-03-23"));
    }

    #[test]
    fn missing_record_creates_with_default_line() {
        let client = FakeClient::new(false);
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(provider.upsert(&client, &record()).unwrap(), ACTION_CREATED);
        let requests = client.requests.lock().unwrap();
        let create = requests
            .iter()
            .find(|request| header(request, "X-TC-Action") == Some("CreateRecord"))
            .expect("创建请求");
        let body = String::from_utf8_lossy(&create.body);
        assert!(body.contains("\"RecordLine\":\"默认\""));
        assert!(body.contains("\"SubDomain\":\"www\""));
        assert!(body.contains("\"Value\":\"203.0.113.7\""));
    }

    #[test]
    fn delete_removes_record_by_id() {
        let client = FakeClient::new(true);
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(crate::delete(&client, &provider, &record()).unwrap(), 1);
        let requests = client.requests.lock().unwrap();
        let delete = requests
            .iter()
            .find(|request| header(request, "X-TC-Action") == Some("DeleteRecord"))
            .expect("删除请求");
        assert_eq!(delete.method, "POST");
        let body = String::from_utf8_lossy(&delete.body);
        assert!(body.contains("\"Domain\":\"example.com\""));
        assert!(body.contains("\"RecordId\":42"));
        assert!(header(delete, "Authorization")
            .unwrap()
            .starts_with("TC3-HMAC-SHA256 Credential=sid/"));
    }

    #[test]
    fn delete_without_provider_record_returns_zero() {
        let client = FakeClient::new(false);
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(crate::delete(&client, &provider, &record()).unwrap(), 0);
        let requests = client.requests.lock().unwrap();
        assert!(!requests
            .iter()
            .any(|request| header(request, "X-TC-Action") == Some("DeleteRecord")));
    }

    #[test]
    fn delete_rejects_unknown_or_mismatched_value() {
        let client = FakeClient::new(true);
        let provider = new(&credentials(), None).unwrap();
        let mut unknown = record();
        unknown.value.clear();
        let err = crate::delete(&client, &provider, &unknown).unwrap_err();
        assert!(err
            .to_string()
            .contains("无法确认服务商处的记录由 Gately 写入"));
        let mut mismatch = record();
        mismatch.value = "203.0.113.9".to_owned();
        let err = crate::delete(&client, &provider, &mismatch).unwrap_err();
        assert!(err.to_string().contains("可能已被修改，未删除"));
        let requests = client.requests.lock().unwrap();
        assert!(!requests
            .iter()
            .any(|request| header(request, "X-TC-Action") == Some("DeleteRecord")));
    }

    #[test]
    fn delete_http_error_is_reported() {
        let client = FakeClient::failing_delete();
        let provider = new(&credentials(), None).unwrap();
        let error = crate::delete(&client, &provider, &record()).unwrap_err();
        match error {
            ProviderError::Http(http) => {
                assert_eq!(http.status, 500);
                assert!(http.body.contains("InternalError"));
            }
            other => panic!("期望 HTTP 错误，得到 {other}"),
        }
    }

    #[test]
    fn delete_describe_api_error_is_reported() {
        let client = FakeClient::describe_api_error();
        let provider = new(&credentials(), None).unwrap();
        let error = crate::delete(&client, &provider, &record()).unwrap_err();
        assert!(error
            .to_string()
            .contains("腾讯云 DescribeRecordList: bad token (AuthFailure)"));
        let requests = client.requests.lock().unwrap();
        assert!(!requests
            .iter()
            .any(|request| header(request, "X-TC-Action") == Some("DeleteRecord")));
    }
}
