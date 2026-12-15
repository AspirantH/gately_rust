//! 腾讯云 EdgeOne（TEO）DNS 记录管理，API 3.0，签名 TC3-HMAC-SHA256（服务名 teo）。

use crate::{
    format_utc, hmac_sha256_hex, require_credentials, same_value, sha256_hex, unix_seconds,
    ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};
use crate::{
    Client, Credentials, HttpError, Provider, ProviderError, Record, RemoteRecord, Request,
};
use serde::Deserialize;
use serde_json::{json, Value};

const VERSION: &str = "2022-09-01";
const DEFAULT_TTL: i32 = 600;
const MIN_TTL: i32 = 60;
const MAX_TTL: i32 = 86400;
const ZONE_PAGE: i32 = 100;
const RECORD_PAGE: i32 = 1000;
const MAX_PAGES: usize = 50;

struct EdgeOne {
    id: String,
    secret: String,
    endpoint: String,
    now: fn() -> i64,
}

#[derive(Debug, Clone, Deserialize)]
struct EdgeOneRecord {
    #[serde(default)]
    #[serde(rename = "RecordId")]
    record_id: String,
    #[serde(default)]
    #[serde(rename = "Name")]
    name: String,
    #[serde(default)]
    #[serde(rename = "Type")]
    kind: String,
    #[serde(default)]
    #[serde(rename = "Content")]
    content: String,
    #[serde(default)]
    #[serde(rename = "Location")]
    location: String,
    #[serde(default)]
    #[serde(rename = "TTL")]
    ttl: i32,
    #[serde(default)]
    #[serde(rename = "Status")]
    status: String,
}

fn line_match(got: &str, want: &str, default: &str) -> bool {
    if want.is_empty() {
        got.is_empty() || got == default
    } else {
        got == want
    }
}

fn location(line: &str) -> String {
    if line.is_empty() {
        "Default".to_owned()
    } else {
        line.to_owned()
    }
}

fn ttl(value: i32) -> i32 {
    if value <= 0 {
        0
    } else {
        value.clamp(MIN_TTL, MAX_TTL)
    }
}

/// 域名转 punycode。ASCII 域名原样返回；非 ASCII 按标签做 RFC 3492 编码。
fn ascii_domain(value: &str) -> String {
    let trimmed = value.trim().trim_end_matches('.');
    if trimmed.is_ascii() {
        return trimmed.to_owned();
    }
    trimmed
        .split('.')
        .map(|label| {
            if label.is_ascii() {
                label.to_owned()
            } else {
                match punycode(label) {
                    Some(encoded) => format!("xn--{encoded}"),
                    None => label.to_owned(),
                }
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

fn puny_encode_digit(digit: u32) -> char {
    if digit < 26 {
        (b'a' + digit as u8) as char
    } else {
        (b'0' + (digit - 26) as u8) as char
    }
}

fn puny_adapt(mut delta: u64, points: u64, first: bool) -> u64 {
    delta = if first { delta / 700 } else { delta / 2 };
    delta += delta / points;
    let mut k = 0u64;
    while delta > ((36 - 1) * 26) / 2 {
        delta /= 36 - 1;
        k += 36;
    }
    k + (36 * delta) / (delta + 38)
}

fn punycode(label: &str) -> Option<String> {
    let input: Vec<u32> = label.chars().map(|ch| ch as u32).collect();
    let basic = input.iter().filter(|&&cp| cp < 128).count();
    let mut out = String::new();
    for &cp in input.iter().filter(|&&cp| cp < 128) {
        out.push(char::from_u32(cp)?);
    }
    if basic > 0 {
        out.push('-');
    }
    let mut n = 128u64;
    let mut delta = 0u64;
    let mut bias = 72u64;
    let mut handled = basic;
    while handled < input.len() {
        let min = input
            .iter()
            .copied()
            .filter(|&cp| cp as u64 >= n)
            .map(|cp| cp as u64)
            .min()?;
        delta = delta.checked_add((min - n).checked_mul((handled + 1) as u64)?)?;
        n = min;
        for &cp in &input {
            let cp = cp as u64;
            if cp < n {
                delta = delta.checked_add(1)?;
            }
            if cp == n {
                let mut q = delta;
                let mut k = 36u64;
                loop {
                    let threshold = if k <= bias {
                        1
                    } else if k >= bias + 26 {
                        26
                    } else {
                        k - bias
                    };
                    if q < threshold {
                        break;
                    }
                    let digit = threshold + (q - threshold) % (36 - threshold);
                    out.push(puny_encode_digit(digit as u32));
                    q = (q - threshold) / (36 - threshold);
                    k += 36;
                }
                out.push(puny_encode_digit(q as u32));
                bias = puny_adapt(delta, (handled + 1) as u64, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n = n.checked_add(1)?;
    }
    Some(out)
}

/// 计算 TC3-HMAC-SHA256 签名。
fn tc3_authorization(
    secret_id: &str,
    secret_key: &str,
    service: &str,
    host: &str,
    action: &str,
    payload: &[u8],
    ts: i64,
) -> Result<String, ProviderError> {
    let formatted = format_utc(ts, false);
    let date = &formatted[..10];
    let canonical_headers = format!(
        "content-type:application/json; charset=utf-8\nhost:{host}\nx-tc-action:{}\n",
        action.to_ascii_lowercase()
    );
    let signed_headers = "content-type;host;x-tc-action";
    let canonical_request = format!(
        "POST\n/\n\n{canonical_headers}\n{signed_headers}\n{}",
        sha256_hex(payload)
    );
    let scope = format!("{date}/{service}/tc3_request");
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{ts}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let key_date = hex::decode(hmac_sha256_hex(
        format!("TC3{secret_key}").as_bytes(),
        date.as_bytes(),
    ))
    .unwrap_or_default();
    let key_service =
        hex::decode(hmac_sha256_hex(&key_date, service.as_bytes())).unwrap_or_default();
    let key_signing =
        hex::decode(hmac_sha256_hex(&key_service, b"tc3_request")).unwrap_or_default();
    let signature = hmac_sha256_hex(&key_signing, string_to_sign.as_bytes());
    Ok(format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    ))
}

fn endpoint_host(endpoint: &str) -> Result<String, ProviderError> {
    let parsed = url::Url::parse(endpoint)
        .map_err(|error| ProviderError::Other(format!("接口地址无效: {error}")))?;
    let host = parsed.host_str().unwrap_or("");
    Ok(match parsed.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    })
}

impl EdgeOne {
    fn call(
        &self,
        client: &dyn Client,
        action: &str,
        params: &Value,
    ) -> Result<Value, ProviderError> {
        let payload = serde_json::to_vec(params).unwrap_or_default();
        let host = endpoint_host(&self.endpoint)?;
        let ts = (self.now)();
        let authorization =
            tc3_authorization(&self.id, &self.secret, "teo", &host, action, &payload, ts)?;
        let request = Request::new("POST", &self.endpoint)
            .header("Content-Type", "application/json; charset=utf-8")
            .header("X-TC-Action", action)
            .header("X-TC-Version", VERSION)
            .header("X-TC-Timestamp", ts.to_string())
            .header("Authorization", authorization)
            .body(payload);
        let response = client.execute(&request)?;
        if !(200..300).contains(&response.status) {
            return Err(HttpError {
                status: response.status,
                body: format!(
                    "腾讯云 EdgeOne {action}: {}",
                    crate::truncate(&String::from_utf8_lossy(&response.body), 4 << 20)
                ),
            }
            .into());
        }
        let envelope: Value = if response.body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&response.body).unwrap_or(Value::Null)
        };
        let inner = envelope.get("Response").cloned().unwrap_or(Value::Null);
        if let Some(error) = inner.get("Error") {
            let code = error.get("Code").and_then(Value::as_str).unwrap_or("");
            let message = error.get("Message").and_then(Value::as_str).unwrap_or("");
            return Err(ProviderError::Other(format!(
                "腾讯云 EdgeOne {action}: {message} ({code})"
            )));
        }
        Ok(inner)
    }

    fn zone_id(&self, client: &dyn Client, zone: &str) -> Result<String, ProviderError> {
        let name = ascii_domain(zone);
        let mut offset = 0i32;
        for _ in 0..MAX_PAGES {
            let response = self.call(
                client,
                "DescribeZones",
                &json!({
                    "Offset": offset,
                    "Limit": ZONE_PAGE,
                    "Filters": [{"Name": "zone-name", "Values": [name], "Fuzzy": false}],
                }),
            )?;
            let zones = response.get("Zones").and_then(Value::as_array);
            let mut count = 0usize;
            if let Some(zones) = zones {
                for item in zones {
                    count += 1;
                    let zone_name = item.get("ZoneName").and_then(Value::as_str).unwrap_or("");
                    if zone_name.eq_ignore_ascii_case(&name) {
                        return Ok(item
                            .get("ZoneId")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned());
                    }
                }
            }
            let total = response
                .get("TotalCount")
                .and_then(Value::as_i64)
                .unwrap_or(0) as i32;
            offset += count as i32;
            if count == 0 || offset >= total {
                break;
            }
        }
        Err(ProviderError::Other(format!(
            "腾讯云 EdgeOne 账号下未找到站点 {zone}：该域名需以 NS 方式接入 EdgeOne 后才能管理解析记录"
        )))
    }

    fn list_records(
        &self,
        client: &dyn Client,
        zone_id: &str,
        fqdn: &str,
        kind: &str,
    ) -> Result<Vec<EdgeOneRecord>, ProviderError> {
        let name = ascii_domain(fqdn);
        let mut out = Vec::new();
        let mut offset = 0i32;
        for _ in 0..MAX_PAGES {
            let response = self.call(
                client,
                "DescribeDnsRecords",
                &json!({
                    "ZoneId": zone_id,
                    "Offset": offset,
                    "Limit": RECORD_PAGE,
                    "Filters": [
                        {"Name": "name", "Values": [name], "Fuzzy": false},
                        {"Name": "type", "Values": [kind], "Fuzzy": false},
                    ],
                }),
            )?;
            let records = response.get("DnsRecords").and_then(Value::as_array);
            let mut count = 0usize;
            if let Some(records) = records {
                for item in records {
                    count += 1;
                    let record: EdgeOneRecord = match serde_json::from_value(item.clone()) {
                        Ok(record) => record,
                        Err(_) => continue,
                    };
                    if record.kind == kind && record.name.eq_ignore_ascii_case(&name) {
                        out.push(record);
                    }
                }
            }
            let total = response
                .get("TotalCount")
                .and_then(Value::as_i64)
                .unwrap_or(0) as i32;
            offset += count as i32;
            if count == 0 || offset >= total {
                break;
            }
        }
        Ok(out)
    }

    // 参数与 Go 的 CreateDnsRecord 请求字段一一对应，保持签名不变。
    #[allow(clippy::too_many_arguments)]
    fn create_record(
        &self,
        client: &dyn Client,
        zone_id: &str,
        fqdn: &str,
        kind: &str,
        value: &str,
        line: &str,
        record_ttl: i32,
    ) -> Result<(), ProviderError> {
        let mut params = json!({
            "ZoneId": zone_id,
            "Name": ascii_domain(fqdn),
            "Type": kind,
            "Content": value,
            "TTL": record_ttl,
        });
        if !line.is_empty() && !line.eq_ignore_ascii_case("Default") {
            params["Location"] = json!(line);
        }
        self.call(client, "CreateDnsRecord", &params)?;
        Ok(())
    }

    fn delete_records(
        &self,
        client: &dyn Client,
        zone_id: &str,
        ids: &[String],
    ) -> Result<(), ProviderError> {
        self.call(
            client,
            "DeleteDnsRecords",
            &json!({"ZoneId": zone_id, "RecordIds": ids}),
        )?;
        Ok(())
    }
}

impl Provider for EdgeOne {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let zone_id = self.zone_id(client, &record.zone)?;
        let records = self.list_records(client, &zone_id, &record.fqdn(), &record.r#type)?;
        let desired_ttl = ttl(record.ttl);
        let mut picked: Option<EdgeOneRecord> = None;
        for current in records {
            if !line_match(&current.location, &record.line, "Default") {
                continue;
            }
            let prefer = picked
                .as_ref()
                .is_none_or(|existing| existing.status != "enable" && current.status == "enable");
            if prefer {
                picked = Some(current);
            }
        }
        if let Some(current) = picked {
            if same_value(&record.r#type, &current.content, &record.value)
                && (desired_ttl == 0 || current.ttl == desired_ttl)
            {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            let mut effective = desired_ttl;
            if effective == 0 {
                effective = current.ttl;
            }
            let mut item = json!({
                "RecordId": current.record_id,
                "Name": ascii_domain(&record.fqdn()),
                "Type": record.r#type,
                "Content": record.value,
                "Location": location(&current.location),
            });
            if effective > 0 {
                item["TTL"] = json!(effective);
            }
            self.call(
                client,
                "ModifyDnsRecords",
                &json!({"ZoneId": zone_id, "DnsRecords": [item]}),
            )?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        let effective = if desired_ttl == 0 {
            DEFAULT_TTL
        } else {
            desired_ttl
        };
        self.create_record(
            client,
            &zone_id,
            &record.fqdn(),
            &record.r#type,
            &record.value,
            &record.line,
            effective,
        )?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let zone_id = self.zone_id(client, &record.zone)?;
        let records = self.list_records(client, &zone_id, &record.fqdn(), &record.r#type)?;
        let mut out = Vec::new();
        for current in records {
            if !line_match(&current.location, &record.line, "Default") {
                continue;
            }
            out.push(RemoteRecord {
                id: current.record_id,
                scope: zone_id.clone(),
                values: vec![current.content],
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
        self.delete_records(client, &remote.scope, std::slice::from_ref(&remote.id))
    }
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, true, true)?;
    let default_endpoint = credentials
        .extra
        .get("endpoint")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty());
    let chosen = match (endpoint, default_endpoint) {
        (Some(override_endpoint), _) => override_endpoint.to_owned(),
        (None, Some(extra)) => extra.to_owned(),
        (None, None) => "https://teo.tencentcloudapi.com".to_owned(),
    };
    if endpoint.is_none() {
        let parsed = url::Url::parse(&chosen).map_err(|_| {
            ProviderError::Other("接口地址无效，需要 https:// 开头的完整地址".to_owned())
        })?;
        if parsed.scheme() != "https" || parsed.host_str().unwrap_or("").is_empty() {
            return Err(ProviderError::Other(
                "接口地址无效，需要 https:// 开头的完整地址".to_owned(),
            ));
        }
    }
    Ok(Box::new(EdgeOne {
        id: credentials.id.clone(),
        secret: credentials.secret.clone(),
        endpoint: chosen,
        now: unix_seconds,
    }))
}

pub fn register() -> Result<(), ProviderError> {
    crate::register("edgeone", true, constructor)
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
                r#"{"Response":{}}"#
            } else {
                self.responses.lock().unwrap().remove(0)
            };
            Ok(crate::Response {
                status: 200,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    fn provider() -> EdgeOne {
        EdgeOne {
            id: "id".to_owned(),
            secret: "key".to_owned(),
            endpoint: "https://teo.tencentcloudapi.com".to_owned(),
            now: || 1_700_000_000,
        }
    }

    #[test]
    fn ascii_conversion_and_ttl() {
        assert_eq!(ascii_domain("Example.COM."), "Example.COM");
        assert_eq!(ttl(0), 0);
        assert_eq!(ttl(10), 60);
        assert_eq!(ttl(999999), 86400);
        assert!(line_match("", "", "Default"));
        assert!(line_match("Default", "", "Default"));
        assert_eq!(location(""), "Default");
    }

    #[test]
    fn signature_headers_and_payload() {
        let client = FakeClient::new(vec![
            r#"{"Response":{"TotalCount":1,"Zones":[{"ZoneId":"z1","ZoneName":"example.com"}]}}"#,
            r#"{"Response":{"TotalCount":0,"DnsRecords":[]}}"#,
            r#"{"Response":{}}"#,
        ]);
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "home".to_owned(),
            r#type: "A".to_owned(),
            value: "1.1.1.1".to_owned(),
            ttl: 300,
            ..Record::default()
        };
        assert_eq!(provider().upsert(&client, &record).unwrap(), ACTION_CREATED);
        let requests = client.requests.lock().unwrap();
        let first = &requests[0];
        assert_eq!(first.method, "POST");
        assert!(first
            .headers
            .iter()
            .any(|(k, v)| k == "X-TC-Action" && v == "DescribeZones"));
        assert!(first
            .headers
            .iter()
            .any(|(k, v)| k == "X-TC-Version" && v == VERSION));
        assert!(first
            .headers
            .iter()
            .any(|(k, v)| k == "X-TC-Timestamp" && v == "1700000000"));
        let auth = first
            .headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert!(auth.starts_with("TC3-HMAC-SHA256 Credential=id/"));
        assert!(auth.contains("/teo/tc3_request"));
        let last: Value = serde_json::from_slice(&requests[2].body).unwrap();
        assert_eq!(last["Name"], "home.example.com");
        assert_eq!(last["TTL"], 300);
    }

    #[test]
    fn api_error_is_reported() {
        struct ErrorClient;
        impl Client for ErrorClient {
            fn execute(&self, _request: &Request) -> Result<crate::Response, ProviderError> {
                Ok(crate::Response {
                    status: 200,
                    body:
                        br#"{"Response":{"Error":{"Code":"AuthFailure","Message":"bad secret"}}}"#
                            .to_vec(),
                })
            }
        }
        let provider = provider();
        let error = provider
            .call(&ErrorClient, "DescribeZones", &json!({}))
            .unwrap_err();
        assert!(error.to_string().contains("bad secret"));
    }

    #[test]
    fn find_records_filters_by_line() {
        let client = FakeClient::new(vec![
            r#"{"Response":{"TotalCount":1,"Zones":[{"ZoneId":"z1","ZoneName":"example.com"}]}}"#,
            r#"{"Response":{"TotalCount":2,"DnsRecords":[
                {"RecordId":"r1","Name":"home.example.com","Type":"A","Content":"1.1.1.1","Location":"Default","TTL":300,"Status":"enable"},
                {"RecordId":"r2","Name":"home.example.com","Type":"A","Content":"2.2.2.2","Location":"CT","TTL":300,"Status":"enable"}
            ]}}"#,
            r#"{"Response":{}}"#,
        ]);
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "home".to_owned(),
            r#type: "A".to_owned(),
            value: "1.1.1.1".to_owned(),
            ..Record::default()
        };
        let found = provider().find_records(&client, &record).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "r1");
        assert_eq!(found[0].scope, "z1");
        assert!(provider()
            .remove_record(&client, &record, &found[0])
            .is_ok());
        let requests = client.requests.lock().unwrap();
        let last: Value = serde_json::from_slice(&requests[2].body).unwrap();
        assert_eq!(last["RecordIds"][0], "r1");
    }
}
