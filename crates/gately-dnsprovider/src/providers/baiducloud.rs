//! 百度智能云 DNS（baiducloud）：POST JSON 接口，bce-auth-v1 认证。

use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::{
    ensure_success, format_utc, hmac_sha256_hex, require_credentials, same_value, truncate,
    unix_seconds, Client, Credentials, Provider, ProviderError, Record, RemoteRecord, Request,
    ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};

const DEFAULT_ENDPOINT: &str = "https://bcd.baidubce.com";
const MIN_TTL: i32 = 60;
const MAX_TTL: i32 = 3600;
const DEFAULT_TTL: i32 = 300;
const PAGE_SIZE: usize = 1000;
const MAX_PAGES: usize = 100;
const EXPIRE_SECONDS: i32 = 1800;

pub fn register() -> Result<(), ProviderError> {
    crate::register("baiducloud", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(BaiduCloud::new(credentials, endpoint)?))
}

pub struct BaiduCloud {
    id: String,
    secret: String,
    endpoint: String,
}

impl BaiduCloud {
    pub fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Self, ProviderError> {
        require_credentials(credentials, true, true)?;
        Ok(Self {
            id: credentials.id.clone(),
            secret: credentials.secret.clone(),
            endpoint: endpoint.unwrap_or(DEFAULT_ENDPOINT).to_owned(),
        })
    }

    fn call<T: DeserializeOwned + Default>(
        &self,
        client: &dyn Client,
        path: &str,
        body: &serde_json::Value,
        parse: bool,
    ) -> Result<T, ProviderError> {
        let payload = serde_json::to_vec(body).unwrap_or_default();
        let full_url = format!("{}{}", self.endpoint.trim_end_matches('/'), path);
        let host = match url::Url::parse(&self.endpoint) {
            Ok(parsed) => match parsed.port() {
                Some(port) => format!("{}:{}", parsed.host_str().unwrap_or(""), port),
                None => parsed.host_str().unwrap_or("").to_owned(),
            },
            Err(_) => String::new(),
        };
        let authorization = bce_authorization(
            &self.id,
            &self.secret,
            "POST",
            path,
            &[],
            &[("host", host.as_str())],
            "host",
            unix_seconds(),
            EXPIRE_SECONDS,
        );
        let request = Request::new("POST", full_url)
            .header("Content-Type", "application/json; charset=utf-8")
            .header("Authorization", authorization)
            .body(payload);
        let response = client
            .execute(&request)
            .map_err(|error| ProviderError::Other(format!("百度智能云 DNS {path}: {error}")))?;
        if !(200..300).contains(&response.status) {
            if let Ok(api_error) = serde_json::from_slice::<BaiduError>(&response.body) {
                if !api_error.code.is_empty() {
                    return Err(ProviderError::Other(format!(
                        "百度智能云 DNS {path}: {} ({})",
                        api_error.message, api_error.code
                    )));
                }
            }
            match ensure_success(&response) {
                Ok(()) => unreachable!(),
                Err(error) => {
                    return Err(ProviderError::Other(format!(
                        "百度智能云 DNS {path}: {error}"
                    )))
                }
            }
        }
        if !parse || response.body.is_empty() {
            return Ok(T::default());
        }
        serde_json::from_slice(&response.body).map_err(|error| {
            ProviderError::Other(format!(
                "百度智能云 DNS {path}: 解析响应失败: {error}: {}",
                truncate(&String::from_utf8_lossy(&response.body), 300)
            ))
        })
    }

    fn list_records(
        &self,
        client: &dyn Client,
        zone: &str,
    ) -> Result<Vec<BaiduRecord>, ProviderError> {
        let mut all = Vec::new();
        let mut previous_first = -1i64;
        for page in 1..=MAX_PAGES {
            let body = serde_json::json!({
                "domain": zone,
                "pageNum": page,
                "pageNo": page,
                "pageSize": PAGE_SIZE,
            });
            let response: BaiduList = self.call(client, "/v1/domain/resolve/list", &body, true)?;
            if page > 1
                && !response.result.is_empty()
                && response.result[0].record_id == previous_first
            {
                break;
            }
            all.extend(response.result.iter().cloned());
            if response.result.len() < PAGE_SIZE {
                break;
            }
            previous_first = response.result[0].record_id;
        }
        Ok(all)
    }

    fn add_record(
        &self,
        client: &dyn Client,
        zone: &str,
        host: &str,
        typ: &str,
        value: &str,
        ttl: i32,
    ) -> Result<(), ProviderError> {
        let body = serde_json::json!({
            "domain": host,
            "rdType": typ,
            "ttl": ttl,
            "rdata": value,
            "zoneName": zone,
        });
        let _: () = self.call(client, "/v1/domain/resolve/add", &body, false)?;
        Ok(())
    }

    fn delete_record(&self, client: &dyn Client, zone: &str, id: i64) -> Result<(), ProviderError> {
        let body = serde_json::json!({"zoneName": zone, "recordId": id});
        let _: () = self.call(client, "/v1/domain/resolve/delete", &body, false)?;
        Ok(())
    }
}

impl Provider for BaiduCloud {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let records = self.list_records(client, &record.zone)?;
        let mut ttl = baidu_ttl(record.ttl);
        let matched = baidu_match(&records, record);
        if let Some(rec) = matched.first() {
            if same_value(&record.r#type, &rec.rdata, &record.value) && (ttl == 0 || rec.ttl == ttl)
            {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            if ttl == 0 {
                ttl = rec.ttl;
            }
            // 编辑接口只允许改 ttl、rdType、rdata，其余字段需与原记录一致
            let body = serde_json::json!({
                "recordId": rec.record_id,
                "domain": rec.domain,
                "view": rec.view,
                "rdType": record.r#type,
                "ttl": ttl,
                "rdata": record.value,
                "zoneName": record.zone,
            });
            let _: () = self.call(client, "/v1/domain/resolve/edit", &body, false)?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        if ttl == 0 {
            ttl = DEFAULT_TTL;
        }
        self.add_record(
            client,
            &record.zone,
            &record.rr(),
            &record.r#type,
            &record.value,
            ttl,
        )?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let records = self.list_records(client, &record.zone)?;
        Ok(baidu_match(&records, record)
            .into_iter()
            .map(|rec| RemoteRecord {
                id: rec.record_id.to_string(),
                values: vec![rec.rdata],
                ttl: rec.ttl,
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
        let id = remote.id.parse::<i64>().unwrap_or(0);
        self.delete_record(client, &record.zone, id)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct BaiduRecord {
    #[serde(rename = "recordId")]
    record_id: i64,
    #[serde(rename = "domain")]
    domain: String,
    #[serde(rename = "view")]
    view: String,
    #[serde(rename = "rdtype")]
    rdtype: String,
    #[serde(rename = "ttl")]
    ttl: i32,
    #[serde(rename = "rdata")]
    rdata: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BaiduList {
    #[serde(rename = "result")]
    result: Vec<BaiduRecord>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BaiduError {
    #[serde(rename = "code")]
    code: String,
    #[serde(rename = "message")]
    message: String,
}

fn baidu_ttl(ttl: i32) -> i32 {
    if ttl <= 0 {
        0
    } else {
        ttl.clamp(MIN_TTL, MAX_TTL)
    }
}

fn baidu_match(records: &[BaiduRecord], record: &Record) -> Vec<BaiduRecord> {
    records
        .iter()
        .filter(|rec| {
            rec.domain.eq_ignore_ascii_case(&record.rr())
                && rec.rdtype.eq_ignore_ascii_case(&record.r#type)
                && (rec.view.is_empty() || rec.view.eq_ignore_ascii_case("DEFAULT"))
        })
        .cloned()
        .collect()
}

/// BCE 百分号编码：保留 A-Z a-z 0-9 - . _ ~，路径额外保留 `/`。
fn bce_encode(value: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(*byte as char)
            }
            b'/' if keep_slash => out.push('/'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// 参数逐项对应 BCE 签名请求要素（与 Go 的请求形态一致），保持私有函数签名不变。
#[allow(clippy::too_many_arguments)]
fn bce_authorization(
    ak: &str,
    sk: &str,
    method: &str,
    path: &str,
    query: &[(String, String)],
    headers: &[(&str, &str)],
    signed_headers: &str,
    timestamp: i64,
    expire: i32,
) -> String {
    let prefix = format!("bce-auth-v1/{ak}/{}/{expire}", format_utc(timestamp, false));
    let mut query_parts = query
        .iter()
        .filter(|(key, _)| !key.eq_ignore_ascii_case("authorization"))
        .map(|(key, value)| format!("{}={}", bce_encode(key, false), bce_encode(value, false)))
        .collect::<Vec<_>>();
    query_parts.sort();
    let mut header_parts = headers
        .iter()
        .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_owned()))
        .filter(|(_, value)| !value.is_empty())
        .map(|(key, value)| format!("{}:{}", bce_encode(&key, false), bce_encode(&value, false)))
        .collect::<Vec<_>>();
    header_parts.sort();
    let path = if path.is_empty() { "/" } else { path };
    let canonical = format!(
        "{method}\n{}\n{}\n{}",
        bce_encode(path, true),
        query_parts.join("&"),
        header_parts.join("\n")
    );
    let signing_key = hmac_sha256_hex(sk.as_bytes(), prefix.as_bytes());
    let signature = hmac_sha256_hex(signing_key.as_bytes(), canonical.as_bytes());
    format!("{prefix}/{signed_headers}/{signature}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;
    use std::sync::Mutex;

    #[test]
    fn authorization_matches_bce_doc_example() {
        let authorization = bce_authorization(
            &"a".repeat(32),
            &"b".repeat(32),
            "PUT",
            "/v1/test/myfolder/readme.txt",
            &[
                ("partNumber".to_owned(), "9".to_owned()),
                (
                    "uploadId".to_owned(),
                    "a44cc9bab11cbd156984767aad637851".to_owned(),
                ),
            ],
            &[
                ("Host", "bj.bcebos.com"),
                ("Content-Length", "8"),
                ("Content-MD5", "NFzcPqhviddjRNnSOGo4rw=="),
                ("Content-Type", "text/plain"),
                ("x-bce-date", "2015-04-27T08:23:49Z"),
            ],
            "",
            1_430_123_029,
            EXPIRE_SECONDS,
        );
        let want = format!(
            "bce-auth-v1/{}/2015-04-27T08:23:49Z/1800//d74a04362e6a848f5b39b15421cb449427f419c95a480fd6b8cf9fc783e2999e",
            "a".repeat(32)
        );
        assert_eq!(authorization, want);
    }

    #[test]
    fn ttl_is_clamped() {
        assert_eq!(baidu_ttl(0), 0);
        assert_eq!(baidu_ttl(5), 60);
        assert_eq!(baidu_ttl(4000), 3600);
    }

    struct FakeClient {
        requests: Mutex<Vec<Request>>,
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            let body = if request.url.ends_with("/v1/domain/resolve/list") {
                br#"{"result":[{"recordId":1,"domain":"home","view":"DEFAULT","rdtype":"A","ttl":300,"rdata":"1.1.1.1","zoneName":"example.com"},{"recordId":2,"domain":"home","view":"CNC","rdtype":"A","ttl":300,"rdata":"2.2.2.2","zoneName":"example.com"},{"recordId":3,"domain":"home","view":"DEFAULT","rdtype":"AAAA","ttl":300,"rdata":"::1","zoneName":"example.com"}]}"#.to_vec()
            } else {
                Vec::new()
            };
            self.requests.lock().unwrap().push(request.clone());
            Ok(Response { status: 200, body })
        }
    }

    #[test]
    fn delete_ignores_non_default_line_and_sends_zone() {
        let client = FakeClient {
            requests: Mutex::new(Vec::new()),
        };
        let provider = BaiduCloud::new(
            &Credentials {
                id: "AK".into(),
                secret: "SK".into(),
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
        assert_eq!(found[0].id, "1");
        provider.remove_record(&client, &record, &found[0]).unwrap();
        let requests = client.requests.lock().unwrap();
        let last = requests.last().unwrap();
        assert_eq!(last.method, "POST");
        assert!(last.url.ends_with("/v1/domain/resolve/delete"));
        let body: serde_json::Value = serde_json::from_slice(&last.body).unwrap();
        assert_eq!(body["recordId"], 1);
        assert_eq!(body["zoneName"], "example.com");
        let auth = last
            .headers
            .iter()
            .find(|(key, _)| key == "Authorization")
            .map(|(_, value)| value.as_str())
            .unwrap_or_default();
        assert!(auth.starts_with("bce-auth-v1/AK/"));
    }
}
