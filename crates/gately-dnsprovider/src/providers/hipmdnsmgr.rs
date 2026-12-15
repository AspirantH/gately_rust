//! HiPM DNSMgr（HiDNS）：自建的多服务商 DNS 管理面板，Gately 通过它的 REST 接口写入解析。
//! 凭据：ID 为面板地址，Secret 为 API 令牌，以 Authorization: Bearer 发送。
//! 响应统一为 {code, msg, data}，code 为 0 表示成功。

use std::collections::BTreeMap;

use serde::de::{DeserializeOwned, Deserializer};
use serde::Deserialize;
use serde_json::Value;

use crate::{
    require_credentials, truncate, Client, Credentials, HttpError, Provider, ProviderError, Record,
    RemoteRecord, Request, Response, ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};

const DEFAULT_PAGE_SIZE: i32 = 100;
const MAX_PAGES: i32 = 10;

pub fn register() -> Result<(), ProviderError> {
    crate::register("hipmdnsmgr", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(HipmDnsMgr::new(credentials, endpoint)?))
}

pub struct HipmDnsMgr {
    token: String,
    endpoint: String,
}

impl HipmDnsMgr {
    pub fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Self, ProviderError> {
        require_credentials(credentials, true, true)?;
        let base = hipm_base_url(endpoint.unwrap_or(&credentials.id))?;
        Ok(Self {
            token: credentials.secret.trim().to_owned(),
            endpoint: base,
        })
    }

    /// 发送请求并校验业务状态码，返回 data 原文。
    fn call(
        &self,
        client: &dyn Client,
        method: &str,
        path: &str,
        query: &BTreeMap<String, String>,
        body: Option<&Value>,
    ) -> Result<Value, ProviderError> {
        let mut url = format!("{}/api{}", self.endpoint, path);
        if !query.is_empty() {
            url.push('?');
            url.push_str(&query_string(query));
        }
        let mut request = Request::new(method, url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/json");
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(body).unwrap_or_default());
        }
        let response = client.execute(&request)?;
        let envelope = decode_envelope(&response)?;
        if envelope.code != 0 {
            return Err(ProviderError::Other(format!(
                "HiPM DNSMgr: {} (code {})",
                envelope.msg, envelope.code
            )));
        }
        Ok(envelope.data)
    }

    fn records_path(domain_id: &str) -> String {
        format!("/domains/{}", path_escape(domain_id)) + "/records"
    }

    /// 按名称查询面板中的域名 ID。
    fn domain_id(&self, client: &dyn Client, zone: &str) -> Result<String, ProviderError> {
        for page in 1..=MAX_PAGES {
            let query = BTreeMap::from([
                ("page".to_owned(), page.to_string()),
                ("pageSize".to_owned(), DEFAULT_PAGE_SIZE.to_string()),
                ("keyword".to_owned(), zone.to_owned()),
            ]);
            let raw = self.call(client, "GET", "/domains", &query, None)?;
            let domains: Vec<HipmDomain> = if raw.is_null() {
                Vec::new()
            } else {
                hipm_list::<HipmDomain>(&raw)
                    .map_err(|error| {
                        ProviderError::Other(format!("HiPM DNSMgr: 解析域名列表失败: {error}"))
                    })?
                    .1
            };
            for domain in &domains {
                if domain.name.eq_ignore_ascii_case(zone) && !domain.id.0.is_empty() {
                    return Ok(domain.id.0.clone());
                }
            }
            if (domains.len() as i32) < DEFAULT_PAGE_SIZE {
                break;
            }
        }
        Err(ProviderError::Other(format!(
            "HiPM DNSMgr 中未找到域名 {zone}"
        )))
    }

    /// 列出域名下指定主机记录与类型的记录，自动翻页（最多 1000 条）。
    fn list(
        &self,
        client: &dyn Client,
        domain_id: &str,
        host: &str,
        typ: &str,
    ) -> Result<Vec<HipmRecord>, ProviderError> {
        let mut all = Vec::new();
        for page in 1..=MAX_PAGES {
            let mut query = BTreeMap::from([
                ("page".to_owned(), page.to_string()),
                ("pageSize".to_owned(), DEFAULT_PAGE_SIZE.to_string()),
                ("type".to_owned(), typ.to_owned()),
            ]);
            if host != "@" {
                query.insert("subdomain".to_owned(), host.to_owned());
            }
            let raw = self.call(client, "GET", &Self::records_path(domain_id), &query, None)?;
            let (total, recs) = if raw.is_null() {
                (0, Vec::new())
            } else {
                hipm_list::<HipmRecord>(&raw).map_err(|error| {
                    ProviderError::Other(format!("HiPM DNSMgr: 解析记录列表失败: {error}"))
                })?
            };
            let page_len = recs.len() as i32;
            for rec in recs {
                all.push(rec);
            }
            if page_len < DEFAULT_PAGE_SIZE || (total > 0 && all.len() as i32 >= total) {
                break;
            }
        }
        Ok(all
            .into_iter()
            .filter(|rec| same_host(&rec.name, host) && rec.r#type.eq_ignore_ascii_case(typ))
            .collect())
    }
}

impl Provider for HipmDnsMgr {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let did = self.domain_id(client, &record.zone)?;
        let host = record.rr();
        let recs = self.list(client, &did, &host, &record.r#type)?;
        let mut ttl = record.ttl;
        if let Some(current) = recs.first() {
            if ttl <= 0 {
                ttl = current.ttl;
            }
            if ttl <= 0 {
                ttl = 600;
            }
            if current.value == record.value
                && (record.ttl <= 0 || current.ttl == 0 || current.ttl == ttl)
            {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            // 更新不传线路，面板会保留记录原有线路。
            let body = serde_json::json!({
                "name": host,
                "type": record.r#type,
                "value": record.value,
                "ttl": ttl,
            });
            let path = format!(
                "{}/{}",
                Self::records_path(&did),
                path_escape(&current.id.0)
            );
            self.call(client, "PUT", &path, &BTreeMap::new(), Some(&body))?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        if ttl <= 0 {
            ttl = 600;
        }
        let body = serde_json::json!({
            "name": host,
            "type": record.r#type,
            "value": record.value,
            "ttl": ttl,
        });
        self.call(
            client,
            "POST",
            &Self::records_path(&did),
            &BTreeMap::new(),
            Some(&body),
        )?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let did = self.domain_id(client, &record.zone)?;
        let recs = self.list(client, &did, &record.rr(), &record.r#type)?;
        Ok(recs
            .into_iter()
            .map(|rec| RemoteRecord {
                id: rec.id.0,
                scope: did.clone(),
                values: vec![rec.value],
                ttl: rec.ttl,
            })
            .collect())
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        _record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        // 删除需要域名 ID 与记录 ID，二者由 find_records 放入 scope 与 id。
        let path = format!(
            "{}/{}",
            Self::records_path(&remote.scope),
            path_escape(&remote.id)
        );
        self.call(client, "DELETE", &path, &BTreeMap::new(), None)?;
        Ok(())
    }
}

/// 校验并规范化面板地址，去掉结尾的斜杠与 /api。
fn hipm_base_url(input: &str) -> Result<String, ProviderError> {
    let value = input.trim();
    let parsed = url::Url::parse(value).map_err(|_| invalid_base())?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().unwrap_or_default().is_empty()
    {
        return Err(invalid_base());
    }
    let trimmed = value.trim_end_matches('/');
    let trimmed = trimmed.strip_suffix("/api").unwrap_or(trimmed);
    Ok(trimmed.trim_end_matches('/').to_owned())
}

fn invalid_base() -> ProviderError {
    ProviderError::Other("面板地址无效，需要 http(s):// 开头的完整地址".to_owned())
}

fn decode_envelope(response: &Response) -> Result<HipmEnvelope, ProviderError> {
    if !(200..300).contains(&response.status) {
        return Err(HttpError {
            status: response.status,
            body: truncate(&String::from_utf8_lossy(&response.body), 4 << 20),
        }
        .into());
    }
    if response.body.is_empty() {
        return Ok(HipmEnvelope::default());
    }
    serde_json::from_slice(&response.body).map_err(|error| {
        ProviderError::Other(format!(
            "HiPM DNSMgr: 解析响应失败: {error}: {}",
            truncate(&String::from_utf8_lossy(&response.body), 300)
        ))
    })
}

/// 解析列表类 data：裸数组，或 {list, total} 包装。返回 (total, 列表)。
fn hipm_list<T: DeserializeOwned>(data: &Value) -> Result<(i32, Vec<T>), ProviderError> {
    if data.is_array() {
        let list = serde_json::from_value(data.clone())
            .map_err(|error| ProviderError::Other(format!("HiPM DNSMgr: 解析列表失败: {error}")))?;
        return Ok((0, list));
    }
    let total = data.get("total").and_then(Value::as_i64).unwrap_or(0) as i32;
    let Some(list) = data.get("list").filter(|value| !value.is_null()) else {
        return Ok((total, Vec::new()));
    };
    let list = serde_json::from_value(list.clone())
        .map_err(|error| ProviderError::Other(format!("HiPM DNSMgr: 解析列表失败: {error}")))?;
    Ok((total, list))
}

fn same_host(left: &str, right: &str) -> bool {
    fn normalize(value: &str) -> &str {
        if value.is_empty() {
            "@"
        } else {
            value
        }
    }
    normalize(left).eq_ignore_ascii_case(normalize(right))
}

/// 与 Go `url.QueryEscape` 一致：空格为 +，~ 保留，其余按 %XX 大写编码。
fn query_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

fn query_string(query: &BTreeMap<String, String>) -> String {
    query
        .iter()
        .map(|(key, value)| format!("{}={}", query_escape(key), query_escape(value)))
        .collect::<Vec<_>>()
        .join("&")
}

fn path_escape(value: &str) -> String {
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

#[derive(Debug, Clone, Default)]
struct HipmId(String);

impl<'de> Deserialize<'de> for HipmId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let id = match value {
            Value::String(text) => text,
            Value::Number(number) => number.to_string(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        Ok(HipmId(id))
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HipmEnvelope {
    code: i32,
    msg: String,
    data: Value,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HipmDomain {
    id: HipmId,
    name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct HipmRecord {
    id: HipmId,
    name: String,
    r#type: String,
    value: String,
    ttl: i32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct FakeClient {
        #[allow(dead_code)]
        pages: Vec<String>,
        requests: Mutex<Vec<Request>>,
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            let url = &request.url;
            let body = if url.contains("/domains?") {
                r#"{"code":0,"msg":"success","data":[{"id":3,"name":"other.com"},{"id":5,"name":"example.com"}]}"#
            } else if url.contains("/domains/5/records?") && request.method == "GET" {
                r#"{"code":0,"msg":"success","data":{"total":1,"list":[{"id":101,"name":"home","type":"A","value":"203.0.113.2","ttl":600}]}}"#
            } else {
                r#"{"code":0,"msg":"success","data":null}"#
            };
            Ok(Response {
                status: 200,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    fn provider() -> HipmDnsMgr {
        HipmDnsMgr::new(
            &Credentials {
                id: "http://local/api/".into(),
                secret: "tok".into(),
                ..Credentials::default()
            },
            None,
        )
        .unwrap()
    }

    #[test]
    fn base_url_strips_api_and_slashes() {
        assert_eq!(
            hipm_base_url("https://x.com/api/").unwrap(),
            "https://x.com"
        );
        assert!(hipm_base_url("dnsmgr.example.com").is_err());
    }

    #[test]
    fn upsert_unchanged_and_headers() {
        let client = FakeClient {
            pages: Vec::new(),
            requests: Mutex::new(Vec::new()),
        };
        let record = Record {
            zone: "example.com".into(),
            sub: "home".into(),
            r#type: "A".into(),
            value: "203.0.113.2".into(),
            ..Record::default()
        };
        assert_eq!(
            provider().upsert(&client, &record).unwrap(),
            ACTION_UNCHANGED
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].url,
            "http://local/api/domains?keyword=example.com&page=1&pageSize=100"
        );
        assert_eq!(
            requests[1].url,
            "http://local/api/domains/5/records?page=1&pageSize=100&subdomain=home&type=A"
        );
        assert!(requests[0]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer tok"));
    }

    #[test]
    fn create_uses_600_ttl_and_no_line() {
        let client = FakeClient {
            pages: Vec::new(),
            requests: Mutex::new(Vec::new()),
        };
        let record = Record {
            zone: "example.com".into(),
            sub: "www".into(),
            r#type: "A".into(),
            value: "203.0.113.5".into(),
            ..Record::default()
        };
        assert_eq!(provider().upsert(&client, &record).unwrap(), ACTION_CREATED);
        let requests = client.requests.lock().unwrap();
        let post = requests.last().unwrap();
        assert_eq!(post.method, "POST");
        assert_eq!(post.url, "http://local/api/domains/5/records");
        let body: Value = serde_json::from_slice(&post.body).unwrap();
        assert_eq!(body["name"], "www");
        assert_eq!(body["ttl"], 600);
        assert!(body.get("line").is_none());
    }

    #[test]
    fn business_code_is_reported() {
        struct Biz;
        impl Client for Biz {
            fn execute(&self, _: &Request) -> Result<Response, ProviderError> {
                Ok(Response {
                    status: 200,
                    body: br#"{"code":403,"msg":"Permission denied"}"#.to_vec(),
                })
            }
        }
        let provider = HipmDnsMgr::new(
            &Credentials {
                id: "http://local".into(),
                secret: "tok".into(),
                ..Credentials::default()
            },
            None,
        )
        .unwrap();
        let record = Record {
            zone: "example.com".into(),
            r#type: "A".into(),
            ..Record::default()
        };
        let error = provider.upsert(&Biz, &record).unwrap_err();
        assert!(error.to_string().contains("Permission denied"));
    }

    /// 按请求顺序返回预设响应的本地 fake，覆盖域名查询/记录列表/删除的多步交互。
    struct SeqClient {
        responses: Vec<(u16, &'static str)>,
        requests: Mutex<Vec<Request>>,
    }

    impl Client for SeqClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            let mut requests = self.requests.lock().unwrap();
            let index = requests.len();
            requests.push(request.clone());
            drop(requests);
            let (status, body) = self
                .responses
                .get(index)
                .copied()
                .unwrap_or((200, EMPTY_OK));
            Ok(Response {
                status,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    const DOMAINS: &str = r#"{"code":0,"msg":"success","data":[{"id":5,"name":"example.com"}]}"#;
    const RECORDS_ONE: &str = r#"{"code":0,"msg":"success","data":{"total":1,"list":[{"id":101,"name":"home","type":"A","value":"203.0.113.2","ttl":600}]}}"#;
    const RECORDS_OTHER: &str = r#"{"code":0,"msg":"success","data":{"total":1,"list":[{"id":101,"name":"home","type":"A","value":"203.0.113.9","ttl":600}]}}"#;
    const RECORDS_EMPTY: &str = r#"{"code":0,"msg":"success","data":{"total":0,"list":[]}}"#;
    const EMPTY_OK: &str = r#"{"code":0,"msg":"success","data":null}"#;

    fn delete_record() -> Record {
        Record {
            zone: "example.com".into(),
            sub: "home".into(),
            r#type: "A".into(),
            value: "203.0.113.2".into(),
            ..Record::default()
        }
    }

    #[test]
    fn delete_uses_domain_id_and_record_id() {
        let client = SeqClient {
            responses: vec![(200, DOMAINS), (200, RECORDS_ONE), (200, EMPTY_OK)],
            requests: Mutex::new(Vec::new()),
        };
        let provider = provider();
        assert_eq!(
            crate::delete(&client, &provider, &delete_record()).unwrap(),
            1
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[2].method, "DELETE");
        assert_eq!(requests[2].url, "http://local/api/domains/5/records/101");
        assert!(requests[2]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer tok"));
    }

    #[test]
    fn delete_without_remote_records_returns_zero() {
        let client = SeqClient {
            responses: vec![(200, DOMAINS), (200, RECORDS_EMPTY)],
            requests: Mutex::new(Vec::new()),
        };
        let provider = provider();
        assert_eq!(
            crate::delete(&client, &provider, &delete_record()).unwrap(),
            0
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|r| r.method == "GET"));
    }

    #[test]
    fn delete_refuses_unknown_or_ambiguous_values() {
        let provider = provider();
        let found_client = SeqClient {
            responses: vec![(200, DOMAINS), (200, RECORDS_OTHER)],
            requests: Mutex::new(Vec::new()),
        };
        let found = provider
            .find_records(&found_client, &delete_record())
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "101");
        assert_eq!(found[0].scope, "5");
        assert_eq!(found[0].values, vec!["203.0.113.9"]);
        assert_eq!(found[0].ttl, 600);

        let client = SeqClient {
            responses: vec![(200, DOMAINS), (200, RECORDS_OTHER)],
            requests: Mutex::new(Vec::new()),
        };
        assert!(crate::delete(&client, &provider, &delete_record()).is_err());
        assert!(client
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.method == "GET"));

        let unknown = Record {
            value: String::new(),
            ..delete_record()
        };
        let client = SeqClient {
            responses: vec![(200, DOMAINS), (200, RECORDS_ONE)],
            requests: Mutex::new(Vec::new()),
        };
        assert!(crate::delete(&client, &provider, &unknown).is_err());
        assert!(client
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.method == "GET"));
    }

    #[test]
    fn delete_propagates_http_errors() {
        let provider = provider();
        let client = SeqClient {
            responses: vec![(500, "busy")],
            requests: Mutex::new(Vec::new()),
        };
        let error = crate::delete(&client, &provider, &delete_record()).unwrap_err();
        assert!(matches!(error, ProviderError::Http(ref e) if e.status == 500));

        let client = SeqClient {
            responses: vec![(200, DOMAINS), (200, RECORDS_ONE), (403, "forbidden")],
            requests: Mutex::new(Vec::new()),
        };
        let error = crate::delete(&client, &provider, &delete_record()).unwrap_err();
        assert!(matches!(error, ProviderError::Http(ref e) if e.status == 403));
    }
}
