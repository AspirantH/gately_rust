//! Name.com Core API：https://docs.name.com/（OpenAPI 路径前缀为 /core/v1）。
//! 使用用户名与 API Token 做 HTTP Basic 认证；记录以整数 ID 标识。

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{
    base64_encode, require_credentials, truncate, Client, Credentials, HttpError, Provider,
    ProviderError, Record, RemoteRecord, Request, ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};

const DEFAULT_ENDPOINT: &str = "https://api.name.com";

pub fn register() -> Result<(), ProviderError> {
    crate::register("namecom", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(NameCom::new(credentials, endpoint)?))
}

pub struct NameCom {
    authorization: String,
    endpoint: String,
}

impl NameCom {
    pub fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Self, ProviderError> {
        require_credentials(credentials, true, true)?;
        let user = credentials.id.trim();
        let token = credentials.secret.trim();
        Ok(Self {
            authorization: format!(
                "Basic {}",
                base64_encode(format!("{user}:{token}").as_bytes())
            ),
            endpoint: endpoint.unwrap_or(DEFAULT_ENDPOINT).to_owned(),
        })
    }

    fn call<T: DeserializeOwned + Default>(
        &self,
        client: &dyn Client,
        method: &str,
        path: &str,
        query: &BTreeMap<String, String>,
        body: Option<&serde_json::Value>,
    ) -> Result<T, ProviderError> {
        let mut url = format!("{}{}", self.endpoint, path);
        if !query.is_empty() {
            url.push('?');
            url.push_str(&query_string(query));
        }
        let mut request = Request::new(method, url)
            .header("Authorization", self.authorization.clone())
            .header("Accept", "application/json");
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(body).unwrap_or_default());
        }
        let response = client.execute(&request)?;
        if !(200..300).contains(&response.status) {
            if let Ok(api_error) = serde_json::from_slice::<NameComError>(&response.body) {
                if !api_error.message.is_empty() {
                    let message = if api_error.details.is_empty() {
                        api_error.message
                    } else {
                        format!("{} ({})", api_error.message, api_error.details)
                    };
                    return Err(ProviderError::Other(format!(
                        "Name.com: HTTP {}: {}",
                        response.status, message
                    )));
                }
            }
            return Err(HttpError {
                status: response.status,
                body: truncate(&String::from_utf8_lossy(&response.body), 4 << 20),
            }
            .into());
        }
        if response.body.is_empty() {
            return Ok(T::default());
        }
        serde_json::from_slice(&response.body).map_err(|error| {
            ProviderError::Other(format!(
                "解析响应失败: {error}: {}",
                truncate(&String::from_utf8_lossy(&response.body), 300)
            ))
        })
    }

    fn records_path(zone: &str) -> String {
        format!("/core/v1/domains/{}/records", path_escape(zone))
    }

    /// 返回域名下的全部记录，按 nextPage 翻页。
    fn list(&self, client: &dyn Client, zone: &str) -> Result<Vec<NameComRecord>, ProviderError> {
        let mut all = Vec::new();
        let mut page = 1i32;
        for _ in 0..200 {
            let query = BTreeMap::from([
                ("page".to_owned(), page.to_string()),
                ("perPage".to_owned(), "1000".to_owned()),
            ]);
            let response: NameComList =
                self.call(client, "GET", &Self::records_path(zone), &query, None)?;
            for record in response.records {
                all.push(record);
            }
            if response.next_page <= page {
                break;
            }
            page = response.next_page;
        }
        Ok(all)
    }

    fn create(
        &self,
        client: &dyn Client,
        zone: &str,
        sub: &str,
        typ: &str,
        value: &str,
        ttl: i32,
    ) -> Result<(), ProviderError> {
        let ttl = if ttl <= 0 { 300 } else { ttl };
        let body = serde_json::to_value(&NameComRecord {
            host: name_com_host(sub),
            r#type: typ.to_owned(),
            answer: value.to_owned(),
            ttl: name_com_ttl(ttl),
            ..NameComRecord::default()
        })
        .unwrap_or_default();
        self.call::<serde_json::Value>(
            client,
            "POST",
            &Self::records_path(zone),
            &BTreeMap::new(),
            Some(&body),
        )?;
        Ok(())
    }

    /// 与 Go `remove` 一致：DELETE /core/v1/domains/{zone}/records/{id}。
    fn remove(&self, client: &dyn Client, zone: &str, id: i32) -> Result<(), ProviderError> {
        self.call::<serde_json::Value>(
            client,
            "DELETE",
            &format!("{}/{}", Self::records_path(zone), id),
            &BTreeMap::new(),
            None,
        )?;
        Ok(())
    }
}

impl Provider for NameCom {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let all = self.list(client, &record.zone)?;
        let matched: Vec<NameComRecord> = all
            .into_iter()
            .filter(|item| {
                item.r#type == record.r#type
                    && name_com_host(&item.host).eq_ignore_ascii_case(&name_com_host(&record.rr()))
            })
            .collect();
        if matched.is_empty() {
            self.create(
                client,
                &record.zone,
                &record.rr(),
                &record.r#type,
                &record.value,
                record.ttl,
            )?;
            return Ok(ACTION_CREATED.to_owned());
        }
        let mut target = matched[0].clone();
        for item in &matched {
            if item.answer.eq_ignore_ascii_case(&record.value) {
                target = item.clone();
                break;
            }
        }
        let mut ttl = name_com_ttl(record.ttl);
        if target.answer.eq_ignore_ascii_case(&record.value) && (ttl == 0 || target.ttl == ttl) {
            return Ok(ACTION_UNCHANGED.to_owned());
        }
        if ttl == 0 {
            ttl = target.ttl;
        }
        let body = serde_json::to_value(&NameComRecord {
            host: name_com_host(&record.rr()),
            r#type: record.r#type.clone(),
            answer: record.value.clone(),
            ttl,
            ..NameComRecord::default()
        })
        .unwrap_or_default();
        self.call::<serde_json::Value>(
            client,
            "PUT",
            &format!("{}/{}", Self::records_path(&record.zone), target.id),
            &BTreeMap::new(),
            Some(&body),
        )?;
        Ok(ACTION_UPDATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let all = self.list(client, &record.zone)?;
        Ok(all
            .into_iter()
            .filter(|item| {
                item.r#type == record.r#type
                    && name_com_host(&item.host).eq_ignore_ascii_case(&name_com_host(&record.rr()))
            })
            .map(|rec| RemoteRecord {
                id: rec.id.to_string(),
                values: vec![rec.answer],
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
        // Go 用 strconv.Atoi(rec.id)；无效 ID 返回错误而不是伪造成功。
        let id = remote
            .id
            .parse::<i32>()
            .map_err(|error| ProviderError::Other(format!("Name.com: 无效记录 ID: {error}")))?;
        self.remove(client, &record.zone, id)
    }
}

/// 提交的 TTL：0 表示不指定，最小 300。
fn name_com_ttl(ttl: i32) -> i32 {
    if ttl > 0 && ttl < 300 {
        300
    } else {
        ttl
    }
}

/// 根域名用空字符串。
fn name_com_host(sub: &str) -> String {
    if sub == "@" {
        String::new()
    } else {
        sub.to_owned()
    }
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

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
struct NameComRecord {
    #[serde(skip_serializing_if = "is_zero")]
    id: i32,
    host: String,
    r#type: String,
    answer: String,
    #[serde(skip_serializing_if = "is_zero")]
    ttl: i32,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NameComList {
    records: Vec<NameComRecord>,
    #[serde(rename = "nextPage")]
    next_page: i32,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct NameComError {
    message: String,
    details: String,
}

fn is_zero(value: &i32) -> bool {
    *value == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeClient {
        list_body: String,
        requests: Mutex<Vec<Request>>,
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            let body = if request.method == "GET" {
                self.list_body.clone()
            } else {
                r#"{}"#.to_owned()
            };
            Ok(Response {
                status: 200,
                body: body.into_bytes(),
            })
        }
    }

    fn provider() -> NameCom {
        NameCom::new(
            &Credentials {
                id: "user".into(),
                secret: "tok".into(),
                ..Credentials::default()
            },
            Some("http://local"),
        )
        .unwrap()
    }

    fn record() -> Record {
        Record {
            zone: "example.com".into(),
            sub: "home".into(),
            r#type: "A".into(),
            value: "203.0.113.2".into(),
            ..Record::default()
        }
    }

    #[test]
    fn create_clamps_ttl_and_uses_basic_auth() {
        let client = FakeClient {
            list_body: r#"{"records":[]}"#.into(),
            ..FakeClient::default()
        };
        assert_eq!(
            provider().upsert(&client, &record()).unwrap(),
            ACTION_CREATED
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].url,
            "http://local/core/v1/domains/example.com/records?page=1&perPage=1000"
        );
        assert_eq!(requests[1].method, "POST");
        let body: serde_json::Value = serde_json::from_slice(&requests[1].body).unwrap();
        assert_eq!(body["host"], "home");
        assert_eq!(body["answer"], "203.0.113.2");
        assert_eq!(body["ttl"], 300);
        assert!(requests[1]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Basic dXNlcjp0b2s="));
    }

    #[test]
    fn root_host_empty_and_unchanged() {
        let client = FakeClient {
            list_body:
                r#"{"records":[{"id":7,"host":"","type":"AAAA","answer":"2001:db8::1","ttl":300}]}"#
                    .into(),
            ..FakeClient::default()
        };
        let record = Record {
            zone: "example.com".into(),
            sub: "@".into(),
            r#type: "AAAA".into(),
            value: "2001:db8::1".into(),
            ttl: 300,
            ..Record::default()
        };
        assert_eq!(
            provider().upsert(&client, &record).unwrap(),
            ACTION_UNCHANGED
        );
    }

    #[test]
    fn pagination_and_api_error() {
        let client = FakeClient {
            list_body: r#"{"records":[{"id":1,"host":"other","type":"A","answer":"10.0.0.1","ttl":300}],"nextPage":2}"#.into(),
            ..FakeClient::default()
        };
        // 第二页仍返回 nextPage=2，循环在 nextPage<=page 时停止。
        let _ = provider().upsert(&client, &record());
        assert!(client.requests.lock().unwrap().len() >= 3);

        struct Fail;
        impl Client for Fail {
            fn execute(&self, _: &Request) -> Result<Response, ProviderError> {
                Ok(Response {
                    status: 401,
                    body: br#"{"message":"Unauthorized","details":"Invalid Credentials"}"#.to_vec(),
                })
            }
        }
        let error = provider().upsert(&Fail, &record()).unwrap_err();
        assert!(error.to_string().contains("Invalid Credentials"));
        assert!(error.to_string().contains("HTTP 401"));
    }

    /// 按请求顺序返回预设响应的本地 fake，覆盖列表/删除的多步交互。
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
            let (status, body) = self.responses.get(index).copied().unwrap_or((200, "{}"));
            Ok(Response {
                status,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    const LIST_ONE: &str =
        r#"{"records":[{"id":7,"host":"home","type":"A","answer":"203.0.113.2","ttl":300}]}"#;
    const LIST_OTHER: &str =
        r#"{"records":[{"id":7,"host":"home","type":"A","answer":"203.0.113.9","ttl":300}]}"#;
    const LIST_EMPTY: &str = r#"{"records":[]}"#;

    #[test]
    fn delete_uses_exact_record_id() {
        let client = SeqClient {
            responses: vec![(200, LIST_ONE), (200, "{}")],
            requests: Mutex::new(Vec::new()),
        };
        let provider = provider();
        assert_eq!(crate::delete(&client, &provider, &record()).unwrap(), 1);
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[1].method, "DELETE");
        assert_eq!(
            requests[1].url,
            "http://local/core/v1/domains/example.com/records/7"
        );
        assert!(requests[1]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Basic dXNlcjp0b2s="));
    }

    #[test]
    fn delete_without_remote_records_returns_zero() {
        let client = SeqClient {
            responses: vec![(200, LIST_EMPTY)],
            requests: Mutex::new(Vec::new()),
        };
        let provider = provider();
        assert_eq!(crate::delete(&client, &provider, &record()).unwrap(), 0);
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].method, "GET");
    }

    #[test]
    fn delete_refuses_unknown_or_ambiguous_values() {
        let provider = provider();
        let found_client = SeqClient {
            responses: vec![(200, LIST_OTHER)],
            requests: Mutex::new(Vec::new()),
        };
        let found = provider.find_records(&found_client, &record()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "7");
        assert_eq!(found[0].values, vec!["203.0.113.9"]);
        assert_eq!(found[0].ttl, 300);

        let client = SeqClient {
            responses: vec![(200, LIST_OTHER)],
            requests: Mutex::new(Vec::new()),
        };
        assert!(crate::delete(&client, &provider, &record()).is_err());
        assert_eq!(client.requests.lock().unwrap().len(), 1);
        assert!(client
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.method == "GET"));

        let unknown = Record {
            value: String::new(),
            ..record()
        };
        let client = SeqClient {
            responses: vec![(200, LIST_ONE)],
            requests: Mutex::new(Vec::new()),
        };
        assert!(crate::delete(&client, &provider, &unknown).is_err());
        assert!(client
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.method == "GET"));

        let invalid = RemoteRecord {
            id: "not-an-int".into(),
            values: vec!["203.0.113.2".into()],
            ..RemoteRecord::default()
        };
        let client = SeqClient {
            responses: Vec::new(),
            requests: Mutex::new(Vec::new()),
        };
        assert!(provider
            .remove_record(&client, &record(), &invalid)
            .is_err());
        assert!(client.requests.lock().unwrap().is_empty());
    }

    #[test]
    fn delete_propagates_http_errors() {
        let provider = provider();
        let client = SeqClient {
            responses: vec![(
                401,
                r#"{"message":"Unauthorized","details":"Invalid Credentials"}"#,
            )],
            requests: Mutex::new(Vec::new()),
        };
        let error = crate::delete(&client, &provider, &record()).unwrap_err();
        assert!(error.to_string().contains("HTTP 401"));
        assert!(error.to_string().contains("Invalid Credentials"));

        let client = SeqClient {
            responses: vec![(200, LIST_ONE), (500, "busy")],
            requests: Mutex::new(Vec::new()),
        };
        let error = crate::delete(&client, &provider, &record()).unwrap_err();
        assert!(matches!(error, ProviderError::Http(ref e) if e.status == 500));
    }
}
