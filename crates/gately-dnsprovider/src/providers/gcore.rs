//! Gcore DNS：以记录集（rrset）管理，同名同类型的全部值在一个记录集里。
//! 文档：https://api.gcore.com/docs/dns

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    require_credentials, truncate, Client, Credentials, HttpError, Provider, ProviderError, Record,
    RemoteRecord, Request, Response, ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};

const DEFAULT_ENDPOINT: &str = "https://api.gcore.com/dns/v2";

pub fn register() -> Result<(), ProviderError> {
    crate::register("gcore", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(Gcore::new(credentials, endpoint)?))
}

pub struct Gcore {
    token: String,
    endpoint: String,
}

impl Gcore {
    pub fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Self, ProviderError> {
        require_credentials(credentials, false, true)?;
        Ok(Self {
            token: credentials.secret.trim().to_owned(),
            endpoint: endpoint.unwrap_or(DEFAULT_ENDPOINT).to_owned(),
        })
    }

    /// 与 Go `doJSON` 一致：非 2xx 返回 HttpError，空正文返回零值。
    fn call<T: DeserializeOwned + Default>(
        &self,
        client: &dyn Client,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, ProviderError> {
        let mut request = Request::new(method, format!("{}{}", self.endpoint, path))
            .header("Authorization", format!("APIKey {}", self.token))
            .header("Content-Type", "application/json");
        if let Some(body) = body {
            request = request.body(serde_json::to_vec(body).unwrap_or_default());
        }
        let response = client.execute(&request)?;
        decode(&response)
    }

    fn rrset_path(zone: &str, fqdn: &str, typ: &str) -> String {
        format!(
            "/zones/{}/{}/{}",
            path_escape(zone),
            path_escape(fqdn),
            path_escape(typ)
        )
    }

    fn get_rrset(
        &self,
        client: &dyn Client,
        zone: &str,
        fqdn: &str,
        typ: &str,
    ) -> Result<Option<GcoreRRSet>, ProviderError> {
        match self.call::<GcoreRRSet>(client, "GET", &Self::rrset_path(zone, fqdn, typ), None) {
            Ok(set) => Ok(Some(set)),
            Err(ProviderError::Http(ref error)) if error.status == 404 => Ok(None),
            Err(error) => Err(error),
        }
    }
}

impl Provider for Gcore {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let fqdn = record.fqdn();
        let current = self.get_rrset(client, &record.zone, &fqdn, &record.r#type)?;
        let ttl = if record.ttl > 0 { record.ttl } else { 120 };
        let want = GcoreRRSet {
            ttl,
            records: vec![GcoreRR {
                content: vec![Value::String(record.value.clone())],
                enabled: true,
            }],
        };
        let path = Self::rrset_path(&record.zone, &fqdn, &record.r#type);
        match current {
            None => {
                let body = serde_json::to_value(&want).unwrap_or_default();
                self.call::<Value>(client, "POST", &path, Some(&body))?;
                Ok(ACTION_CREATED.to_owned())
            }
            Some(existing) => {
                if existing.records.len() == 1
                    && existing.records[0].first() == record.value
                    && (record.ttl <= 0 || existing.ttl == ttl)
                {
                    return Ok(ACTION_UNCHANGED.to_owned());
                }
                let body = serde_json::to_value(&want).unwrap_or_default();
                self.call::<Value>(client, "PUT", &path, Some(&body))?;
                Ok(ACTION_UPDATED.to_owned())
            }
        }
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        // 与 Go 一致：404（记录集不存在）视为无记录，其余错误原样返回。
        let Some(current) = self.get_rrset(client, &record.zone, &record.fqdn(), &record.r#type)?
        else {
            return Ok(Vec::new());
        };
        let remote = RemoteRecord {
            ttl: current.ttl,
            values: current.records.iter().map(GcoreRR::first).collect(),
            ..RemoteRecord::default()
        };
        Ok(vec![remote])
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        record: &Record,
        _remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        // Gcore 以记录集为粒度删除，忽略 remote，直接删掉同名同类型的整个 rrset。
        self.call::<Value>(
            client,
            "DELETE",
            &Self::rrset_path(&record.zone, &record.fqdn(), &record.r#type),
            None,
        )?;
        Ok(())
    }
}

fn decode<T: DeserializeOwned + Default>(response: &Response) -> Result<T, ProviderError> {
    if !(200..300).contains(&response.status) {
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

/// 与 Go `url.PathEscape` 对路径段的处理一致：保留 unreserved 与部分 reserved 字符。
fn path_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match *byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'~'
            | b'$'
            | b'&'
            | b'+'
            | b':'
            | b'='
            | b'@'
            | b'!'
            | b'\''
            | b'('
            | b')'
            | b'*' => out.push(*byte as char),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
struct GcoreRR {
    content: Vec<Value>,
    enabled: bool,
}

impl GcoreRR {
    fn first(&self) -> String {
        match self.content.first() {
            Some(Value::String(value)) => value.clone(),
            Some(other) => other.to_string(),
            None => String::new(),
        }
    }
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct GcoreRRSet {
    ttl: i32,
    #[serde(rename = "resource_records")]
    records: Vec<GcoreRR>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeClient {
        status: u16,
        body: String,
        requests: Mutex<Vec<Request>>,
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            Ok(Response {
                status: self.status,
                body: self.body.clone().into_bytes(),
            })
        }
    }

    fn provider() -> Gcore {
        Gcore::new(
            &Credentials {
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
            ttl: 0,
            ..Record::default()
        }
    }

    #[test]
    fn create_uses_default_ttl_and_post_path() {
        // GET 记录集不存在返回 404，随后的 POST 必须成功；原 fake 对所有请求都回 404。
        let client = SeqClient {
            responses: vec![(404, r#"{"error":"rrset not found"}"#), (200, "")],
            requests: Mutex::new(Vec::new()),
        };
        assert_eq!(
            provider().upsert(&client, &record()).unwrap(),
            ACTION_CREATED
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(
            requests[0].url,
            "http://local/zones/example.com/home.example.com/A"
        );
        assert_eq!(requests[1].method, "POST");
        let body: Value = serde_json::from_slice(&requests[1].body).unwrap();
        assert_eq!(body["ttl"], 120);
        assert_eq!(body["resource_records"][0]["content"][0], "203.0.113.2");
        assert_eq!(body["resource_records"][0]["enabled"], true);
        assert!(requests[0]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "APIKey tok"));
    }

    #[test]
    fn unchanged_and_update_match_go() {
        let client = FakeClient {
            status: 200,
            body: r#"{"ttl":120,"resource_records":[{"content":["203.0.113.2"],"enabled":true}]}"#
                .into(),
            ..FakeClient::default()
        };
        assert_eq!(
            provider().upsert(&client, &record()).unwrap(),
            ACTION_UNCHANGED
        );
        assert_eq!(client.requests.lock().unwrap().len(), 1);

        let client = FakeClient {
            status: 200,
            body: r#"{"ttl":300,"resource_records":[{"content":["203.0.113.9"],"enabled":true}]}"#
                .into(),
            ..FakeClient::default()
        };
        assert_eq!(
            provider().upsert(&client, &record()).unwrap(),
            ACTION_UPDATED
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests[1].method, "PUT");
    }

    #[test]
    fn http_status_is_preserved() {
        let client = FakeClient {
            status: 401,
            body: r#"{"error":"unauthorized"}"#.into(),
            ..FakeClient::default()
        };
        let error = provider().upsert(&client, &record()).unwrap_err();
        assert!(matches!(error, ProviderError::Http(ref e) if e.status == 401));
    }

    /// 按请求顺序返回预设响应的本地 fake，覆盖 find/remove 的多步交互。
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
            let (status, body) = self.responses.get(index).copied().unwrap_or((200, ""));
            Ok(Response {
                status,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    const RRSET_ONE: &str =
        r#"{"ttl":120,"resource_records":[{"content":["203.0.113.2"],"enabled":true}]}"#;
    const RRSET_OTHER: &str =
        r#"{"ttl":120,"resource_records":[{"content":["203.0.113.9"],"enabled":true}]}"#;
    const RRSET_MULTI: &str = r#"{"ttl":120,"resource_records":[{"content":["203.0.113.2"],"enabled":true},{"content":["203.0.113.3"],"enabled":true}]}"#;

    #[test]
    fn delete_removes_matching_rrset() {
        let client = SeqClient {
            responses: vec![(200, RRSET_ONE), (200, "")],
            requests: Mutex::new(Vec::new()),
        };
        let provider = provider();
        assert_eq!(crate::delete(&client, &provider, &record()).unwrap(), 1);
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].method, "GET");
        assert_eq!(
            requests[0].url,
            "http://local/zones/example.com/home.example.com/A"
        );
        assert_eq!(requests[1].method, "DELETE");
        assert_eq!(requests[1].url, requests[0].url);
        assert!(requests[1].body.is_empty());
        assert!(requests[1]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "APIKey tok"));
    }

    #[test]
    fn delete_without_remote_records_returns_zero() {
        let client = SeqClient {
            responses: vec![(404, r#"{"error":"not found"}"#)],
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
        let found_client = SeqClient {
            responses: vec![(200, RRSET_OTHER)],
            requests: Mutex::new(Vec::new()),
        };
        let provider = provider();
        let found = provider.find_records(&found_client, &record()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].values, vec!["203.0.113.9"]);
        assert_eq!(found[0].ttl, 120);

        let client = SeqClient {
            responses: vec![(200, RRSET_OTHER)],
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
            responses: vec![(200, RRSET_ONE)],
            requests: Mutex::new(Vec::new()),
        };
        assert!(crate::delete(&client, &provider, &unknown).is_err());
        assert!(client
            .requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.method == "GET"));

        let client = SeqClient {
            responses: vec![(200, RRSET_MULTI)],
            requests: Mutex::new(Vec::new()),
        };
        assert!(crate::delete(&client, &provider, &record()).is_err());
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
        let error = crate::delete(&client, &provider, &record()).unwrap_err();
        assert!(matches!(error, ProviderError::Http(ref e) if e.status == 500));

        let client = SeqClient {
            responses: vec![(200, RRSET_ONE), (403, "forbidden")],
            requests: Mutex::new(Vec::new()),
        };
        let error = crate::delete(&client, &provider, &record()).unwrap_err();
        assert!(matches!(error, ProviderError::Http(ref e) if e.status == 403));
    }
}
