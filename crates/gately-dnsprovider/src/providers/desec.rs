//! deSEC：以记录集（RRset）管理，同 subname 同类型的全部值在一个记录集里。

use crate::{
    require_credentials, same_value, truncate, ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};
use crate::{
    Client, Credentials, HttpError, Provider, ProviderError, Record, RemoteRecord, Request,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const MIN_TTL: i32 = 3600;
const MAX_TTL: i32 = 86400;

struct Desec {
    token: String,
    endpoint: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
struct DesecRRSet {
    #[serde(default)]
    subname: String,
    #[serde(default)]
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    records: Vec<String>,
    #[serde(default)]
    ttl: i32,
}

/// 把 TTL 限制在 [floor, 86400] 内。
fn ttl(value: i32, floor: i32) -> i32 {
    if value < floor {
        floor
    } else if value > MAX_TTL {
        MAX_TTL
    } else {
        value
    }
}

fn sub(sub: &str) -> String {
    if sub == "@" {
        String::new()
    } else {
        sub.to_owned()
    }
}

/// 去掉 TXT 值两侧的引号（与 Go `unquote` 一致）。
fn unquote(value: &str) -> String {
    value.trim_matches('"').to_owned()
}

fn value_for(kind: &str, value: &str) -> String {
    if kind == "TXT" {
        format!("\"{}\"", unquote(value))
    } else {
        value.to_owned()
    }
}

/// 路径中的 subname 为空时写作 `@`。
fn path_escape(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

impl Desec {
    fn request(
        &self,
        client: &dyn Client,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<crate::Response, ProviderError> {
        let mut request =
            Request::new(method, url).header("Authorization", format!("Token {}", self.token));
        if let Some(body) = body {
            request = request.json(body);
        } else {
            request = request.header("Content-Type", "application/json");
        }
        client.execute(&request)
    }

    /// 调用接口并解析 JSON；非 2xx 保留 HTTP 状态以支持重试判断。
    fn call(
        &self,
        client: &dyn Client,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<Value, ProviderError> {
        let response = self.request(client, method, url, body)?;
        if !(200..300).contains(&response.status) {
            return Err(HttpError {
                status: response.status,
                body: truncate(&String::from_utf8_lossy(&response.body), 4 << 20),
            }
            .into());
        }
        if response.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&response.body).map_err(|error| {
            ProviderError::Other(format!(
                "deSEC: 解析响应失败: {error}: {}",
                truncate(&String::from_utf8_lossy(&response.body), 300)
            ))
        })
    }

    fn rrset_url(&self, zone: &str, name: &str, kind: &str) -> String {
        let name = if name.is_empty() { "@" } else { name };
        format!(
            "{}/domains/{}/rrsets/{}/{}/",
            self.endpoint,
            path_escape(zone),
            path_escape(name),
            path_escape(kind)
        )
    }

    fn get_rrset(
        &self,
        client: &dyn Client,
        zone: &str,
        name: &str,
        kind: &str,
    ) -> Result<Option<DesecRRSet>, ProviderError> {
        let url = self.rrset_url(zone, name, kind);
        let response = self.request(client, "GET", &url, None)?;
        if response.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&response.status) {
            return Err(HttpError {
                status: response.status,
                body: truncate(&String::from_utf8_lossy(&response.body), 4 << 20),
            }
            .into());
        }
        if response.body.is_empty() {
            return Ok(Some(DesecRRSet::default()));
        }
        let rrset: DesecRRSet = serde_json::from_slice(&response.body).map_err(|error| {
            ProviderError::Other(format!(
                "deSEC: 解析响应失败: {error}: {}",
                truncate(&String::from_utf8_lossy(&response.body), 300)
            ))
        })?;
        Ok(Some(rrset))
    }

    /// 读取域名 minimum_ttl；失败时使用保守下限。
    fn min_ttl(&self, client: &dyn Client, zone: &str) -> i32 {
        let url = format!("{}/domains/{}/", self.endpoint, path_escape(zone));
        match self.call(client, "GET", &url, None) {
            Ok(domain) => {
                let minimum = domain
                    .get("minimum_ttl")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                if minimum > 0 {
                    minimum as i32
                } else {
                    MIN_TTL
                }
            }
            Err(_) => MIN_TTL,
        }
    }

    fn create(
        &self,
        client: &dyn Client,
        zone: &str,
        rrset: &DesecRRSet,
    ) -> Result<(), ProviderError> {
        let url = format!("{}/domains/{}/rrsets/", self.endpoint, path_escape(zone));
        let body = json!(rrset);
        self.call(client, "POST", &url, Some(&body))?;
        Ok(())
    }

    fn replace(
        &self,
        client: &dyn Client,
        zone: &str,
        rrset: &DesecRRSet,
    ) -> Result<(), ProviderError> {
        let url = self.rrset_url(zone, &rrset.subname, &rrset.kind);
        let body = json!(rrset);
        self.call(client, "PUT", &url, Some(&body))?;
        Ok(())
    }
}

impl Provider for Desec {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let name = sub(&record.rr());
        let current = self.get_rrset(client, &record.zone, &name, &record.r#type)?;
        let desired = if record.ttl > 0 {
            let floor = if record.ttl < MIN_TTL {
                self.min_ttl(client, &record.zone)
            } else {
                MIN_TTL
            };
            ttl(record.ttl, floor)
        } else if let Some(current) = &current {
            if current.ttl > 0 {
                current.ttl
            } else {
                MIN_TTL
            }
        } else {
            MIN_TTL
        };
        let want = DesecRRSet {
            subname: name.clone(),
            kind: record.r#type.clone(),
            records: vec![value_for(&record.r#type, &record.value)],
            ttl: desired,
        };
        match current {
            None => {
                self.create(client, &record.zone, &want)?;
                Ok(ACTION_CREATED.to_owned())
            }
            Some(current) => {
                if current.records.len() == 1
                    && same_value(&record.r#type, &current.records[0], &record.value)
                    && (record.ttl <= 0 || current.ttl == desired)
                {
                    return Ok(ACTION_UNCHANGED.to_owned());
                }
                self.replace(client, &record.zone, &want)?;
                Ok(ACTION_UPDATED.to_owned())
            }
        }
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let current = self.get_rrset(client, &record.zone, &sub(&record.rr()), &record.r#type)?;
        match current {
            None => Ok(Vec::new()),
            Some(rrset) => Ok(vec![RemoteRecord {
                values: rrset.records,
                ttl: rrset.ttl,
                ..RemoteRecord::default()
            }]),
        }
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        record: &Record,
        _remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        let url = self.rrset_url(&record.zone, &sub(&record.rr()), &record.r#type);
        self.call(client, "DELETE", &url, None)?;
        Ok(())
    }
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, false, true)?;
    Ok(Box::new(Desec {
        token: credentials.secret.trim().to_owned(),
        endpoint: endpoint.unwrap_or("https://desec.io/api/v1").to_owned(),
    }))
}

pub fn register() -> Result<(), ProviderError> {
    crate::register("desec", true, constructor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeClient {
        requests: Mutex<Vec<Request>>,
        responses: Mutex<Vec<(u16, &'static str)>>,
    }

    impl FakeClient {
        fn new(responses: Vec<(u16, &'static str)>) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                responses: Mutex::new(responses),
            }
        }
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<crate::Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            let (status, body) = if self.responses.lock().unwrap().is_empty() {
                (200, "{}")
            } else {
                self.responses.lock().unwrap().remove(0)
            };
            Ok(crate::Response {
                status,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    fn provider() -> Desec {
        Desec {
            token: "tok".to_owned(),
            endpoint: "https://desec.io/api/v1".to_owned(),
        }
    }

    #[test]
    fn ttl_is_clamped() {
        assert_eq!(ttl(10, 3600), 3600);
        assert_eq!(ttl(7200, 3600), 7200);
        assert_eq!(ttl(100000, 3600), 86400);
    }

    #[test]
    fn txt_value_is_quoted() {
        assert_eq!(value_for("TXT", "token"), "\"token\"");
        assert_eq!(value_for("A", "1.1.1.1"), "1.1.1.1");
        assert_eq!(unquote("\"token\""), "token");
    }

    #[test]
    fn create_when_rrset_missing() {
        let client = FakeClient::new(vec![
            (404, "{}"),
            (200, r#"{"minimum_ttl":120}"#),
            (200, "{}"),
        ]);
        let provider = provider();
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "1.1.1.1".to_owned(),
            ttl: 60,
            ..Record::default()
        };
        assert_eq!(provider.upsert(&client, &record).unwrap(), ACTION_CREATED);
        let requests = client.requests.lock().unwrap();
        assert!(requests[0].url.ends_with("/rrsets/www/A/"));
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[1].method, "GET");
        assert!(requests[1].url.ends_with("/domains/example.com/"));
        let posted: Value = serde_json::from_slice(&requests[2].body).unwrap();
        assert_eq!(posted["ttl"], 120);
        assert_eq!(posted["records"][0], "1.1.1.1");
    }

    #[test]
    fn find_and_remove_record() {
        let client = FakeClient::new(vec![
            (
                200,
                r#"{"subname":"www","type":"A","records":["1.1.1.1"],"ttl":3600}"#,
            ),
            (200, "{}"),
        ]);
        let provider = provider();
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "1.1.1.1".to_owned(),
            ..Record::default()
        };
        let found = provider.find_records(&client, &record).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].ttl, 3600);
        assert!(provider.remove_record(&client, &record, &found[0]).is_ok());
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests[1].method, "DELETE");
        assert!(requests[1].url.ends_with("/rrsets/www/A/"));
    }
}
