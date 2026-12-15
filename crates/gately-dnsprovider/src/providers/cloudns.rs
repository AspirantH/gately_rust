//! ClouDNS：表单接口，失败时仍返回 HTTP 200，通过 `status=Failed` 表示业务错误。

use crate::{
    ensure_success, require_credentials, same_value, ACTION_CREATED, ACTION_UNCHANGED,
    ACTION_UPDATED,
};
use crate::{Client, Credentials, Provider, ProviderError, Record, RemoteRecord, Request};
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;

struct CloudNs {
    auth_type: String,
    id: String,
    password: String,
    endpoint: String,
}

#[derive(Debug, Deserialize)]
struct CloudNsRecord {
    #[serde(default)]
    id: String,
    #[serde(default)]
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    record: String,
    #[serde(default)]
    ttl: String,
}

const TTL_VALUES: [i32; 13] = [
    60, 300, 900, 1800, 3600, 21600, 43200, 86400, 172800, 259200, 604800, 1209600, 2592000,
];

fn ttl(ttl: i32) -> i32 {
    if ttl <= 0 {
        return 3600;
    }
    for value in TTL_VALUES {
        if ttl <= value {
            return value;
        }
    }
    TTL_VALUES[TTL_VALUES.len() - 1]
}

fn host(sub: &str) -> String {
    if sub.is_empty() {
        "@".to_owned()
    } else {
        sub.to_owned()
    }
}

fn host_equal(got: &str, want: &str) -> bool {
    let got = if got.is_empty() { "@" } else { got };
    got == want
}

fn form_encode(pairs: &[(&str, String)]) -> String {
    let mut sorted: Vec<(&str, &str)> = pairs
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(b.1)));
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in sorted {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

impl CloudNs {
    fn call(
        &self,
        client: &dyn Client,
        action: &str,
        params: &[(&str, String)],
    ) -> Result<Vec<u8>, ProviderError> {
        let mut pairs = params.to_vec();
        pairs.push((self.auth_type.as_str(), self.id.clone()));
        pairs.push(("auth-password", self.password.clone()));
        let request = Request::new("POST", format!("{}{}", self.endpoint, action))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form_encode(&pairs));
        let response = client.execute(&request)?;
        ensure_success(&response)?;
        let body = response.body;
        let trimmed = String::from_utf8_lossy(&body).trim().as_bytes().to_vec();
        if trimmed.first() == Some(&b'{') {
            if let Ok(parsed) = serde_json::from_slice::<Value>(&trimmed) {
                if parsed.get("status").and_then(Value::as_str) == Some("Failed") {
                    let description = parsed
                        .get("statusDescription")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    return Err(ProviderError::Other(format!(
                        "ClouDNS {action}: {description}"
                    )));
                }
            }
        }
        Ok(trimmed)
    }

    fn list(
        &self,
        client: &dyn Client,
        zone: &str,
        host_name: &str,
        kind: &str,
    ) -> Result<Vec<CloudNsRecord>, ProviderError> {
        let params = vec![
            ("domain-name", zone.to_owned()),
            ("type", kind.to_owned()),
            ("host", host_name.to_owned()),
        ];
        let body = self.call(client, "records.json", &params)?;
        if body.is_empty() || body[0] != b'{' {
            return Ok(Vec::new());
        }
        let map: HashMap<String, Value> = serde_json::from_slice(&body)
            .map_err(|error| ProviderError::Other(format!("ClouDNS: 解析记录列表失败: {error}")))?;
        let mut out = Vec::new();
        for (key, value) in map {
            let mut record: CloudNsRecord = match serde_json::from_value(value) {
                Ok(record) => record,
                Err(_) => continue,
            };
            if record.id.is_empty() {
                record.id = key;
            }
            if record.kind == kind && host_equal(&record.host, host_name) {
                out.push(record);
            }
        }
        Ok(out)
    }

    fn add(
        &self,
        client: &dyn Client,
        zone: &str,
        host_name: &str,
        kind: &str,
        value: &str,
        record_ttl: i32,
    ) -> Result<(), ProviderError> {
        let params = vec![
            ("domain-name", zone.to_owned()),
            ("record-type", kind.to_owned()),
            ("type", kind.to_owned()),
            ("host", host_name.to_owned()),
            ("record", value.to_owned()),
            ("ttl", ttl(record_ttl).to_string()),
        ];
        self.call(client, "add-record.json", &params)?;
        Ok(())
    }

    fn modify(
        &self,
        client: &dyn Client,
        zone: &str,
        id: &str,
        host_name: &str,
        value: &str,
        record_ttl: i32,
    ) -> Result<(), ProviderError> {
        let params = vec![
            ("domain-name", zone.to_owned()),
            ("record-id", id.to_owned()),
            ("host", host_name.to_owned()),
            ("record", value.to_owned()),
            ("ttl", ttl(record_ttl).to_string()),
        ];
        self.call(client, "mod-record.json", &params)?;
        Ok(())
    }

    fn remove(&self, client: &dyn Client, zone: &str, id: &str) -> Result<(), ProviderError> {
        let params = vec![
            ("domain-name", zone.to_owned()),
            ("record-id", id.to_owned()),
        ];
        self.call(client, "delete-record.json", &params)?;
        Ok(())
    }
}

impl Provider for CloudNs {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let host_name = host(&record.rr());
        let records = self.list(client, &record.zone, &host_name, &record.r#type)?;
        if records.is_empty() {
            self.add(
                client,
                &record.zone,
                &host_name,
                &record.r#type,
                &record.value,
                record.ttl,
            )?;
            return Ok(ACTION_CREATED.to_owned());
        }
        let current = &records[0];
        let ttl_same = record.ttl <= 0 || current.ttl == ttl(record.ttl).to_string();
        if same_value(&record.r#type, &current.record, &record.value) && ttl_same {
            return Ok(ACTION_UNCHANGED.to_owned());
        }
        self.modify(
            client,
            &record.zone,
            &current.id,
            &host_name,
            &record.value,
            record.ttl,
        )?;
        Ok(ACTION_UPDATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let records = self.list(client, &record.zone, &host(&record.rr()), &record.r#type)?;
        Ok(records
            .into_iter()
            .map(|item| RemoteRecord {
                id: item.id,
                values: vec![item.record],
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

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, true, true)?;
    let auth_type = credentials
        .extra
        .get("authType")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .unwrap_or("auth-id");
    if !matches!(auth_type, "auth-id" | "sub-auth-id" | "sub-auth-user") {
        return Err(ProviderError::Other(
            "ClouDNS 认证类型只能是 auth-id、sub-auth-id 或 sub-auth-user".to_owned(),
        ));
    }
    Ok(Box::new(CloudNs {
        auth_type: auth_type.to_owned(),
        id: credentials.id.trim().to_owned(),
        password: credentials.secret.clone(),
        endpoint: endpoint
            .unwrap_or("https://api.cloudns.net/dns/")
            .to_owned(),
    }))
}

pub fn register() -> Result<(), ProviderError> {
    crate::register("cloudns", true, constructor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeClient {
        requests: Mutex<Vec<Request>>,
        bodies: Mutex<Vec<&'static str>>,
    }

    impl FakeClient {
        fn new(bodies: Vec<&'static str>) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                bodies: Mutex::new(bodies),
            }
        }

        fn actions(&self) -> Vec<String> {
            self.requests
                .lock()
                .unwrap()
                .iter()
                .map(|request| request.url.rsplit('/').next().unwrap_or("").to_owned())
                .collect()
        }

        fn body(&self, index: usize) -> String {
            String::from_utf8(self.requests.lock().unwrap()[index].body.clone()).unwrap()
        }
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            let body = if self.bodies.lock().unwrap().is_empty() {
                r#"{"status":"Success"}"#
            } else {
                self.bodies.lock().unwrap().remove(0)
            };
            Ok(Response {
                status: 200,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    fn provider() -> CloudNs {
        CloudNs {
            auth_type: "auth-id".to_owned(),
            id: "id".to_owned(),
            password: "pw".to_owned(),
            endpoint: String::new(),
        }
    }

    #[test]
    fn ttl_rounds_up() {
        assert_eq!(ttl(0), 3600);
        assert_eq!(ttl(61), 300);
        assert_eq!(ttl(9999999), 2592000);
    }

    #[test]
    fn create_sends_both_type_params() {
        let client = FakeClient::new(vec![r#"[]"#, r#"{"status":"Success"}"#]);
        let provider = provider();
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "1.1.1.1".to_owned(),
            ttl: 0,
            ..Record::default()
        };
        assert_eq!(provider.upsert(&client, &record).unwrap(), ACTION_CREATED);
        assert_eq!(client.actions(), vec!["records.json", "add-record.json"]);
        let body = client.body(1);
        assert!(body.contains("record-type=A"));
        assert!(body.contains("type=A"));
        assert!(body.contains("ttl=3600"));
        assert!(body.contains("auth-id=id"));
    }

    #[test]
    fn failed_status_becomes_error() {
        let client = FakeClient::new(vec![
            r#"{"status":"Failed","statusDescription":"bad request"}"#,
        ]);
        let provider = provider();
        let record = Record {
            zone: "example.com".to_owned(),
            r#type: "A".to_owned(),
            ..Record::default()
        };
        assert!(provider.upsert(&client, &record).is_err());
    }

    #[test]
    fn find_and_remove_record() {
        let client = FakeClient::new(vec![
            r#"{"42":{"id":"42","type":"A","host":"www","record":"1.1.1.1","ttl":"3600"}}"#,
            r#"{"status":"Success"}"#,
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
        assert_eq!(found[0].id, "42");
        // 与 Go `unquote` 一致：去掉 TXT 值两侧的引号。
        assert_eq!(found[0].values[0].trim_matches('"'), "1.1.1.1");
        assert!(provider.remove_record(&client, &record, &found[0]).is_ok());
        assert_eq!(client.actions(), vec!["records.json", "delete-record.json"]);
    }
}
