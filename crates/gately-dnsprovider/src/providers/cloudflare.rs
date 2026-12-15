//! Cloudflare API v4。Secret 为 API Token；ID 含 `@` 时按 Global API Key 认证。

use crate::{truncate, ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED};
use crate::{
    Client, Credentials, HttpError, Provider, ProviderError, Record, RemoteRecord, Request,
};
use serde::Deserialize;
use serde_json::{json, Value};

struct Cloudflare {
    creds: Credentials,
    endpoint: String,
}

#[derive(Debug, Deserialize)]
struct CfZone {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
}

/// Cloudflare 记录响应结构；`type`/`name` 对应 Go 返回字段，保留以完整描述响应，当前逻辑不读取。
#[allow(dead_code)]
#[derive(Debug, Deserialize)]
struct CfRecord {
    #[serde(default)]
    id: String,
    #[serde(default)]
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    ttl: i32,
    #[serde(default)]
    proxied: bool,
    #[serde(default)]
    comment: String,
}

/// 与 Go `url.QueryEscape` 一致：空格编码为 `+`。
fn query_escape(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes())
        .map(|part| if part == "%20" { "+" } else { part })
        .collect()
}

impl Cloudflare {
    /// 判断使用 Global API Key 还是 Bearer Token。
    fn global_key(&self) -> bool {
        self.creds.id.contains('@')
    }

    /// 解析额外字段“代理状态”。managed=true 表示需要同步已有记录。
    fn proxied_setting(&self) -> (bool, bool) {
        match self
            .creds
            .extra
            .get("proxied")
            .map(|value| value.trim().to_ascii_lowercase())
            .unwrap_or_default()
            .as_str()
        {
            "true" => (true, true),
            "false" => (true, false),
            _ => (false, false),
        }
    }

    /// 调用一次 API，返回响应 envelope 的 `result` 字段。
    /// 非 2xx 且带 Cloudflare 错误信息时保留 HTTP 状态以支持重试判断。
    fn call(
        &self,
        client: &dyn Client,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, ProviderError> {
        let mut request = Request::new(method, format!("{}{}", self.endpoint, path));
        if self.global_key() {
            request = request
                .header("X-Auth-Email", &self.creds.id)
                .header("X-Auth-Key", &self.creds.secret);
        } else {
            request = request.header("Authorization", format!("Bearer {}", self.creds.secret));
        }
        if let Some(body) = body {
            request = request.json(body);
        } else {
            request = request.header("Content-Type", "application/json");
        }
        let response = client.execute(&request)?;
        let raw = String::from_utf8_lossy(&response.body);
        let envelope: Value = if response.body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&response.body).unwrap_or(Value::Null)
        };
        let success = envelope
            .get("success")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let messages: Vec<String> = envelope
            .get("errors")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|item| {
                        let code = item.get("code").and_then(Value::as_i64).unwrap_or(0);
                        let message = item.get("message").and_then(Value::as_str).unwrap_or("");
                        format!("{code} {message}")
                    })
                    .collect()
            })
            .unwrap_or_default();
        let joined = messages.join("; ");
        if !(200..300).contains(&response.status) {
            let body = if joined.is_empty() {
                truncate(&raw, 4 << 20)
            } else {
                format!("Cloudflare: {joined}")
            };
            return Err(HttpError {
                status: response.status,
                body,
            }
            .into());
        }
        if !success {
            return Err(ProviderError::Other(format!("Cloudflare: {joined}")));
        }
        Ok(envelope.get("result").cloned().unwrap_or(Value::Null))
    }

    fn zone_id(&self, client: &dyn Client, zone: &str) -> Result<String, ProviderError> {
        let result = self.call(
            client,
            "GET",
            &format!("/zones?name={}", query_escape(zone)),
            None,
        )?;
        let zones: Vec<CfZone> = serde_json::from_value(result).unwrap_or_default();
        for item in zones {
            if item.name.eq_ignore_ascii_case(zone) {
                return Ok(item.id);
            }
        }
        Err(ProviderError::Other(format!(
            "Cloudflare 账号下未找到域名 {zone}"
        )))
    }

    fn records(
        &self,
        client: &dyn Client,
        zid: &str,
        record: &Record,
    ) -> Result<Vec<CfRecord>, ProviderError> {
        let path = format!(
            "/zones/{zid}/dns_records?type={}&name={}",
            query_escape(&record.r#type),
            query_escape(&record.fqdn())
        );
        let result = self.call(client, "GET", &path, None)?;
        Ok(serde_json::from_value(result).unwrap_or_default())
    }
}

impl Provider for Cloudflare {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let zid = self.zone_id(client, &record.zone)?;
        let mut records = self.records(client, &zid, record)?;
        if !records.is_empty() {
            // 多条同名记录只保留一条改成目标值，优先已是目标值的那条，其余删除。
            let mut keep = 0;
            for (index, item) in records.iter().enumerate() {
                if item.content == record.value {
                    keep = index;
                    break;
                }
            }
            records.swap(0, keep);
            let (managed, desired) = self.proxied_setting();
            let mut updated = false;
            for (index, current) in records.iter().enumerate() {
                if index > 0 {
                    if current.content == record.value {
                        continue;
                    }
                    self.call(
                        client,
                        "DELETE",
                        &format!("/zones/{zid}/dns_records/{}", current.id),
                        None,
                    )?;
                    updated = true;
                    continue;
                }
                let mut proxied = current.proxied;
                if managed {
                    proxied = desired;
                }
                let mut ttl = record.ttl;
                if ttl <= 0 || proxied {
                    ttl = 1;
                }
                let proxied_changed = managed && current.proxied != desired;
                let ttl_same = record.ttl <= 0 || proxied || current.ttl == ttl;
                if current.content == record.value
                    && ttl_same
                    && !proxied_changed
                    && (record.remark.is_empty() || current.comment == record.remark)
                {
                    continue;
                }
                let mut payload = json!({"content": record.value, "ttl": ttl});
                if managed {
                    payload["proxied"] = json!(desired);
                }
                if !record.remark.is_empty() {
                    payload["comment"] = json!(record.remark);
                }
                self.call(
                    client,
                    "PATCH",
                    &format!("/zones/{zid}/dns_records/{}", current.id),
                    Some(&payload),
                )?;
                updated = true;
            }
            return Ok(if updated {
                ACTION_UPDATED
            } else {
                ACTION_UNCHANGED
            }
            .to_owned());
        }

        let (_, proxied) = self.proxied_setting();
        let mut ttl = record.ttl;
        if ttl <= 0 || proxied {
            ttl = 1;
        }
        let mut payload = json!({
            "type": record.r#type,
            "name": record.fqdn(),
            "content": record.value,
            "ttl": ttl,
            "proxied": proxied,
        });
        if !record.remark.is_empty() {
            payload["comment"] = json!(record.remark);
        }
        self.call(
            client,
            "POST",
            &format!("/zones/{zid}/dns_records"),
            Some(&payload),
        )?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let zid = self.zone_id(client, &record.zone)?;
        let records = self.records(client, &zid, record)?;
        Ok(records
            .into_iter()
            .map(|item| RemoteRecord {
                id: item.id,
                scope: zid.clone(),
                values: vec![item.content],
                ttl: item.ttl,
            })
            .collect())
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        _record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        self.call(
            client,
            "DELETE",
            &format!("/zones/{}/dns_records/{}", remote.scope, remote.id),
            None,
        )?;
        Ok(())
    }
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    crate::require_credentials(credentials, false, true)?;
    let creds = credentials.clone();
    let endpoint = endpoint
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("https://api.cloudflare.com/client/v4");
    Ok(Box::new(Cloudflare {
        creds,
        endpoint: endpoint.to_owned(),
    }))
}

pub fn register() -> Result<(), ProviderError> {
    crate::register("cloudflare", true, constructor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeClient {
        requests: Mutex<Vec<Request>>,
        records: Vec<String>,
    }

    impl FakeClient {
        fn with_records(records: Vec<String>) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                records,
            }
        }

        fn last(&self) -> Option<Request> {
            self.requests.lock().unwrap().last().cloned()
        }
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            let body = if request.url.contains("/zones?") {
                r#"{"success":true,"result":[{"id":"z1","name":"example.com"}]}"#.to_owned()
            } else if request.method == "GET" && request.url.contains("/dns_records?") {
                format!(
                    r#"{{"success":true,"result":[{}]}}"#,
                    self.records.join(",")
                )
            } else {
                r#"{"success":true,"result":{}}"#.to_owned()
            };
            Ok(Response {
                status: 200,
                body: body.into_bytes(),
            })
        }
    }

    #[test]
    fn cloudflare_error_carries_http_status() {
        struct ErrorClient;
        impl Client for ErrorClient {
            fn execute(&self, _request: &Request) -> Result<Response, ProviderError> {
                Ok(Response {
                    status: 500,
                    body: br#"{"success":false,"errors":[{"code":0,"message":"unhandled server error"}]}"#
                        .to_vec(),
                })
            }
        }
        let provider = Cloudflare {
            creds: Credentials {
                secret: "t".to_owned(),
                ..Credentials::default()
            },
            endpoint: String::new(),
        };
        let error = provider
            .call(&ErrorClient, "GET", "/zones", None)
            .unwrap_err();
        match &error {
            ProviderError::Http(http) => {
                assert_eq!(http.status, 500);
                assert_eq!(http.body, "Cloudflare: 0 unhandled server error");
            }
            other => panic!("unexpected error: {other}"),
        }
        assert!(crate::is_retryable(&error));
    }

    #[test]
    fn proxied_ttl_and_create_body() {
        let creds = Credentials {
            secret: "tok".to_owned(),
            extra: std::iter::once(("proxied".to_owned(), "true".to_owned())).collect(),
            ..Credentials::default()
        };
        let provider = Cloudflare {
            creds,
            endpoint: String::new(),
        };
        let client = FakeClient::with_records(Vec::new());
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "home".to_owned(),
            r#type: "A".to_owned(),
            value: "1.1.1.1".to_owned(),
            ttl: 300,
            ..Record::default()
        };
        assert_eq!(provider.upsert(&client, &record).unwrap(), ACTION_CREATED);
        let request = client.last().unwrap();
        let posted: Value = serde_json::from_slice(&request.body).unwrap();
        assert_eq!(posted["ttl"], 1);
        assert_eq!(posted["proxied"], true);
        assert_eq!(posted["name"], "home.example.com");
        assert!(posted.get("comment").is_none());
    }

    #[test]
    fn deletes_duplicate_records_and_keeps_target() {
        let provider = Cloudflare {
            creds: Credentials {
                secret: "tok".to_owned(),
                ..Credentials::default()
            },
            endpoint: String::new(),
        };
        let records = vec![
            r#"{"id":"r1","type":"A","name":"home.example.com","content":"8.8.8.8","ttl":120,"proxied":false}"#.to_owned(),
            r#"{"id":"r2","type":"A","name":"home.example.com","content":"2.2.2.2","ttl":120,"proxied":false}"#.to_owned(),
        ];
        let client = FakeClient::with_records(records);
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "home".to_owned(),
            r#type: "A".to_owned(),
            value: "2.2.2.2".to_owned(),
            ..Record::default()
        };
        assert_eq!(provider.upsert(&client, &record).unwrap(), ACTION_UPDATED);
        let requests = client.requests.lock().unwrap();
        let deletes: Vec<&Request> = requests
            .iter()
            .filter(|request| request.method == "DELETE")
            .collect();
        assert_eq!(deletes.len(), 1);
        assert!(deletes[0].url.ends_with("/dns_records/r1"));
        assert!(requests.iter().all(|request| request.method != "PATCH"));
    }

    #[test]
    fn find_records_and_remove_use_zone_scope() {
        let provider = Cloudflare {
            creds: Credentials {
                secret: "tok".to_owned(),
                ..Credentials::default()
            },
            endpoint: String::new(),
        };
        let records = vec![
            r#"{"id":"r1","type":"A","name":"home.example.com","content":"1.1.1.1","ttl":300,"proxied":false}"#.to_owned(),
        ];
        let client = FakeClient::with_records(records);
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "home".to_owned(),
            r#type: "A".to_owned(),
            value: "1.1.1.1".to_owned(),
            ..Record::default()
        };
        let found = provider.find_records(&client, &record).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "r1");
        assert_eq!(found[0].scope, "z1");
        assert_eq!(found[0].values, vec!["1.1.1.1".to_owned()]);
        assert!(provider.remove_record(&client, &record, &found[0]).is_ok());
        assert!(client
            .last()
            .unwrap()
            .url
            .ends_with("/zones/z1/dns_records/r1"));
    }
}
