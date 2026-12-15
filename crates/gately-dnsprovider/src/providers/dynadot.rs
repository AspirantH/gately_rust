//! Dynadot 动态 DNS：只有 `set_ddns`，无查询接口，成功一律返回 updated。

use crate::{redact_secret, truncate, ACTION_UPDATED};
use crate::{Client, Credentials, HttpError, Provider, ProviderError, Record, Request};
use serde_json::Value;

struct Dynadot {
    pwd: String,
    endpoint: String,
}

/// 把 TTL 取整到不小于它的最近可选值：0 取 600，超过上限取 28800。
fn dynadot_ttl(ttl: i32) -> i32 {
    const VALUES: [i32; 7] = [300, 600, 1800, 3600, 7200, 14400, 28800];
    if ttl <= 0 {
        return 600;
    }
    for value in VALUES {
        if ttl <= value {
            return value;
        }
    }
    VALUES[VALUES.len() - 1]
}

/// 与 Go `url.Values.Encode()` 一致：按 key 排序，空格编码为 `+`。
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

impl Provider for Dynadot {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        if record.r#type != "A" && record.r#type != "AAAA" {
            return Err(ProviderError::Other(
                "Dynadot 动态 DNS 仅支持 A 与 AAAA 记录".to_owned(),
            ));
        }
        let pairs = vec![
            ("domain", record.zone.clone()),
            ("type", record.r#type.clone()),
            ("ip", record.value.clone()),
            ("pwd", self.pwd.clone()),
            ("ttl", dynadot_ttl(record.ttl).to_string()),
            ("subDomain", record.rr()),
            (
                "containRoot",
                if record.rr() == "@" { "true" } else { "false" }.to_owned(),
            ),
        ];
        let url = format!("{}?{}", self.endpoint, form_encode(&pairs));
        let request = Request::new("GET", url);
        let response = client.execute(&request).map_err(|error| {
            ProviderError::Other(format!(
                "Dynadot: {}",
                redact_secret(&error.to_string(), &self.pwd)
            ))
        })?;
        if response.status != 200 {
            return Err(HttpError {
                status: response.status,
                body: String::from_utf8_lossy(&response.body).into_owned(),
            }
            .into());
        }
        let parsed: Value = serde_json::from_slice(&response.body).map_err(|error| {
            ProviderError::Other(format!(
                "Dynadot: 无法解析响应: {}: {}",
                error,
                truncate(&String::from_utf8_lossy(&response.body), 200)
            ))
        })?;
        let error_code = parsed.get("error_code").and_then(Value::as_i64);
        let status = parsed.get("status").and_then(Value::as_str).unwrap_or("");
        if error_code == Some(-1)
            || status.eq_ignore_ascii_case("error")
            || status.eq_ignore_ascii_case("fail")
        {
            let content: Vec<String> = parsed
                .get("content")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let message = if content.is_empty() {
                truncate(&String::from_utf8_lossy(&response.body), 200)
            } else {
                content.join(", ")
            };
            return Err(ProviderError::Other(format!("Dynadot: {message}")));
        }
        Ok(ACTION_UPDATED.to_owned())
    }
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    crate::require_credentials(credentials, false, true)?;
    Ok(Box::new(Dynadot {
        pwd: credentials.secret.trim().to_owned(),
        endpoint: endpoint
            .unwrap_or("https://www.dynadot.com/set_ddns")
            .to_owned(),
    }))
}

pub fn register() -> Result<(), ProviderError> {
    crate::register("dynadot", false, constructor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Request, Response};
    use std::sync::Mutex;

    struct FakeClient {
        bodies: Mutex<Vec<&'static str>>,
        last: Mutex<Option<Request>>,
    }

    impl FakeClient {
        fn new(bodies: Vec<&'static str>) -> Self {
            Self {
                bodies: Mutex::new(bodies),
                last: Mutex::new(None),
            }
        }
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            *self.last.lock().unwrap() = Some(request.clone());
            let mut bodies = self.bodies.lock().unwrap();
            let body = if bodies.is_empty() {
                r#"{"status":"ok"}"#
            } else {
                bodies.remove(0)
            };
            Ok(Response {
                status: 200,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    #[test]
    fn ttl_rounds_up() {
        assert_eq!(dynadot_ttl(0), 600);
        assert_eq!(dynadot_ttl(301), 600);
        assert_eq!(dynadot_ttl(99999), 28800);
    }

    #[test]
    fn upsert_builds_query_and_returns_updated() {
        let client = FakeClient::new(vec![r#"{"status":"ok","content":[]}"#]);
        let provider = Dynadot {
            pwd: "secret".to_owned(),
            endpoint: "https://example.invalid/set_ddns".to_owned(),
        };
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "@".to_owned(),
            r#type: "A".to_owned(),
            value: "203.0.113.7".to_owned(),
            ttl: 0,
            ..Record::default()
        };
        assert_eq!(provider.upsert(&client, &record).unwrap(), ACTION_UPDATED);
        let url = client.last.lock().unwrap().as_ref().unwrap().url.clone();
        assert!(url.contains("containRoot=true"));
        assert!(url.contains("subDomain=%40"));
        assert!(url.contains("ttl=600"));
        assert!(url.contains("ip=203.0.113.7"));

        let bad = Record {
            r#type: "TXT".to_owned(),
            ..record
        };
        assert!(provider.upsert(&client, &bad).is_err());
    }
}
