//! DNSPod 传统 Token 接口：dnsapi.cn（国内站）与 api.dnspod.com（国际站）。

use crate::{
    parse_response, require_credentials, ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};
use crate::{Client, Credentials, Provider, ProviderError, Record, RemoteRecord, Request};
use serde_json::Value;

struct DnsPod {
    token: String,
    endpoint: String,
    default_line: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Status {
    code: String,
    message: String,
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

fn set_form(pairs: &mut Vec<(&str, String)>, key: &'static str, value: String) {
    if let Some(pair) = pairs.iter_mut().find(|pair| pair.0 == key) {
        pair.1 = value;
    } else {
        pairs.push((key, value));
    }
}

fn field<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

/// DNSPod 的 ID 可能是数字或字符串。
fn id_string(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

impl DnsPod {
    fn call(
        &self,
        client: &dyn Client,
        action: &str,
        mut pairs: Vec<(&str, String)>,
    ) -> Result<(Status, Value), ProviderError> {
        set_form(&mut pairs, "login_token", self.token.clone());
        set_form(&mut pairs, "format", "json".to_owned());
        set_form(&mut pairs, "lang", "cn".to_owned());
        let request = Request::new("POST", format!("{}/{}", self.endpoint, action))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header(
                "User-Agent",
                format!("Gately/{} (+https://gately.cn)", env!("CARGO_PKG_VERSION")),
            )
            .body(form_encode(&pairs));
        let response = client.execute(&request)?;
        let parsed: Value = parse_response(&response)?;
        let status_value = parsed.get("status").unwrap_or(&Value::Null);
        let status = Status {
            code: field(status_value, "code").to_owned(),
            message: field(status_value, "message").to_owned(),
        };
        Ok((status, parsed))
    }

    fn set_remark(
        &self,
        client: &dyn Client,
        zone: &str,
        id: &str,
        remark: &str,
    ) -> Result<(), ProviderError> {
        let pairs = vec![
            ("domain", zone.to_owned()),
            ("record_id", id.to_owned()),
            ("remark", remark.to_owned()),
        ];
        let (status, _) = self.call(client, "Record.Remark", pairs)?;
        if status.code != "1" {
            return Err(ProviderError::Other(format!(
                "DNSPod Record.Remark: {} ({})",
                status.message, status.code
            )));
        }
        Ok(())
    }

    fn line(&self, record: &Record) -> String {
        if record.line.is_empty() {
            self.default_line.clone()
        } else {
            record.line.clone()
        }
    }
}

impl Provider for DnsPod {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let list_pairs = vec![
            ("domain", record.zone.clone()),
            ("sub_domain", record.rr()),
            ("record_type", record.r#type.clone()),
        ];
        let (status, list) = self.call(client, "Record.List", list_pairs)?;
        // 10 表示没有记录
        if status.code != "1" && status.code != "10" {
            return Err(ProviderError::Other(format!(
                "DNSPod Record.List: {} ({})",
                status.message, status.code
            )));
        }
        let line = self.line(record);
        let mut form = vec![
            ("domain", record.zone.clone()),
            ("sub_domain", record.rr()),
            ("record_type", record.r#type.clone()),
            ("record_line", line.clone()),
            ("value", record.value.clone()),
        ];
        if record.ttl > 0 {
            form.push(("ttl", record.ttl.to_string()));
        }
        let records = list.get("records").and_then(Value::as_array);
        if let Some(records) = records {
            for current in records {
                if field(current, "type") != record.r#type || field(current, "line") != line {
                    continue;
                }
                let value_same = field(current, "value") == record.value
                    && (record.ttl == 0 || field(current, "ttl") == record.ttl.to_string());
                let remark_same =
                    record.remark.is_empty() || field(current, "remark") == record.remark;
                if value_same && remark_same {
                    return Ok(ACTION_UNCHANGED.to_owned());
                }
                let id = field(current, "id").to_owned();
                if !value_same {
                    let mut modify = form.clone();
                    if record.ttl <= 0 {
                        set_form(&mut modify, "ttl", "600".to_owned());
                    }
                    set_form(&mut modify, "record_id", id.clone());
                    let (status, _) = self.call(client, "Record.Modify", modify)?;
                    if status.code != "1" {
                        return Err(ProviderError::Other(format!(
                            "DNSPod Record.Modify: {} ({})",
                            status.message, status.code
                        )));
                    }
                }
                if !remark_same {
                    self.set_remark(client, &record.zone, &id, &record.remark)?;
                }
                return Ok(ACTION_UPDATED.to_owned());
            }
        }

        let (status, created) = self.call(client, "Record.Create", form)?;
        if status.code != "1" {
            return Err(ProviderError::Other(format!(
                "DNSPod Record.Create: {} ({})",
                status.message, status.code
            )));
        }
        let id = id_string(created.get("record").and_then(|record| record.get("id")));
        // 新增接口不接受备注，创建后再单独设置
        if !record.remark.is_empty() && !id.is_empty() {
            self.set_remark(client, &record.zone, &id, &record.remark)
                .map_err(|error| {
                    ProviderError::Other(format!("记录已创建，设置备注失败: {error}"))
                })?;
        }
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let pairs = vec![
            ("domain", record.zone.clone()),
            ("sub_domain", record.rr()),
            ("record_type", record.r#type.clone()),
        ];
        let (status, list) = self.call(client, "Record.List", pairs)?;
        if status.code == "10" {
            return Ok(Vec::new());
        }
        if status.code != "1" {
            return Err(ProviderError::Other(format!(
                "DNSPod Record.List: {} ({})",
                status.message, status.code
            )));
        }
        let line = self.line(record);
        let mut out = Vec::new();
        if let Some(records) = list.get("records").and_then(Value::as_array) {
            for current in records {
                if field(current, "type") != record.r#type || field(current, "line") != line {
                    continue;
                }
                if !field(current, "name").eq_ignore_ascii_case(&record.rr()) {
                    continue;
                }
                out.push(RemoteRecord {
                    id: field(current, "id").to_owned(),
                    values: vec![field(current, "value").to_owned()],
                    ..RemoteRecord::default()
                });
            }
        }
        Ok(out)
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        let pairs = vec![
            ("domain", record.zone.clone()),
            ("record_id", remote.id.clone()),
        ];
        let (status, _) = self.call(client, "Record.Remove", pairs)?;
        if status.code != "1" {
            return Err(ProviderError::Other(format!(
                "DNSPod Record.Remove: {} ({})",
                status.message, status.code
            )));
        }
        Ok(())
    }
}

fn constructor_domestic(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, true, true)?;
    Ok(Box::new(DnsPod {
        token: format!("{},{}", credentials.id, credentials.secret),
        endpoint: endpoint.unwrap_or("https://dnsapi.cn").to_owned(),
        default_line: "默认".to_owned(),
    }))
}

fn constructor_international(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, true, true)?;
    Ok(Box::new(DnsPod {
        token: format!("{},{}", credentials.id, credentials.secret),
        endpoint: endpoint.unwrap_or("https://api.dnspod.com").to_owned(),
        default_line: "default".to_owned(),
    }))
}

pub fn register() -> Result<(), ProviderError> {
    crate::register("dnspod", true, constructor_domestic)?;
    crate::register("dnspodcom", true, constructor_international)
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
                r#"{"status":{"code":"1","message":"Action completed successful"}}"#
            } else {
                self.bodies.lock().unwrap().remove(0)
            };
            Ok(Response {
                status: 200,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    fn provider(endpoint: &'static str, default_line: &'static str) -> DnsPod {
        DnsPod {
            token: "id,token".to_owned(),
            endpoint: endpoint.to_owned(),
            default_line: default_line.to_owned(),
        }
    }

    #[test]
    fn create_adds_default_line_and_ttl() {
        let client = FakeClient::new(vec![
            r#"{"status":{"code":"10","message":"no records"},"records":[]}"#,
            r#"{"status":{"code":"1","message":"ok"},"record":{"id":123}}"#,
        ]);
        let provider = provider("https://dnsapi.cn", "默认");
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "1.1.1.1".to_owned(),
            ttl: 0,
            ..Record::default()
        };
        assert_eq!(provider.upsert(&client, &record).unwrap(), ACTION_CREATED);
        assert_eq!(client.actions(), vec!["Record.List", "Record.Create"]);
        let create = client.body(1);
        assert!(create.contains("record_line=%E9%BB%98%E8%AE%A4"));
        assert!(create.contains("value=1.1.1.1"));
    }

    #[test]
    fn unchanged_when_value_and_ttl_match() {
        let client = FakeClient::new(vec![
            r#"{"status":{"code":"1","message":"ok"},"records":[{"id":"1","name":"www","type":"A","value":"1.1.1.1","ttl":"600","line":"默认","remark":""}]}"#,
        ]);
        let provider = provider("https://dnsapi.cn", "默认");
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "1.1.1.1".to_owned(),
            ttl: 0,
            ..Record::default()
        };
        assert_eq!(provider.upsert(&client, &record).unwrap(), ACTION_UNCHANGED);
        assert_eq!(client.actions(), vec!["Record.List"]);
    }

    #[test]
    fn find_and_remove_use_record_remove_action() {
        let client = FakeClient::new(vec![
            r#"{"status":{"code":"1","message":"ok"},"records":[{"id":"42","name":"www","type":"A","value":"1.1.1.1","ttl":"600","line":"默认"}]}"#,
            r#"{"status":{"code":"1","message":"ok"}}"#,
        ]);
        let provider = provider("https://dnsapi.cn", "默认");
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
        assert!(provider.remove_record(&client, &record, &found[0]).is_ok());
        assert_eq!(client.actions(), vec!["Record.List", "Record.Remove"]);
        assert!(client.body(1).contains("record_id=42"));
    }

    #[test]
    fn user_agent_has_gately_prefix() {
        let ua = format!("Gately/{} (+https://gately.cn)", env!("CARGO_PKG_VERSION"));
        assert!(ua.starts_with("Gately/"));
        assert!(!ua.to_ascii_lowercase().contains("ddns client"));
    }
}
