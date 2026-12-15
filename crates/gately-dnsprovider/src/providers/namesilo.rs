//! NameSilo DNS：https://www.namesilo.com/api-reference
//! 所有操作都是带 key 的 GET 请求，业务结果在响应 XML 的 reply.code 中（300 表示成功）。

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::{
    redact_secret, require_credentials, truncate, Client, Credentials, HttpError, Provider,
    ProviderError, Record, RemoteRecord, Request, ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};

const DEFAULT_ENDPOINT: &str = "https://www.namesilo.com/api";
const SUCCESS_CODE: i32 = 300;

pub fn register() -> Result<(), ProviderError> {
    crate::register("namesilo", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(NameSilo::new(credentials, endpoint)?))
}

pub struct NameSilo {
    key: String,
    endpoint: String,
}

impl NameSilo {
    pub fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Self, ProviderError> {
        require_credentials(credentials, false, true)?;
        Ok(Self {
            key: credentials.secret.trim().to_owned(),
            endpoint: endpoint.unwrap_or(DEFAULT_ENDPOINT).to_owned(),
        })
    }

    /// 调用一个操作并检查 reply.code；key 在查询串里，传输错误要先抹掉它。
    fn call(
        &self,
        client: &dyn Client,
        op: &str,
        mut query: BTreeMap<String, String>,
    ) -> Result<NameSiloReply, ProviderError> {
        query.insert("key".to_owned(), self.key.clone());
        query.insert("type".to_owned(), "xml".to_owned());
        query.insert("version".to_owned(), "1".to_owned());
        let url = format!("{}/{}?{}", self.endpoint, op, query_string(&query));
        let request = Request::new("GET", url);
        let response = match client.execute(&request) {
            Ok(response) => response,
            Err(ProviderError::Transport(message)) => {
                return Err(ProviderError::Transport(format!(
                    "NameSilo: {}",
                    redact_secret(&message, &self.key)
                )))
            }
            Err(error) => return Err(error),
        };
        if response.status != 200 {
            return Err(HttpError {
                status: response.status,
                body: truncate(&String::from_utf8_lossy(&response.body), 4 << 20),
            }
            .into());
        }
        let body = String::from_utf8_lossy(&response.body);
        let reply_blocks = xml_blocks(&body, "reply");
        let block = reply_blocks.first().ok_or_else(|| {
            ProviderError::Other(format!("NameSilo: 无法解析响应: {}", truncate(&body, 200)))
        })?;
        let code = element(block, "code")
            .and_then(|value| value.trim().parse::<i32>().ok())
            .unwrap_or(0);
        let detail = element(block, "detail").unwrap_or_default();
        let mut records = Vec::new();
        for record_block in xml_blocks(block, "resource_record") {
            records.push(NameSiloRecord {
                id: element(&record_block, "record_id").unwrap_or_default(),
                r#type: element(&record_block, "type").unwrap_or_default(),
                host: element(&record_block, "host").unwrap_or_default(),
                value: element(&record_block, "value").unwrap_or_default(),
                ttl: element(&record_block, "ttl")
                    .and_then(|value| value.trim().parse::<i32>().ok())
                    .unwrap_or(0),
            });
        }
        if code != SUCCESS_CODE {
            return Err(ProviderError::Other(format!(
                "NameSilo {op}: {} ({code})",
                detail
            )));
        }
        Ok(NameSiloReply {
            code,
            detail,
            records,
        })
    }

    fn list(
        &self,
        client: &dyn Client,
        zone: &str,
        sub: &str,
        typ: &str,
    ) -> Result<Vec<NameSiloRecord>, ProviderError> {
        let reply = self.call(
            client,
            "dnsListRecords",
            BTreeMap::from([("domain".to_owned(), zone.to_owned())]),
        )?;
        Ok(reply
            .records
            .into_iter()
            .filter(|record| record.r#type == typ && host_matches(&record.host, zone, sub))
            .collect())
    }

    fn add(
        &self,
        client: &dyn Client,
        zone: &str,
        sub: &str,
        typ: &str,
        value: &str,
        ttl: i32,
    ) -> Result<(), ProviderError> {
        self.call(
            client,
            "dnsAddRecord",
            BTreeMap::from([
                ("domain".to_owned(), zone.to_owned()),
                ("rrtype".to_owned(), typ.to_owned()),
                ("rrhost".to_owned(), name_silo_host(sub)),
                ("rrvalue".to_owned(), value.to_owned()),
                ("rrttl".to_owned(), name_silo_ttl(ttl).to_string()),
            ]),
        )?;
        Ok(())
    }

    /// 与 Go `remove` 一致：dnsDeleteRecord?domain={zone}&rrid={id}。
    fn remove(&self, client: &dyn Client, zone: &str, id: &str) -> Result<(), ProviderError> {
        self.call(
            client,
            "dnsDeleteRecord",
            BTreeMap::from([
                ("domain".to_owned(), zone.to_owned()),
                ("rrid".to_owned(), id.to_owned()),
            ]),
        )?;
        Ok(())
    }
}

impl Provider for NameSilo {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let current = self.list(client, &record.zone, &record.rr(), &record.r#type)?;
        if current.is_empty() {
            self.add(
                client,
                &record.zone,
                &record.rr(),
                &record.r#type,
                &record.value,
                record.ttl,
            )?;
            return Ok(ACTION_CREATED.to_owned());
        }
        let mut target = current[0].clone();
        for item in &current {
            if item.value.eq_ignore_ascii_case(&record.value) {
                target = item.clone();
                break;
            }
        }
        let mut ttl = name_silo_ttl(record.ttl);
        if target.value.eq_ignore_ascii_case(&record.value)
            && (record.ttl == 0 || target.ttl == ttl)
        {
            return Ok(ACTION_UNCHANGED.to_owned());
        }
        if record.ttl == 0 && target.ttl > 0 {
            ttl = target.ttl;
        }
        self.call(
            client,
            "dnsUpdateRecord",
            BTreeMap::from([
                ("domain".to_owned(), record.zone.clone()),
                ("rrid".to_owned(), target.id),
                ("rrhost".to_owned(), name_silo_host(&record.rr())),
                ("rrvalue".to_owned(), record.value.clone()),
                ("rrttl".to_owned(), ttl.to_string()),
            ]),
        )?;
        Ok(ACTION_UPDATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let recs = self.list(client, &record.zone, &record.rr(), &record.r#type)?;
        Ok(recs
            .into_iter()
            .map(|rec| RemoteRecord {
                id: rec.id,
                values: vec![rec.value],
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
        self.remove(client, &record.zone, &remote.id)
    }
}

/// 接口要求 3600 到 2592000 秒。
fn name_silo_ttl(ttl: i32) -> i32 {
    ttl.clamp(3600, 2_592_000)
}

/// add/update 使用的 rrhost：只写子域名部分，根域名写 "@"。
fn name_silo_host(sub: &str) -> String {
    if sub.is_empty() {
        "@".to_owned()
    } else {
        sub.to_owned()
    }
}

/// 列表中的 host 可能是完整域名，也可能是相对名，两种都接受。
fn host_matches(host: &str, zone: &str, sub: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    let zone = zone.to_lowercase();
    if sub == "@" || sub.is_empty() {
        host.is_empty() || host == "@" || host == zone
    } else {
        let sub = sub.to_lowercase();
        host == sub || host == format!("{sub}.{zone}")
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

fn xml_blocks(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut blocks = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after = &rest[start + open.len()..];
        let Some(gt) = after.find('>') else { break };
        let content = &after[gt + 1..];
        let Some(end) = content.find(&close) else {
            break;
        };
        blocks.push(content[..end].to_owned());
        rest = &content[end + close.len()..];
    }
    blocks
}

fn element(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let after = &xml[start + open.len()..];
    let gt = after.find('>')?;
    let close = format!("</{tag}>");
    let content = &after[gt + 1..];
    let end = content.find(&close)?;
    Some(xml_unescape(&content[..end]))
}

fn xml_unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(position) = rest.find('&') {
        out.push_str(&rest[..position]);
        rest = &rest[position..];
        let Some(end) = rest.find(';') else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            other => {
                if let Some(hex) = other
                    .strip_prefix("#x")
                    .or_else(|| other.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
                } else if let Some(decimal) = other.strip_prefix('#') {
                    decimal.parse::<u32>().ok().and_then(char::from_u32)
                } else {
                    None
                }
            }
        };
        if let Some(character) = decoded {
            out.push(character);
            rest = &rest[end + 1..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

#[derive(Debug, Clone, Default, Deserialize)]
struct NameSiloRecord {
    #[serde(rename = "record_id")]
    id: String,
    #[serde(rename = "type")]
    r#type: String,
    host: String,
    value: String,
    ttl: i32,
}

struct NameSiloReply {
    #[allow(dead_code)]
    code: i32,
    #[allow(dead_code)]
    detail: String,
    records: Vec<NameSiloRecord>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;
    use std::sync::Mutex;

    struct FakeClient {
        records: Vec<(&'static str, &'static str, &'static str, &'static str, i32)>,
        full_host: bool,
        requests: Mutex<Vec<Request>>,
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            let url = &request.url;
            let op = url
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .split('?')
                .next()
                .unwrap_or_default();
            let body = if op == "dnsListRecords" {
                let mut inner = String::new();
                for (id, typ, host, value, ttl) in &self.records {
                    let shown = if self.full_host {
                        if host.is_empty() || *host == "@" {
                            "example.com".to_owned()
                        } else {
                            format!("{host}.example.com")
                        }
                    } else {
                        (*host).to_owned()
                    };
                    inner.push_str(&format!(
                        "<resource_record><record_id>{id}</record_id><type>{typ}</type><host>{shown}</host><value>{value}</value><ttl>{ttl}</ttl></resource_record>"
                    ));
                }
                format!("<namesilo><reply><code>300</code><detail>success</detail>{inner}</reply></namesilo>")
            } else {
                "<namesilo><reply><code>300</code><detail>success</detail></reply></namesilo>"
                    .to_owned()
            };
            Ok(Response {
                status: 200,
                body: body.into_bytes(),
            })
        }
    }

    fn provider(full_host: bool) -> NameSilo {
        let _ = full_host;
        NameSilo::new(
            &Credentials {
                secret: "k123".into(),
                ..Credentials::default()
            },
            Some("http://local/api"),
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
    fn create_sets_common_params_and_ttl_floor() {
        let client = FakeClient {
            records: Vec::new(),
            full_host: false,
            requests: Mutex::new(Vec::new()),
        };
        assert_eq!(
            provider(false).upsert(&client, &record()).unwrap(),
            ACTION_CREATED
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        let list = &requests[0].url;
        assert!(list.contains("dnsListRecords?"));
        assert!(list.contains("domain=example.com"));
        assert!(list.contains("key=k123"));
        assert!(list.contains("type=xml"));
        assert!(list.contains("version=1"));
        let add = &requests[1].url;
        assert!(add.contains("dnsAddRecord?"));
        assert!(add.contains("rrhost=home"));
        assert!(add.contains("rrttl=3600"));
    }

    #[test]
    fn full_host_and_root_matching() {
        let client = FakeClient {
            records: vec![("id1", "AAAA", "", "2001:db8::1", 3600)],
            full_host: true,
            requests: Mutex::new(Vec::new()),
        };
        let record = Record {
            zone: "example.com".into(),
            sub: "@".into(),
            r#type: "AAAA".into(),
            value: "2001:db8::1".into(),
            ..Record::default()
        };
        assert_eq!(
            provider(true).upsert(&client, &record).unwrap(),
            ACTION_UNCHANGED
        );
        assert!(host_matches("WWW.Example.com.", "example.com", "www"));
        assert!(!host_matches("other.example.com", "example.com", "www"));
    }

    #[test]
    fn business_error_and_secret_redaction() {
        struct Biz;
        impl Client for Biz {
            fn execute(&self, _: &Request) -> Result<Response, ProviderError> {
                Ok(Response {
                    status: 200,
                    body: b"<namesilo><reply><code>280</code><detail>Invalid API Key</detail></reply></namesilo>".to_vec(),
                })
            }
        }
        let error = provider(false).upsert(&Biz, &record()).unwrap_err();
        assert!(error.to_string().contains("Invalid API Key"));
        assert!(!error.to_string().contains("k123"));

        struct Transport;
        impl Client for Transport {
            fn execute(&self, _: &Request) -> Result<Response, ProviderError> {
                Err(ProviderError::Transport(
                    "connect https://www.namesilo.com/api?key=k123 failed".into(),
                ))
            }
        }
        let error = provider(false).upsert(&Transport, &record()).unwrap_err();
        assert!(!error.to_string().contains("k123"));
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
            let (status, body) = self
                .responses
                .get(index)
                .copied()
                .unwrap_or((200, REPLY_OK));
            Ok(Response {
                status,
                body: body.as_bytes().to_vec(),
            })
        }
    }

    const REPLY_OK: &str =
        "<namesilo><reply><code>300</code><detail>success</detail></reply></namesilo>";
    const LIST_ONE: &str = "<namesilo><reply><code>300</code><detail>success</detail><resource_record><record_id>id1</record_id><type>A</type><host>home</host><value>203.0.113.2</value><ttl>3600</ttl></resource_record></reply></namesilo>";
    const LIST_OTHER: &str = "<namesilo><reply><code>300</code><detail>success</detail><resource_record><record_id>id1</record_id><type>A</type><host>home</host><value>203.0.113.9</value><ttl>3600</ttl></resource_record></reply></namesilo>";
    const REPLY_ERR: &str =
        "<namesilo><reply><code>280</code><detail>Invalid API Key</detail></reply></namesilo>";

    #[test]
    fn delete_uses_rrid_and_common_params() {
        let client = SeqClient {
            responses: vec![(200, LIST_ONE), (200, REPLY_OK)],
            requests: Mutex::new(Vec::new()),
        };
        let provider = provider(false);
        assert_eq!(crate::delete(&client, &provider, &record()).unwrap(), 1);
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        let remove = &requests[1];
        assert_eq!(remove.method, "GET");
        assert_eq!(
            remove.url,
            "http://local/api/dnsDeleteRecord?domain=example.com&key=k123&rrid=id1&type=xml&version=1"
        );
    }

    #[test]
    fn delete_without_remote_records_returns_zero() {
        let client = SeqClient {
            responses: vec![(200, REPLY_OK)],
            requests: Mutex::new(Vec::new()),
        };
        let provider = provider(false);
        assert_eq!(crate::delete(&client, &provider, &record()).unwrap(), 0);
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].url.contains("dnsListRecords?"));
    }

    #[test]
    fn delete_refuses_unknown_or_ambiguous_values() {
        let provider = provider(false);
        let found_client = SeqClient {
            responses: vec![(200, LIST_OTHER)],
            requests: Mutex::new(Vec::new()),
        };
        let found = provider.find_records(&found_client, &record()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "id1");
        assert_eq!(found[0].values, vec!["203.0.113.9"]);
        assert_eq!(found[0].ttl, 3600);

        let client = SeqClient {
            responses: vec![(200, LIST_OTHER)],
            requests: Mutex::new(Vec::new()),
        };
        assert!(crate::delete(&client, &provider, &record()).is_err());
        assert_eq!(client.requests.lock().unwrap().len(), 1);
        assert!(client.requests.lock().unwrap()[0]
            .url
            .contains("dnsListRecords?"));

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
            .all(|r| r.url.contains("dnsListRecords?")));
    }

    #[test]
    fn delete_propagates_http_and_business_errors() {
        let provider = provider(false);
        let client = SeqClient {
            responses: vec![(500, "busy")],
            requests: Mutex::new(Vec::new()),
        };
        let error = crate::delete(&client, &provider, &record()).unwrap_err();
        assert!(matches!(error, ProviderError::Http(ref e) if e.status == 500));

        let client = SeqClient {
            responses: vec![(200, REPLY_ERR)],
            requests: Mutex::new(Vec::new()),
        };
        let error = crate::delete(&client, &provider, &record()).unwrap_err();
        assert!(error.to_string().contains("Invalid API Key"));

        let client = SeqClient {
            responses: vec![(200, LIST_ONE), (200, REPLY_ERR)],
            requests: Mutex::new(Vec::new()),
        };
        let error = crate::delete(&client, &provider, &record()).unwrap_err();
        assert!(error.to_string().contains("Invalid API Key"));
        assert_eq!(client.requests.lock().unwrap().len(), 2);
    }
}
