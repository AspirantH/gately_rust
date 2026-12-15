//! Spaceship DNS。记录接口按域名整体操作：GET 列表、PUT 保存、DELETE 按内容删除。

use crate::{
    require_credentials, truncate, Client, Credentials, HttpError, Provider, ProviderError, Record,
    RemoteRecord, Request, ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::Value as JsonValue;

pub fn register() -> Result<(), ProviderError> {
    crate::register("spaceship", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(new(credentials, endpoint)?))
}

fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Spaceship, ProviderError> {
    require_credentials(credentials, true, true)?;
    let endpoint = endpoint
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("https://spaceship.dev/api/v1");
    Ok(Spaceship {
        key: credentials.id.trim().to_owned(),
        secret: credentials.secret.trim().to_owned(),
        endpoint: endpoint.trim_end_matches('/').to_owned(),
    })
}

struct Spaceship {
    key: String,
    secret: String,
    endpoint: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct SpaceshipItem {
    #[serde(default, rename = "type")]
    r#type: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    cname: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    ttl: i32,
}

#[derive(Debug, Default, Deserialize)]
struct ListResponse {
    #[serde(default)]
    items: Vec<SpaceshipItem>,
    #[serde(default)]
    total: i32,
}

impl SpaceshipItem {
    fn content(&self) -> &str {
        match self.r#type.as_str() {
            "TXT" => &self.value,
            "CNAME" => &self.cname,
            _ => &self.address,
        }
    }
}

fn spaceship_item_of(kind: &str, name: &str, content: &str, ttl: i32) -> SpaceshipItem {
    let mut item = SpaceshipItem {
        r#type: kind.to_owned(),
        name: name.to_owned(),
        ttl,
        ..SpaceshipItem::default()
    };
    match kind {
        "TXT" => item.value = content.to_owned(),
        "CNAME" => item.cname = content.to_owned(),
        _ => item.address = content.to_owned(),
    }
    item
}

fn spaceship_ttl(ttl: i32) -> i32 {
    if ttl <= 0 {
        600
    } else {
        ttl.clamp(60, 3600)
    }
}

fn with_context(error: ProviderError, prefix: &str) -> ProviderError {
    match error {
        ProviderError::Http(mut http) => {
            http.body = format!("{prefix}: {}", http.body);
            ProviderError::Http(http)
        }
        ProviderError::Transport(message) => {
            ProviderError::Transport(format!("{prefix}: {message}"))
        }
        ProviderError::Other(message) => ProviderError::Other(format!("{prefix}: {message}")),
        other => other,
    }
}

/// 路径段编码：空格为 `%20`，与 Go `url.PathEscape` 一致。
fn path_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                escaped.push(*byte as char)
            }
            other => escaped.push_str(&format!("%{other:02X}")),
        }
    }
    escaped
}

fn go_query(values: &[(&str, &str)]) -> String {
    let mut sorted = values.to_vec();
    sorted.sort_by(|left, right| left.0.cmp(right.0));
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in sorted {
        serializer.append_pair(key, value);
    }
    serializer.finish()
}

fn go_json_string(value: &str) -> String {
    let encoded = serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned());
    let mut escaped = String::with_capacity(encoded.len());
    for ch in encoded.chars() {
        match ch {
            '<' => escaped.push_str("\\u003c"),
            '>' => escaped.push_str("\\u003e"),
            '&' => escaped.push_str("\\u0026"),
            '\u{2028}' => escaped.push_str("\\u2028"),
            '\u{2029}' => escaped.push_str("\\u2029"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn push_string_field(out: &mut String, name: &str, value: &str) {
    out.push('"');
    out.push_str(name);
    out.push_str("\":");
    out.push_str(&go_json_string(value));
}

/// Go `json.Marshal(spaceshipItem)` 按结构体字段顺序输出，并 omitempty 掉空字段。
fn item_json(item: &SpaceshipItem) -> Vec<u8> {
    let mut out = String::from("{");
    push_string_field(&mut out, "type", &item.r#type);
    out.push(',');
    push_string_field(&mut out, "name", &item.name);
    if !item.address.is_empty() {
        out.push(',');
        push_string_field(&mut out, "address", &item.address);
    }
    if !item.cname.is_empty() {
        out.push(',');
        push_string_field(&mut out, "cname", &item.cname);
    }
    if !item.value.is_empty() {
        out.push(',');
        push_string_field(&mut out, "value", &item.value);
    }
    if item.ttl != 0 {
        out.push(',');
        out.push_str("\"ttl\":");
        out.push_str(&item.ttl.to_string());
    }
    out.push('}');
    out.into_bytes()
}

fn save_body(items: &[SpaceshipItem], force: bool) -> Vec<u8> {
    let mut out = String::from("{");
    if force {
        out.push_str("\"force\":true,");
    }
    out.push_str("\"items\":[");
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&String::from_utf8_lossy(&item_json(item)));
    }
    out.push_str("]}");
    out.into_bytes()
}

fn delete_body(item: &SpaceshipItem) -> Vec<u8> {
    let mut out = vec![b'['];
    out.extend(item_json(item));
    out.push(b']');
    out
}

fn problem_detail(raw: &str) -> Option<String> {
    let value: JsonValue = serde_json::from_str(raw).ok()?;
    let detail = value.get("detail")?.as_str()?;
    if detail.is_empty() {
        return None;
    }
    let mut message = detail.to_owned();
    if let Some(data) = value.get("data").and_then(JsonValue::as_array) {
        for entry in data {
            let field = entry.get("field").and_then(JsonValue::as_str).unwrap_or("");
            let details = entry
                .get("details")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            message.push_str(&format!("; {field}: {details}"));
        }
    }
    Some(message)
}

impl Spaceship {
    fn call<T: DeserializeOwned + Default>(
        &self,
        client: &dyn Client,
        method: &str,
        url: &str,
        body: Option<Vec<u8>>,
        expect_json: bool,
    ) -> Result<T, ProviderError> {
        let mut request = Request::new(method, url)
            .header("X-API-Key", &self.key)
            .header("X-API-Secret", &self.secret)
            .header("Accept", "application/json");
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(body);
        }
        let response = client
            .execute(&request)
            .map_err(|error| with_context(error, "Spaceship"))?;
        let end = response.body.len().min(4 << 20);
        let raw = String::from_utf8_lossy(&response.body[..end]);
        if !(200..300).contains(&response.status) {
            if let Some(message) = problem_detail(&raw) {
                return Err(ProviderError::Other(format!(
                    "Spaceship: HTTP {}: {message}",
                    response.status
                )));
            }
            return Err(ProviderError::Http(HttpError {
                status: response.status,
                body: format!("Spaceship: {}", truncate(&raw, 4 << 20)),
            }));
        }
        if !expect_json || raw.is_empty() {
            return Ok(T::default());
        }
        serde_json::from_slice(raw.as_bytes()).map_err(|error| {
            ProviderError::Other(format!(
                "Spaceship: 解析响应失败: {error}: {}",
                truncate(&raw, 300)
            ))
        })
    }

    fn list(&self, client: &dyn Client, zone: &str) -> Result<Vec<SpaceshipItem>, ProviderError> {
        const TAKE: usize = 500;
        let mut all = Vec::new();
        let mut skip = 0usize;
        for _ in 0..100 {
            let take = TAKE.to_string();
            let skip_text = skip.to_string();
            let query = go_query(&[("take", take.as_str()), ("skip", skip_text.as_str())]);
            let url = format!(
                "{}/dns/records/{}?{}",
                self.endpoint,
                path_escape(zone),
                query
            );
            let response: ListResponse = self.call(client, "GET", &url, None, true)?;
            let count = response.items.len();
            all.extend(response.items);
            if count == 0 || all.len() as i64 >= i64::from(response.total) {
                break;
            }
            skip += count;
        }
        Ok(all)
    }

    fn save(
        &self,
        client: &dyn Client,
        zone: &str,
        item: SpaceshipItem,
        force: bool,
    ) -> Result<(), ProviderError> {
        self.call::<()>(
            client,
            "PUT",
            &format!("{}/dns/records/{}", self.endpoint, path_escape(zone)),
            Some(save_body(&[item], force)),
            false,
        )
    }

    fn del(
        &self,
        client: &dyn Client,
        zone: &str,
        mut item: SpaceshipItem,
    ) -> Result<(), ProviderError> {
        item.ttl = 0;
        self.call::<()>(
            client,
            "DELETE",
            &format!("{}/dns/records/{}", self.endpoint, path_escape(zone)),
            Some(delete_body(&item)),
            false,
        )
    }

    fn matches<'a>(
        &self,
        items: &'a [SpaceshipItem],
        sub: &str,
        kind: &str,
    ) -> Vec<&'a SpaceshipItem> {
        items
            .iter()
            .filter(|item| item.r#type == kind && item.name.eq_ignore_ascii_case(sub))
            .collect()
    }
}

impl Provider for Spaceship {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let items = self.list(client, &record.zone)?;
        let name = record.rr();
        let current = self.matches(&items, &name, &record.r#type);
        let mut ttl = spaceship_ttl(record.ttl);
        let mut same_ttl = None;
        let mut others = Vec::new();
        for item in &current {
            if item.content().eq_ignore_ascii_case(&record.value) && same_ttl.is_none() {
                same_ttl = Some(item.ttl);
            } else {
                others.push((*item).clone());
            }
        }
        if let Some(existing) = same_ttl {
            if others.is_empty() && (record.ttl == 0 || existing == ttl) {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            if record.ttl == 0 {
                ttl = existing;
            }
        }
        // 先写入新值，再删除旧值，避免中途失败时记录消失。
        self.save(
            client,
            &record.zone,
            spaceship_item_of(&record.r#type, &name, &record.value, ttl),
            true,
        )?;
        for other in others {
            self.del(client, &record.zone, other)?;
        }
        if current.is_empty() {
            Ok(ACTION_CREATED.to_owned())
        } else {
            Ok(ACTION_UPDATED.to_owned())
        }
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let items = self.list(client, &record.zone)?;
        let name = record.rr();
        let mut out = Vec::new();
        for item in self.matches(&items, &name, &record.r#type) {
            out.push(RemoteRecord {
                values: vec![item.content().to_owned()],
                ttl: item.ttl,
                ..RemoteRecord::default()
            });
        }
        Ok(out)
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        let value = remote
            .values
            .first()
            .map(String::as_str)
            .unwrap_or_default();
        self.del(
            client,
            &record.zone,
            spaceship_item_of(&record.r#type, &record.rr(), value, 0),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Clone, Copy, PartialEq)]
    enum Scenario {
        Normal,
        Empty,
        DeleteHttpError,
    }

    struct FakeClient {
        requests: Mutex<Vec<Request>>,
        with_other: bool,
        scenario: Scenario,
    }

    impl FakeClient {
        fn new(with_other: bool) -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
                with_other,
                scenario: Scenario::Normal,
            }
        }

        fn empty() -> Self {
            Self::new(false).with_scenario(Scenario::Empty)
        }

        fn failing_delete() -> Self {
            Self::new(false).with_scenario(Scenario::DeleteHttpError)
        }

        fn with_scenario(mut self, scenario: Scenario) -> Self {
            self.scenario = scenario;
            self
        }
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(request.clone());
            if self.scenario == Scenario::DeleteHttpError && request.method == "DELETE" {
                return Ok(Response {
                    status: 500,
                    body: br#"{"detail":"boom"}"#.to_vec(),
                });
            }
            let body = if request.method == "GET" {
                match self.scenario {
                    Scenario::Empty => br#"{"items":[],"total":0}"#.to_vec(),
                    _ if self.with_other => br#"{"items":[{"type":"A","name":"www","address":"203.0.113.7","ttl":600},{"type":"A","name":"www","address":"203.0.113.9","ttl":600}],"total":2}"#.to_vec(),
                    _ => br#"{"items":[{"type":"A","name":"www","address":"203.0.113.7","ttl":600}],"total":1}"#.to_vec(),
                }
            } else {
                Vec::new()
            };
            Ok(Response { status: 200, body })
        }
    }

    fn credentials() -> Credentials {
        Credentials {
            id: "key".to_owned(),
            secret: "secret".to_owned(),
            extra: HashMap::new(),
        }
    }

    fn record(value: &str) -> Record {
        Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: value.to_owned(),
            ..Record::default()
        }
    }

    #[test]
    fn unchanged_skips_writes() {
        let client = FakeClient::new(false);
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(
            provider.upsert(&client, &record("203.0.113.7")).unwrap(),
            ACTION_UNCHANGED
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].url.contains("skip=0&take=500"));
        assert_eq!(header(&requests[0], "X-API-Key"), Some("key"));
        assert_eq!(header(&requests[0], "X-API-Secret"), Some("secret"));
    }

    #[test]
    fn update_saves_then_deletes_stale_values() {
        let client = FakeClient::new(true);
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(
            provider.upsert(&client, &record("203.0.113.8")).unwrap(),
            ACTION_UPDATED
        );
        let requests = client.requests.lock().unwrap();
        let save = requests
            .iter()
            .find(|request| request.method == "PUT")
            .expect("保存请求");
        let body = String::from_utf8_lossy(&save.body);
        assert!(body.starts_with("{\"force\":true,\"items\":["));
        assert!(body.contains("\"address\":\"203.0.113.8\""));
        let deletes = requests
            .iter()
            .filter(|request| request.method == "DELETE")
            .collect::<Vec<_>>();
        assert_eq!(deletes.len(), 2);
        assert!(String::from_utf8_lossy(&deletes[0].body).contains("203.0.113.7"));
        assert!(!String::from_utf8_lossy(&deletes[0].body).contains("\"ttl\""));
    }

    #[test]
    fn delete_removes_only_matching_value() {
        let client = FakeClient::new(true);
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(
            crate::delete(&client, &provider, &record("203.0.113.7")).unwrap(),
            1
        );
        let requests = client.requests.lock().unwrap();
        let deletes = requests
            .iter()
            .filter(|request| request.method == "DELETE")
            .collect::<Vec<_>>();
        assert_eq!(deletes.len(), 1);
        assert!(deletes[0].url.contains("/dns/records/example.com"));
        assert_eq!(
            String::from_utf8_lossy(&deletes[0].body),
            r#"[{"type":"A","name":"www","address":"203.0.113.7"}]"#
        );
        assert_eq!(header(deletes[0], "X-API-Key"), Some("key"));
        assert_eq!(header(deletes[0], "X-API-Secret"), Some("secret"));
    }

    #[test]
    fn delete_without_provider_record_returns_zero() {
        let client = FakeClient::empty();
        let provider = new(&credentials(), None).unwrap();
        assert_eq!(
            crate::delete(&client, &provider, &record("203.0.113.8")).unwrap(),
            0
        );
        let requests = client.requests.lock().unwrap();
        assert!(!requests.iter().any(|request| request.method == "DELETE"));
    }

    #[test]
    fn delete_rejects_unknown_or_mismatched_value() {
        let client = FakeClient::new(false);
        let provider = new(&credentials(), None).unwrap();
        let unknown = crate::delete(&client, &provider, &record("")).unwrap_err();
        assert!(unknown
            .to_string()
            .contains("无法确认服务商处的记录由 Gately 写入"));
        let mismatch = crate::delete(&client, &provider, &record("203.0.113.9")).unwrap_err();
        assert!(mismatch.to_string().contains("可能已被修改，未删除"));
        let requests = client.requests.lock().unwrap();
        assert!(!requests.iter().any(|request| request.method == "DELETE"));
    }

    #[test]
    fn delete_http_error_is_reported() {
        let client = FakeClient::failing_delete();
        let provider = new(&credentials(), None).unwrap();
        let error = crate::delete(&client, &provider, &record("203.0.113.7")).unwrap_err();
        assert!(error.to_string().contains("Spaceship: HTTP 500: boom"));
    }

    fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
        request
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}
