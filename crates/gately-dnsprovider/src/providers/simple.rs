//! 接口较简单的 DNS 服务商：GoDaddy、Porkbun、dynv6、DuckDNS 与自定义回调。
//! 逐项对应 Go `internal/dnsprovider/simple.go` 与 `delete.go` 中的同名实现。

use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::collections::HashMap;
use std::time::Duration;
use url::Url;

use crate::{
    ensure_success, require_credentials, truncate, unix_seconds, Client, Credentials, HttpError,
    Provider, ProviderError, Record, RemoteRecord, Request, ACTION_CREATED, ACTION_UNCHANGED,
    ACTION_UPDATED,
};

const GODADDY_ENDPOINT: &str = "https://api.godaddy.com";
const PORKBUN_ENDPOINT: &str = "https://api.porkbun.com/api/json/v3";
const DYNV6_ENDPOINT: &str = "https://dynv6.com/api/v2";
const DUCKDNS_ENDPOINT: &str = "https://www.duckdns.org/update";

pub fn register() -> Result<(), ProviderError> {
    crate::register("godaddy", true, godaddy_constructor)?;
    crate::register("porkbun", true, porkbun_constructor)?;
    crate::register("dynv6", true, dynv6_constructor)?;
    crate::register("duckdns", false, duckdns_constructor)?;
    crate::register("callback", false, callback_constructor)?;
    Ok(())
}

fn godaddy_constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, true, true)?;
    Ok(Box::new(GoDaddy {
        key: credentials.id.clone(),
        secret: credentials.secret.clone(),
        endpoint: endpoint.unwrap_or(GODADDY_ENDPOINT).to_owned(),
    }))
}

fn porkbun_constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, true, true)?;
    Ok(Box::new(Porkbun {
        key: credentials.id.clone(),
        secret: credentials.secret.clone(),
        endpoint: endpoint.unwrap_or(PORKBUN_ENDPOINT).to_owned(),
    }))
}

fn dynv6_constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, false, true)?;
    Ok(Box::new(Dynv6 {
        token: credentials.secret.clone(),
        endpoint: endpoint.unwrap_or(DYNV6_ENDPOINT).to_owned(),
    }))
}

fn duckdns_constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, false, true)?;
    Ok(Box::new(DuckDns {
        token: credentials.secret.clone(),
        endpoint: endpoint.unwrap_or(DUCKDNS_ENDPOINT).to_owned(),
    }))
}

fn callback_constructor(
    credentials: &Credentials,
    _endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    let config = CallbackConfig {
        url: credentials.extra.get("url").cloned().unwrap_or_default(),
        method: credentials.extra.get("method").cloned().unwrap_or_default(),
        headers: split_lines(
            credentials
                .extra
                .get("headers")
                .map(String::as_str)
                .unwrap_or(""),
        ),
        body: credentials.extra.get("body").cloned().unwrap_or_default(),
        success_content: split_lines(
            credentials
                .extra
                .get("successContent")
                .map(String::as_str)
                .unwrap_or(""),
        ),
    };
    config.validate()?;
    Ok(Box::new(Callback {
        config,
        id: credentials.id.clone(),
        secret: credentials.secret.clone(),
    }))
}

/// 与 Go `doJSON` 一致：2xx 且响应为空时视为成功，不要求响应体必须是 JSON。
pub(crate) fn do_json<T: DeserializeOwned>(
    client: &dyn Client,
    request: Request,
    out: Option<&mut T>,
) -> Result<(), ProviderError> {
    let response = client.execute(&request)?;
    ensure_success(&response)?;
    if out.is_none() || response.body.is_empty() {
        return Ok(());
    }
    let parsed = serde_json::from_slice(&response.body).map_err(|error| {
        ProviderError::Other(format!(
            "解析响应失败: {error}: {}",
            truncate(&String::from_utf8_lossy(&response.body), 300)
        ))
    })?;
    if let Some(slot) = out {
        *slot = parsed;
    }
    Ok(())
}

/// Go `fmt.Errorf("服务商: %w", err)` 在 Rust `ProviderError` 上的等价处理：
/// 5xx 保留 `Http` 变体以维持重试判定，其余错误补上服务商前缀。
pub(crate) fn prefixed(prefix: &str, error: ProviderError) -> ProviderError {
    match error {
        ProviderError::Http(http) if http.status >= 500 => ProviderError::Http(http),
        ProviderError::Transport(message) => {
            ProviderError::Transport(format!("{prefix}: {message}"))
        }
        other => ProviderError::Other(format!("{prefix}: {other}")),
    }
}

/// Go `url.PathEscape` 的 path-segment 规则。
pub(crate) fn path_escape(value: &str) -> String {
    let mut out = String::new();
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
            | b'@' => out.push(*byte as char),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// Go `url.QueryEscape` 的规则（空格为 `+`，`~` 保留，`*` 转义）。
pub(crate) fn query_escape(value: &str) -> String {
    let mut out = String::new();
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

/// Go `url.Values.Encode`：按 key 排序，逐项 QueryEscape。
pub(crate) fn query_encode(pairs: &[(String, String)]) -> String {
    let mut encoded = pairs
        .iter()
        .map(|(key, value)| (query_escape(key), query_escape(value)))
        .collect::<Vec<_>>();
    encoded.sort_by(|left, right| left.0.cmp(&right.0));
    encoded
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

pub(crate) fn url_valid(value: &str) -> bool {
    match Url::parse(value.trim()) {
        Ok(url) => {
            matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some_and(|host| !host.is_empty())
        }
        Err(_) => false,
    }
}

fn split_lines(value: &str) -> Vec<String> {
    value
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

fn write_literal(text: &str, out: &mut String, in_string: &mut bool, escaped: &mut bool) {
    out.push_str(text);
    for byte in text.bytes() {
        if *escaped {
            *escaped = false;
        } else if *in_string && byte == b'\\' {
            *escaped = true;
        } else if byte == b'"' {
            *in_string = !*in_string;
        }
    }
}

/// 对应 webhook.render：替换 `{name}` / `#{name}`，未知变量保持原样。
fn render(
    template: &str,
    vars: &HashMap<String, String>,
    escape: Option<fn(&str) -> String>,
) -> String {
    if !template.contains('{') {
        return template.to_owned();
    }
    let mut out = String::new();
    let mut remaining = template.to_owned();
    let mut in_string = false;
    let mut escaped = false;
    loop {
        let Some(start) = remaining.find('{') else {
            write_literal(&remaining, &mut out, &mut in_string, &mut escaped);
            break;
        };
        let Some(relative_end) = remaining[start..].find('}') else {
            write_literal(&remaining, &mut out, &mut in_string, &mut escaped);
            break;
        };
        let end = start + relative_end;
        if let Some(inner) = remaining[start..end].rfind('{') {
            if inner > 0 {
                let cut = start + inner;
                write_literal(&remaining[..cut], &mut out, &mut in_string, &mut escaped);
                remaining = remaining[cut..].to_owned();
                continue;
            }
        }
        let name = &remaining[start + 1..end];
        let value = vars.get(name);
        let mut prefix = &remaining[..start];
        if value.is_some() && prefix.ends_with('#') {
            prefix = &prefix[..prefix.len() - 1];
        }
        write_literal(prefix, &mut out, &mut in_string, &mut escaped);
        if let Some(value) = value {
            let rendered = match escape {
                Some(escape) => escape(value),
                None => value.clone(),
            };
            out.push_str(&rendered);
            escaped = false;
        } else {
            write_literal(
                &remaining[start..=end],
                &mut out,
                &mut in_string,
                &mut escaped,
            );
        }
        remaining = remaining[end + 1..].to_owned();
    }
    out
}

fn json_escape(value: &str) -> String {
    let encoded = serde_json::to_string(value).unwrap_or_else(|_| value.to_owned());
    if encoded.len() < 2 {
        return encoded;
    }
    encoded[1..encoded.len() - 1]
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

fn json_template(template: &str, vars: &HashMap<String, String>) -> bool {
    let zero = vars
        .keys()
        .map(|key| (key.clone(), "0".to_owned()))
        .collect::<HashMap<_, _>>();
    let probe = render(template, &zero, None);
    let probe = probe.trim();
    if probe.is_empty() || !(probe.starts_with('{') || probe.starts_with('[')) {
        return false;
    }
    serde_json::from_str::<serde_json::Value>(probe).is_ok()
}

fn render_json(template: &str, vars: &HashMap<String, String>) -> String {
    if json_template(template, vars) {
        render(template, vars, Some(json_escape))
    } else {
        render(template, vars, None)
    }
}

fn header_value(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character != '\t' && ((character as u32) < 0x20 || character == '\u{7f}') {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn json_content(headers: &[String]) -> bool {
    for header in headers {
        let Some((key, value)) = header.split_once(':') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("content-type") {
            continue;
        }
        let media_type = value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        return media_type.is_empty()
            || media_type == "application/json"
            || media_type.ends_with("+json")
            || media_type.contains('{');
    }
    true
}

#[derive(Debug, Default)]
struct CallbackConfig {
    url: String,
    method: String,
    headers: Vec<String>,
    body: String,
    success_content: Vec<String>,
}

impl CallbackConfig {
    fn validate(&self) -> Result<(), ProviderError> {
        if !url_valid(&self.url) {
            return Err(ProviderError::Other("Webhook 地址无效".to_owned()));
        }
        let method = self.method.to_ascii_uppercase();
        if !matches!(
            method.as_str(),
            "" | "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
        ) {
            return Err(ProviderError::Other(format!(
                "不支持的 Webhook 方法 {:?}",
                self.method
            )));
        }
        for header in &self.headers {
            let Some((key, _)) = header.split_once(':') else {
                return Err(ProviderError::Other(format!(
                    "请求头格式应为 Key: Value，实际 {:?}",
                    header
                )));
            };
            if key.trim().is_empty() {
                return Err(ProviderError::Other(format!(
                    "请求头格式应为 Key: Value，实际 {:?}",
                    header
                )));
            }
        }
        Ok(())
    }
}

// ---- GoDaddy ----

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GodaddyRecord {
    data: String,
    ttl: i32,
}

pub struct GoDaddy {
    key: String,
    secret: String,
    endpoint: String,
}

impl GoDaddy {
    fn authorization(&self) -> String {
        format!("sso-key {}:{}", self.key, self.secret)
    }

    fn records_path(&self, record: &Record) -> String {
        format!(
            "{}/v1/domains/{}/{}/{}",
            self.endpoint,
            record.zone,
            record.r#type,
            path_escape(&record.rr())
        )
    }

    fn request(
        &self,
        method: &str,
        path: String,
        body: Option<&serde_json::Value>,
        content_type: bool,
    ) -> Request {
        let mut request = Request::new(method, path).header("Authorization", self.authorization());
        if content_type {
            request = request.header("Content-Type", "application/json");
        }
        if let Some(body) = body {
            request = request.body(serde_json::to_vec(body).unwrap_or_default());
        }
        request
    }

    fn fetch_records(
        &self,
        client: &dyn Client,
        path: String,
    ) -> Result<Vec<GodaddyRecord>, ProviderError> {
        let mut records = Vec::new();
        let request = self.request("GET", path, None, true);
        do_json(client, request, Some(&mut records)).map_err(|error| prefixed("GoDaddy", error))?;
        Ok(records)
    }
}

impl Provider for GoDaddy {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let path = self.records_path(record);
        let mut current: Vec<GodaddyRecord> = Vec::new();
        let request = self.request("GET", path.clone(), None, false);
        do_json(client, request, Some(&mut current)).map_err(|error| prefixed("GoDaddy", error))?;
        if current.len() == 1
            && current[0].data == record.value
            && (record.ttl == 0 || current[0].ttl == record.ttl)
        {
            return Ok(ACTION_UNCHANGED.to_owned());
        }
        let ttl = if record.ttl < 600 { 600 } else { record.ttl };
        let payload = serde_json::json!([{"data": record.value, "ttl": ttl}]);
        let request = self.request("PUT", path, Some(&payload), true);
        do_json::<()>(client, request, None).map_err(|error| prefixed("GoDaddy", error))?;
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
        let current = self.fetch_records(client, self.records_path(record))?;
        if current.is_empty() {
            return Ok(Vec::new());
        }
        let values = current.into_iter().map(|item| item.data).collect();
        Ok(vec![RemoteRecord {
            values,
            ..RemoteRecord::default()
        }])
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        record: &Record,
        _remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        let request = self.request("DELETE", self.records_path(record), None, true);
        do_json::<()>(client, request, None).map_err(|error| prefixed("GoDaddy", error))
    }
}

// ---- Porkbun ----

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PorkbunRecord {
    id: String,
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    content: String,
    ttl: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PorkbunResp {
    status: String,
    message: String,
    records: Vec<PorkbunRecord>,
}

pub struct Porkbun {
    key: String,
    secret: String,
    endpoint: String,
}

impl Porkbun {
    fn post(
        &self,
        client: &dyn Client,
        path: &str,
        extra: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Result<PorkbunResp, ProviderError> {
        let mut body = serde_json::Map::new();
        body.insert(
            "apikey".to_owned(),
            serde_json::Value::String(self.key.clone()),
        );
        body.insert(
            "secretapikey".to_owned(),
            serde_json::Value::String(self.secret.clone()),
        );
        if let Some(extra) = extra {
            for (key, value) in extra {
                body.insert(key.clone(), value.clone());
            }
        }
        let request = Request::new("POST", format!("{}{}", self.endpoint, path))
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&serde_json::Value::Object(body)).unwrap_or_default());
        let response = client.execute(&request)?;
        if !(200..300).contains(&response.status) {
            if let Ok(parsed) = serde_json::from_slice::<PorkbunResp>(&response.body) {
                if !parsed.message.is_empty() {
                    return Err(ProviderError::Other(format!("Porkbun: {}", parsed.message)));
                }
            }
            return Err(HttpError {
                status: response.status,
                body: String::from_utf8_lossy(&response.body).into_owned(),
            }
            .into());
        }
        let mut out = PorkbunResp::default();
        if !response.body.is_empty() {
            out = serde_json::from_slice(&response.body).map_err(|error| {
                ProviderError::Other(format!(
                    "解析响应失败: {error}: {}",
                    truncate(&String::from_utf8_lossy(&response.body), 300)
                ))
            })?;
        }
        if out.status != "SUCCESS" {
            return Err(ProviderError::Other(format!("Porkbun: {}", out.message)));
        }
        Ok(out)
    }

    fn find(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<PorkbunRecord>, ProviderError> {
        let path = format!("/dns/retrieveByNameType{}", porkbun_name_type_path(record));
        let current = self.post(client, &path, None)?;
        if !current.records.is_empty() {
            return Ok(current.records);
        }
        let all = self.post(client, &format!("/dns/retrieve/{}", record.zone), None)?;
        let sub = porkbun_sub(record);
        let mut fqdn = record.zone.to_lowercase();
        if !sub.is_empty() {
            fqdn = format!("{sub}.{fqdn}");
        }
        let mut out = Vec::new();
        for item in all.records {
            if item.record_type.eq_ignore_ascii_case(&record.r#type)
                && item.name.trim_end_matches('.').to_lowercase() == fqdn.to_lowercase()
            {
                out.push(item);
            }
        }
        Ok(out)
    }
}

fn porkbun_sub(record: &Record) -> String {
    let sub = record.sub.trim().to_lowercase();
    if sub == "@" {
        String::new()
    } else {
        sub
    }
}

fn porkbun_name_type_path(record: &Record) -> String {
    let mut suffix = format!("/{}/{}", record.zone, record.r#type);
    let sub = porkbun_sub(record);
    if !sub.is_empty() {
        suffix.push('/');
        suffix.push_str(&path_escape(&sub));
    }
    suffix
}

fn porkbun_duplicate(error: &ProviderError) -> bool {
    error
        .to_string()
        .to_lowercase()
        .contains("name, type, and content already exists")
}

impl Provider for Porkbun {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let records = self.find(client, record)?;
        let ttl = if record.ttl < 600 { 600 } else { record.ttl };
        let ttl_text = ttl.to_string();
        if let Some(current) = records.first() {
            if crate::same_value(&record.r#type, &current.content, &record.value)
                && (record.ttl == 0 || current.ttl == ttl_text)
            {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            let mut extra = serde_json::Map::new();
            extra.insert(
                "content".to_owned(),
                serde_json::Value::String(record.value.clone()),
            );
            extra.insert("ttl".to_owned(), serde_json::Value::String(ttl_text));
            self.post(
                client,
                &format!("/dns/editByNameType{}", porkbun_name_type_path(record)),
                Some(&extra),
            )?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        let mut extra = serde_json::Map::new();
        extra.insert(
            "name".to_owned(),
            serde_json::Value::String(porkbun_sub(record)),
        );
        extra.insert(
            "type".to_owned(),
            serde_json::Value::String(record.r#type.clone()),
        );
        extra.insert(
            "content".to_owned(),
            serde_json::Value::String(record.value.clone()),
        );
        extra.insert("ttl".to_owned(), serde_json::Value::String(ttl_text));
        let result = self.post(
            client,
            &format!("/dns/create/{}", record.zone),
            Some(&extra),
        );
        if let Err(error) = result {
            if porkbun_duplicate(&error) {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            return Err(error);
        }
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let records = self.find(client, record)?;
        Ok(records
            .into_iter()
            .map(|item| RemoteRecord {
                id: item.id,
                values: vec![item.content],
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
        self.post(
            client,
            &format!("/dns/delete/{}/{}", record.zone, remote.id),
            None,
        )?;
        Ok(())
    }
}

// ---- dynv6 ----

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Dynv6Record {
    id: i64,
    name: String,
    #[serde(rename = "type")]
    record_type: String,
    data: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Dynv6Zone {
    id: i64,
    #[serde(rename = "ipv4address")]
    ipv4: String,
    #[serde(rename = "ipv6prefix")]
    ipv6: String,
}

pub struct Dynv6 {
    token: String,
    endpoint: String,
}

impl Dynv6 {
    fn request(&self, method: &str, path: String, body: Option<&serde_json::Value>) -> Request {
        let mut request = Request::new(method, format!("{}{}", self.endpoint, path))
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/json");
        if let Some(body) = body {
            request = request
                .header("Content-Type", "application/json")
                .body(serde_json::to_vec(body).unwrap_or_default());
        }
        request
    }

    fn do_raw<T: DeserializeOwned>(
        &self,
        client: &dyn Client,
        method: &str,
        path: String,
        body: Option<&serde_json::Value>,
        out: Option<&mut T>,
    ) -> Result<(), ProviderError> {
        do_json(client, self.request(method, path, body), out)
    }

    fn call<T: DeserializeOwned>(
        &self,
        client: &dyn Client,
        method: &str,
        path: String,
        body: Option<&serde_json::Value>,
        out: Option<&mut T>,
    ) -> Result<(), ProviderError> {
        self.do_raw(client, method, path, body, out)
            .map_err(|error| prefixed("dynv6", error))
    }

    fn zone_info_raw(&self, client: &dyn Client, zone: &str) -> Result<Dynv6Zone, ProviderError> {
        let mut parsed = Dynv6Zone::default();
        self.do_raw(
            client,
            "GET",
            format!("/zones/by-name/{zone}"),
            None,
            Some(&mut parsed),
        )?;
        Ok(parsed)
    }

    fn resolve_zone_info(
        &self,
        client: &dyn Client,
        zone_name: &str,
        sub: &str,
    ) -> Result<(Dynv6Zone, String), ProviderError> {
        let mut zone_name = zone_name.to_owned();
        let mut name = if sub == "@" {
            String::new()
        } else {
            sub.to_owned()
        };
        let mut first_error = None;
        loop {
            match self.zone_info_raw(client, &zone_name) {
                Ok(zone) => return Ok((zone, name)),
                Err(error) => {
                    let not_found =
                        matches!(&error, ProviderError::Http(http) if http.status == 404);
                    if first_error.is_none() {
                        first_error = Some(prefixed("dynv6", error));
                    }
                    if !not_found || name.is_empty() {
                        return Err(first_error.expect("刚刚写入过错误"));
                    }
                    if let Some(index) = name.rfind('.') {
                        zone_name = format!("{}.{}", &name[index + 1..], zone_name);
                        name = name[..index].to_owned();
                    } else {
                        zone_name = format!("{name}.{zone_name}");
                        name.clear();
                    }
                }
            }
        }
    }

    fn resolve_zone(
        &self,
        client: &dyn Client,
        zone_name: &str,
        sub: &str,
    ) -> Result<(String, String), ProviderError> {
        let (zone, name) = self.resolve_zone_info(client, zone_name, sub)?;
        Ok((format!("/zones/{}/records", zone.id), name))
    }

    fn sync_apex_records(
        &self,
        client: &dyn Client,
        path: &str,
        record: &Record,
    ) -> Result<bool, ProviderError> {
        let mut records: Vec<Dynv6Record> = Vec::new();
        self.call(client, "GET", path.to_owned(), None, Some(&mut records))?;
        let mut changed = false;
        for item in records {
            if (!item.name.is_empty() && item.name != "@")
                || item.record_type != record.r#type
                || dynv6_same_addr(&item.data, &record.value)
            {
                continue;
            }
            let body = serde_json::json!({"data": record.value});
            self.call::<()>(
                client,
                "PATCH",
                format!("{path}/{}", item.id),
                Some(&body),
                None,
            )?;
            changed = true;
        }
        Ok(changed)
    }
}

fn dynv6_same_addr(current: &str, want: &str) -> bool {
    let trimmed = current.trim();
    let current = trimmed.split('/').next().unwrap_or(trimmed);
    let want_trimmed = want.trim();
    if let (Ok(left), Ok(right)) = (
        current.parse::<std::net::IpAddr>(),
        want_trimmed.parse::<std::net::IpAddr>(),
    ) {
        return crate::same_value("A", &left.to_string(), &right.to_string());
    }
    current == want
}

impl Provider for Dynv6 {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let (zone, name) = self.resolve_zone_info(client, &record.zone, &record.sub)?;
        let zone_path = format!("/zones/{}", zone.id);
        if name.is_empty() && (record.r#type == "A" || record.r#type == "AAAA") {
            let (current, field) = if record.r#type == "AAAA" {
                (zone.ipv6, "ipv6prefix")
            } else {
                (zone.ipv4, "ipv4address")
            };
            let mut action = ACTION_UNCHANGED.to_owned();
            if !dynv6_same_addr(&current, &record.value) {
                let mut body = serde_json::Map::new();
                body.insert(
                    field.to_owned(),
                    serde_json::Value::String(record.value.clone()),
                );
                let body = serde_json::Value::Object(body);
                self.call::<()>(client, "PATCH", zone_path.clone(), Some(&body), None)?;
                action = ACTION_UPDATED.to_owned();
            }
            let changed =
                self.sync_apex_records(client, &format!("{zone_path}/records"), record)?;
            if changed {
                action = ACTION_UPDATED.to_owned();
            }
            return Ok(action);
        }
        let path = format!("{zone_path}/records");
        let mut records: Vec<Dynv6Record> = Vec::new();
        self.call(client, "GET", path.clone(), None, Some(&mut records))?;
        for item in records {
            if item.name != name || item.record_type != record.r#type {
                continue;
            }
            if item.data == record.value {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            let body = serde_json::json!({"data": record.value});
            self.call::<()>(
                client,
                "PATCH",
                format!("{path}/{}", item.id),
                Some(&body),
                None,
            )?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        let body = serde_json::json!({"name": name, "type": record.r#type, "data": record.value});
        self.call::<()>(client, "POST", path, Some(&body), None)?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let (path, name) = self.resolve_zone(client, &record.zone, &record.rr())?;
        let mut records: Vec<Dynv6Record> = Vec::new();
        self.call(client, "GET", path.clone(), None, Some(&mut records))?;
        let mut out = Vec::new();
        for item in records {
            if item.record_type == record.r#type && item.name == name {
                out.push(RemoteRecord {
                    id: item.id.to_string(),
                    scope: path.clone(),
                    values: vec![item.data],
                    ..RemoteRecord::default()
                });
            }
        }
        Ok(out)
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        _record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        self.call::<()>(
            client,
            "DELETE",
            format!("{}/{}", remote.scope, remote.id),
            None,
            None,
        )
    }
}

// ---- DuckDNS ----

pub struct DuckDns {
    token: String,
    endpoint: String,
}

impl Provider for DuckDns {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let domain = record
            .fqdn()
            .strip_suffix(".duckdns.org")
            .unwrap_or(&record.fqdn())
            .to_owned();
        let address_key = if record.r#type == "AAAA" {
            "ipv6"
        } else {
            "ip"
        };
        let query = query_encode(&[
            ("domains".to_owned(), domain),
            ("token".to_owned(), self.token.clone()),
            (address_key.to_owned(), record.value.clone()),
        ]);
        let request = Request::new("GET", format!("{}?{}", self.endpoint, query));
        let response = client.execute(&request)?;
        let body = &response.body[..response.body.len().min(1024)];
        let trimmed = String::from_utf8_lossy(body).trim().to_owned();
        if trimmed != "OK" {
            return Err(ProviderError::Other(format!("DuckDNS 返回 {trimmed:?}")));
        }
        Ok(ACTION_UPDATED.to_owned())
    }
}

// ---- 自定义回调 ----

pub struct Callback {
    config: CallbackConfig,
    id: String,
    secret: String,
}

impl Callback {
    fn send(
        &self,
        client: &dyn Client,
        vars: &HashMap<String, String>,
    ) -> Result<(), ProviderError> {
        let method = if self.config.method.is_empty() {
            "GET".to_owned()
        } else {
            self.config.method.to_ascii_uppercase()
        };
        let target = render(
            self.config.url.trim(),
            vars,
            Some(query_escape as fn(&str) -> String),
        );
        let mut request = Request::new(method.as_str(), target).timeout(Duration::from_secs(20));
        let has_body = method != "GET" && !self.config.body.is_empty();
        if has_body {
            let text = if json_content(&self.config.headers) {
                render_json(&self.config.body, vars)
            } else {
                render(&self.config.body, vars, None)
            };
            request = request.body(text.into_bytes());
        }
        for header in &self.config.headers {
            let Some((key, value)) = header.split_once(':') else {
                continue;
            };
            let key = key.trim();
            if key.is_empty() {
                continue;
            }
            request = request.header(key, header_value(&render(value.trim(), vars, None)));
        }
        if has_body
            && !request
                .headers
                .iter()
                .any(|(key, _)| key.eq_ignore_ascii_case("content-type"))
        {
            request = request.header("Content-Type", "application/json");
        }
        let response = client.execute(&request)?;
        let body = &response.body[..response.body.len().min(64 << 10)];
        let text = String::from_utf8_lossy(body);
        if !(200..300).contains(&response.status) {
            return Err(ProviderError::Other(format!(
                "HTTP {}: {}",
                response.status,
                truncate(&text, 200)
            )));
        }
        if !self.config.success_content.is_empty()
            && !self
                .config
                .success_content
                .iter()
                .any(|marker| !marker.is_empty() && text.contains(marker))
        {
            return Err(ProviderError::Other(format!(
                "响应中未包含成功标识: {}",
                truncate(&text, 200)
            )));
        }
        Ok(())
    }
}

impl Provider for Callback {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let ttl = if record.ttl <= 0 { 600 } else { record.ttl };
        let mut vars = HashMap::new();
        vars.insert("ip".to_owned(), record.value.clone());
        vars.insert("recordType".to_owned(), record.r#type.clone());
        vars.insert("domain".to_owned(), record.fqdn());
        vars.insert("subDomain".to_owned(), record.rr());
        vars.insert("zone".to_owned(), record.zone.clone());
        vars.insert("ttl".to_owned(), ttl.to_string());
        vars.insert("timestamp".to_owned(), unix_seconds().to_string());
        vars.insert("id".to_owned(), self.id.clone());
        vars.insert("secret".to_owned(), self.secret.clone());
        self.send(client, &vars).map_err(|error| match error {
            ProviderError::Transport(message) => {
                ProviderError::Transport(format!("回调失败: {message}"))
            }
            other => ProviderError::Other(format!("回调失败: {other}")),
        })?;
        Ok(ACTION_UPDATED.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    struct ScriptedClient {
        responses: Mutex<VecDeque<(u16, Vec<u8>)>>,
        requests: Mutex<Vec<Request>>,
    }

    impl ScriptedClient {
        fn new(responses: Vec<(u16, &'static [u8])>) -> Self {
            Self {
                responses: Mutex::new(
                    responses
                        .into_iter()
                        .map(|(status, body)| (status, body.to_vec()))
                        .collect(),
                ),
                requests: Mutex::new(Vec::new()),
            }
        }
    }

    impl Client for ScriptedClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            let (status, body) = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or((200, Vec::new()));
            Ok(Response { status, body })
        }
    }

    fn record() -> Record {
        Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "203.0.113.7".to_owned(),
            ttl: 0,
            ..Record::default()
        }
    }

    fn credentials(id: &str, secret: &str) -> Credentials {
        Credentials {
            id: id.to_owned(),
            secret: secret.to_owned(),
            ..Credentials::default()
        }
    }

    #[test]
    fn godaddy_uses_auth_header_and_minimum_ttl() {
        let client = ScriptedClient::new(vec![
            (200, br#"[{"data":"203.0.113.8","ttl":60}]"#),
            (200, br#""#),
        ]);
        let provider = GoDaddy {
            key: "key".to_owned(),
            secret: "secret".to_owned(),
            endpoint: "http://local".to_owned(),
        };
        assert_eq!(provider.upsert(&client, &record()).unwrap(), ACTION_UPDATED);
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests[0].method, "GET");
        assert_eq!(requests[0].url, "http://local/v1/domains/example.com/A/www");
        assert_eq!(
            requests[0].headers,
            vec![("Authorization".to_owned(), "sso-key key:secret".to_owned())]
        );
        assert_eq!(requests[1].method, "PUT");
        assert_eq!(
            String::from_utf8(requests[1].body.clone()).unwrap(),
            r#"[{"data":"203.0.113.7","ttl":600}]"#
        );
    }

    #[test]
    fn godaddy_delete_collects_all_values() {
        let client = ScriptedClient::new(vec![
            (
                200,
                br#"[{"data":"203.0.113.7","ttl":600},{"data":"203.0.113.8","ttl":600}]"#,
            ),
            (200, br#""#),
        ]);
        let provider = GoDaddy {
            key: "key".to_owned(),
            secret: "secret".to_owned(),
            endpoint: "http://local".to_owned(),
        };
        let found = provider.find_records(&client, &record()).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].values.len(), 2);
        provider
            .remove_record(&client, &record(), &found[0])
            .unwrap();
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests[1].method, "DELETE");
        assert_eq!(requests[1].url, requests[0].url);
    }

    #[test]
    fn porkbun_falls_back_to_list_and_treats_duplicate_as_unchanged() {
        let client = ScriptedClient::new(vec![
            (200, br#"{"status":"SUCCESS","records":[]}"#),
            (200, br#"{"status":"SUCCESS","records":[]}"#),
            (
                200,
                br#"{"status":"ERROR","message":"A DNS record with this name, type, and content already exists."}"#,
            ),
        ]);
        let provider = Porkbun {
            key: "key".to_owned(),
            secret: "secret".to_owned(),
            endpoint: "http://local".to_owned(),
        };
        assert_eq!(
            provider.upsert(&client, &record()).unwrap(),
            ACTION_UNCHANGED
        );
        let requests = client.requests.lock().unwrap();
        assert_eq!(
            requests[0].url,
            "http://local/dns/retrieveByNameType/example.com/A/www"
        );
        assert_eq!(requests[1].url, "http://local/dns/retrieve/example.com");
        assert_eq!(requests[2].url, "http://local/dns/create/example.com");
        let body: serde_json::Value = serde_json::from_slice(&requests[2].body).unwrap();
        assert_eq!(body["name"], "www");
        assert_eq!(body["ttl"], "600");
        assert_eq!(body["apikey"], "key");
    }

    #[test]
    fn porkbun_delete_uses_record_id() {
        let client = ScriptedClient::new(vec![
            (
                200,
                br#"{"status":"SUCCESS","records":[{"id":"42","name":"www.example.com","type":"A","content":"203.0.113.7","ttl":"600"}]}"#,
            ),
            (200, br#"{"status":"SUCCESS"}"#),
        ]);
        let provider = Porkbun {
            key: "key".to_owned(),
            secret: "secret".to_owned(),
            endpoint: "http://local".to_owned(),
        };
        let found = provider.find_records(&client, &record()).unwrap();
        assert_eq!(found[0].id, "42");
        provider
            .remove_record(&client, &record(), &found[0])
            .unwrap();
        assert_eq!(
            client.requests.lock().unwrap()[1].url,
            "http://local/dns/delete/example.com/42"
        );
    }

    #[test]
    fn dynv6_retries_zone_lookup_and_updates_apex_address() {
        let client = ScriptedClient::new(vec![
            (404, br#"{"error":"missing"}"#),
            (
                200,
                br#"{"id":7,"ipv4address":"203.0.113.8","ipv6prefix":""}"#,
            ),
            (200, br#""#),
            (
                200,
                br#"[{"id":9,"name":"@","type":"A","data":"203.0.113.8/24"}]"#,
            ),
            (200, br#""#),
        ]);
        let provider = Dynv6 {
            token: "token".to_owned(),
            endpoint: "http://local".to_owned(),
        };
        let target = Record {
            sub: "www".to_owned(),
            zone: "dynv6.net".to_owned(),
            ..record()
        };
        assert_eq!(provider.upsert(&client, &target).unwrap(), ACTION_UPDATED);
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests[0].url, "http://local/zones/by-name/dynv6.net");
        assert_eq!(requests[1].url, "http://local/zones/by-name/www.dynv6.net");
        assert_eq!(requests[2].method, "PATCH");
        assert_eq!(requests[2].url, "http://local/zones/7");
        assert_eq!(requests[3].url, "http://local/zones/7/records");
        assert_eq!(requests[4].url, "http://local/zones/7/records/9");
        assert_eq!(
            String::from_utf8(requests[2].body.clone()).unwrap(),
            r#"{"ipv4address":"203.0.113.7"}"#
        );
    }

    #[test]
    fn dynv6_compares_addresses_with_prefix_and_expanded_form() {
        assert!(dynv6_same_addr("2001:0db8::1/64", "2001:db8::1"));
        assert!(dynv6_same_addr("203.0.113.7", "203.0.113.7"));
        assert!(!dynv6_same_addr("203.0.113.8", "203.0.113.7"));
    }

    #[test]
    fn duckdns_sends_sorted_query_and_requires_ok() {
        let client = ScriptedClient::new(vec![(200, b"OK\n")]);
        let provider = DuckDns {
            token: "tok en".to_owned(),
            endpoint: "http://local/update".to_owned(),
        };
        assert_eq!(provider.upsert(&client, &record()).unwrap(), ACTION_UPDATED);
        let requests = client.requests.lock().unwrap();
        assert_eq!(
            requests[0].url,
            "http://local/update?domains=www.example.com&ip=203.0.113.7&token=tok+en"
        );
    }

    #[test]
    fn callback_renders_url_body_headers_and_success_marker() {
        let mut extra = HashMap::new();
        extra.insert(
            "url".to_owned(),
            "http://local/hook?domain={domain}&ttl={ttl}".to_owned(),
        );
        extra.insert("method".to_owned(), "post".to_owned());
        extra.insert(
            "headers".to_owned(),
            "X-IP: {ip}\nX-Unknown: {unknown}".to_owned(),
        );
        extra.insert("body".to_owned(), r#"{"ip":"{ip}","ttl":{ttl}}"#.to_owned());
        extra.insert("successContent".to_owned(), "done".to_owned());
        let credentials = Credentials {
            extra,
            ..credentials("cid", "sec")
        };
        let provider = callback_constructor(&credentials, None).unwrap();
        let client = ScriptedClient::new(vec![(200, b"accepted: done")]);
        assert_eq!(provider.upsert(&client, &record()).unwrap(), ACTION_UPDATED);
        let requests = client.requests.lock().unwrap();
        let request = &requests[0];
        assert_eq!(request.method, "POST");
        assert_eq!(
            request.url,
            "http://local/hook?domain=www.example.com&ttl=600"
        );
        assert_eq!(
            String::from_utf8(request.body.clone()).unwrap(),
            r#"{"ip":"203.0.113.7","ttl":600}"#
        );
        assert!(request
            .headers
            .iter()
            .any(|(key, value)| key == "X-IP" && value == "203.0.113.7"));
        assert!(request
            .headers
            .iter()
            .any(|(key, value)| key == "X-Unknown" && value == "{unknown}"));
    }

    #[test]
    fn callback_rejects_invalid_method_and_header() {
        let mut extra = HashMap::new();
        extra.insert("url".to_owned(), "http://local/hook".to_owned());
        extra.insert("method".to_owned(), "OPTIONS".to_owned());
        assert!(callback_constructor(
            &Credentials {
                extra,
                ..Credentials::default()
            },
            None
        )
        .is_err());

        let mut extra = HashMap::new();
        extra.insert("url".to_owned(), "http://local/hook".to_owned());
        extra.insert("headers".to_owned(), "BadHeader".to_owned());
        assert!(callback_constructor(
            &Credentials {
                extra,
                ..Credentials::default()
            },
            None
        )
        .is_err());
    }
}
