//! 海外常用 DNS 服务商：DynDNS2 协议、Namecheap、Gandi、NS1 与 Bunny。
//! 对应 Go `internal/dnsprovider/more.go` 与 `delete.go` 中的同名实现。

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::simple::{do_json, path_escape, prefixed, query_encode, url_valid};
use crate::{
    base64_encode, require_credentials, truncate, Client, Credentials, HttpError, Provider,
    ProviderError, Record, RemoteRecord, Request, ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};

const DYNDNS2_ENDPOINT: &str = "https://dynupdate.no-ip.com/nic/update";
const NAMECHEAP_ENDPOINT: &str = "https://dynamicdns.park-your-domain.com/update";
const GANDI_ENDPOINT: &str = "https://api.gandi.net/v5/livedns";
const NS1_ENDPOINT: &str = "https://api.nsone.net/v1";
const BUNNY_ENDPOINT: &str = "https://api.bunny.net";

pub fn register() -> Result<(), ProviderError> {
    crate::register("dyndns2", false, dyndns2_constructor)?;
    crate::register("namecheap", false, namecheap_constructor)?;
    crate::register("gandi", true, gandi_constructor)?;
    crate::register("ns1", true, ns1_constructor)?;
    crate::register("bunny", true, bunny_constructor)?;
    Ok(())
}

fn json_bytes<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

fn is_zero(value: &i32) -> bool {
    *value == 0
}

fn dyndns2_constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, true, true)?;
    let configured = credentials
        .extra
        .get("server")
        .map(String::as_str)
        .map(str::trim)
        .filter(|server| !server.is_empty())
        .unwrap_or(DYNDNS2_ENDPOINT);
    if !url_valid(configured) {
        return Err(ProviderError::Other(
            "更新地址无效，需要 http(s):// 开头的完整地址".to_owned(),
        ));
    }
    Ok(Box::new(DynDns2 {
        user: credentials.id.clone(),
        pass: credentials.secret.clone(),
        endpoint: endpoint.unwrap_or(configured).to_owned(),
    }))
}

fn namecheap_constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, false, true)?;
    Ok(Box::new(Namecheap {
        password: credentials.secret.clone(),
        endpoint: endpoint.unwrap_or(NAMECHEAP_ENDPOINT).to_owned(),
    }))
}

fn gandi_constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, false, true)?;
    Ok(Box::new(Gandi {
        token: credentials.secret.clone(),
        endpoint: endpoint.unwrap_or(GANDI_ENDPOINT).to_owned(),
    }))
}

fn ns1_constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, false, true)?;
    Ok(Box::new(Ns1 {
        key: credentials.secret.clone(),
        endpoint: endpoint.unwrap_or(NS1_ENDPOINT).to_owned(),
    }))
}

fn bunny_constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    require_credentials(credentials, false, true)?;
    Ok(Box::new(Bunny {
        key: credentials.secret.clone(),
        endpoint: endpoint.unwrap_or(BUNNY_ENDPOINT).to_owned(),
    }))
}

// ---- DynDNS2 协议 ----

pub struct DynDns2 {
    user: String,
    pass: String,
    endpoint: String,
}

impl Provider for DynDns2 {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let query = query_encode(&[
            ("hostname".to_owned(), record.fqdn()),
            ("myip".to_owned(), record.value.clone()),
        ]);
        let credentials = format!("{}:{}", self.user, self.pass);
        let request = Request::new("GET", format!("{}?{}", self.endpoint, query))
            .header(
                "Authorization",
                format!("Basic {}", base64_encode(credentials.as_bytes())),
            )
            .header("User-Agent", "Gately");
        let response = client.execute(&request)?;
        let body = &response.body[..response.body.len().min(64 << 10)];
        let text = String::from_utf8_lossy(body).trim().to_owned();
        if response.status == 401 {
            return Err(ProviderError::Other("DynDNS2: 用户名或密码错误".to_owned()));
        }
        if text.starts_with("good") {
            return Ok(ACTION_UPDATED.to_owned());
        }
        if text.starts_with("nochg") {
            return Ok(ACTION_UNCHANGED.to_owned());
        }
        Err(ProviderError::Other(format!(
            "DynDNS2: {}",
            truncate(&text, 200)
        )))
    }
}

// ---- Namecheap Dynamic DNS ----

pub struct Namecheap {
    password: String,
    endpoint: String,
}

fn xml_text(raw: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let start = raw.find(&open)? + open.len();
    let close = format!("</{tag}>");
    let end = raw[start..].find(&close)? + start;
    Some(xml_unescape(&raw[start..end]))
}

fn xml_unescape(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        let Some(end) = after.find(';') else {
            out.push_str(after);
            return out;
        };
        let entity = &after[1..end];
        let decoded = match entity {
            "amp" => "&".to_owned(),
            "lt" => "<".to_owned(),
            "gt" => ">".to_owned(),
            "quot" => "\"".to_owned(),
            "apos" => "'".to_owned(),
            _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                u32::from_str_radix(&entity[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
                    .map(|character| character.to_string())
                    .unwrap_or_else(|| format!("&{entity};"))
            }
            _ if entity.starts_with('#') => entity[1..]
                .parse::<u32>()
                .ok()
                .and_then(char::from_u32)
                .map(|character| character.to_string())
                .unwrap_or_else(|| format!("&{entity};")),
            _ => format!("&{entity};"),
        };
        out.push_str(&decoded);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn namecheap_parse_error(raw: &str) -> ProviderError {
    ProviderError::Other(format!("Namecheap: 无法解析响应: {}", truncate(raw, 200)))
}

impl Provider for Namecheap {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        if record.r#type != "A" {
            return Err(ProviderError::Other(
                "Namecheap 动态 DNS 仅支持 A 记录（IPv4）".to_owned(),
            ));
        }
        let query = query_encode(&[
            ("host".to_owned(), record.rr()),
            ("domain".to_owned(), record.zone.clone()),
            ("password".to_owned(), self.password.clone()),
            ("ip".to_owned(), record.value.clone()),
        ]);
        let request = Request::new("GET", format!("{}?{}", self.endpoint, query));
        let response = client.execute(&request)?;
        let body = &response.body[..response.body.len().min(64 << 10)];
        let text = String::from_utf8_lossy(body).into_owned();
        if response.status != 200 {
            return Err(HttpError {
                status: response.status,
                body: text,
            }
            .into());
        }
        let count = xml_text(&text, "ErrCount")
            .ok_or_else(|| namecheap_parse_error(&text))?
            .trim()
            .parse::<i32>()
            .map_err(|_| namecheap_parse_error(&text))?;
        if count > 0 {
            let message = xml_text(&text, "Err1").unwrap_or_default();
            return Err(ProviderError::Other(format!("Namecheap: {message}")));
        }
        Ok(ACTION_UPDATED.to_owned())
    }
}

// ---- Gandi LiveDNS ----

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct GandiRRSet {
    #[serde(rename = "rrset_values")]
    values: Vec<String>,
    #[serde(rename = "rrset_ttl", skip_serializing_if = "is_zero")]
    ttl: i32,
}

pub struct Gandi {
    token: String,
    endpoint: String,
}

impl Gandi {
    fn call<T: DeserializeOwned + Default>(
        &self,
        client: &dyn Client,
        method: &str,
        zone: &str,
        rr: &str,
        record_type: &str,
        body: Option<&GandiRRSet>,
    ) -> Result<Option<T>, ProviderError> {
        let url = format!(
            "{}/domains/{}/records/{}/{}",
            self.endpoint,
            zone,
            path_escape(rr),
            record_type
        );
        let mut request = Request::new(method, url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Content-Type", "application/json");
        if let Some(body) = body {
            request = request.body(json_bytes(body));
        }
        let mut parsed = T::default();
        match do_json(client, request, Some(&mut parsed)) {
            Ok(()) => Ok(Some(parsed)),
            Err(error) => match error {
                ProviderError::Http(http) => {
                    if http.status == 404 && method == "GET" {
                        return Ok(None);
                    }
                    Err(prefixed("Gandi", ProviderError::Http(http)))
                }
                other => Err(other),
            },
        }
    }
}

impl Provider for Gandi {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let current: Option<GandiRRSet> = self.call(
            client,
            "GET",
            &record.zone,
            &record.rr(),
            &record.r#type,
            None,
        )?;
        let mut ttl = record.ttl;
        if ttl <= 0 {
            if let Some(ref set) = current {
                ttl = set.ttl;
            }
        }
        if ttl < 300 {
            ttl = 300;
        }
        if let Some(ref set) = current {
            if set.values.len() == 1
                && set.values[0] == record.value
                && (record.ttl == 0 || set.ttl == ttl)
            {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
        }
        let body = GandiRRSet {
            values: vec![record.value.clone()],
            ttl,
        };
        let _ = self.call::<GandiRRSet>(
            client,
            "PUT",
            &record.zone,
            &record.rr(),
            &record.r#type,
            Some(&body),
        )?;
        if current.is_none() {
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
        let current: Option<GandiRRSet> = self.call(
            client,
            "GET",
            &record.zone,
            &record.rr(),
            &record.r#type,
            None,
        )?;
        Ok(match current {
            None => Vec::new(),
            Some(set) => vec![RemoteRecord {
                values: set.values,
                ..RemoteRecord::default()
            }],
        })
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        record: &Record,
        _remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        let _: Option<GandiRRSet> = self.call(
            client,
            "DELETE",
            &record.zone,
            &record.rr(),
            &record.r#type,
            None,
        )?;
        Ok(())
    }
}

// ---- NS1 ----

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct Ns1Answer {
    answer: Vec<String>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct Ns1Record {
    #[serde(skip_serializing_if = "String::is_empty")]
    zone: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    domain: String,
    #[serde(rename = "type", skip_serializing_if = "String::is_empty")]
    record_type: String,
    #[serde(skip_serializing_if = "is_zero")]
    ttl: i32,
    answers: Vec<Ns1Answer>,
}

pub struct Ns1 {
    key: String,
    endpoint: String,
}

impl Ns1 {
    fn call<T: DeserializeOwned + Default>(
        &self,
        client: &dyn Client,
        method: &str,
        zone: &str,
        fqdn: &str,
        record_type: &str,
        body: Option<&Ns1Record>,
    ) -> Result<Option<T>, ProviderError> {
        let url = format!("{}/zones/{}/{}/{}", self.endpoint, zone, fqdn, record_type);
        let mut request = Request::new(method, url)
            .header("X-NSONE-Key", self.key.clone())
            .header("Content-Type", "application/json");
        if let Some(body) = body {
            request = request.body(json_bytes(body));
        }
        let mut parsed = T::default();
        match do_json(client, request, Some(&mut parsed)) {
            Ok(()) => Ok(Some(parsed)),
            Err(error) => match error {
                ProviderError::Http(http) => {
                    if http.status == 404 && method == "GET" {
                        return Ok(None);
                    }
                    Err(prefixed("NS1", ProviderError::Http(http)))
                }
                other => Err(other),
            },
        }
    }
}

impl Provider for Ns1 {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let fqdn = record.fqdn();
        let current: Option<Ns1Record> =
            self.call(client, "GET", &record.zone, &fqdn, &record.r#type, None)?;
        let ttl = if record.ttl <= 0 {
            if current.is_some() {
                60
            } else {
                3600
            }
        } else {
            record.ttl
        };
        let want = Ns1Record {
            zone: record.zone.clone(),
            domain: fqdn.clone(),
            record_type: record.r#type.clone(),
            ttl,
            answers: vec![Ns1Answer {
                answer: vec![record.value.clone()],
            }],
        };
        let Some(existing) = current else {
            let _ = self.call::<Ns1Record>(
                client,
                "PUT",
                &record.zone,
                &fqdn,
                &record.r#type,
                Some(&want),
            )?;
            return Ok(ACTION_CREATED.to_owned());
        };
        if existing.answers.len() == 1
            && existing.answers[0].answer.len() == 1
            && existing.answers[0].answer[0] == record.value
            && (record.ttl <= 0 || existing.ttl == record.ttl)
        {
            return Ok(ACTION_UNCHANGED.to_owned());
        }
        let update = Ns1Record {
            ttl,
            answers: want.answers,
            ..Ns1Record::default()
        };
        let _ = self.call::<Ns1Record>(
            client,
            "POST",
            &record.zone,
            &fqdn,
            &record.r#type,
            Some(&update),
        )?;
        Ok(ACTION_UPDATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let current: Option<Ns1Record> = self.call(
            client,
            "GET",
            &record.zone,
            &record.fqdn(),
            &record.r#type,
            None,
        )?;
        let Some(set) = current else {
            return Ok(Vec::new());
        };
        let values = set
            .answers
            .into_iter()
            .flat_map(|answer| answer.answer)
            .collect();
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
        let _: Option<Ns1Record> = self.call(
            client,
            "DELETE",
            &record.zone,
            &record.fqdn(),
            &record.r#type,
            None,
        )?;
        Ok(())
    }
}

// ---- Bunny DNS ----

const BUNNY_A: i32 = 0;
const BUNNY_AAAA: i32 = 1;
const BUNNY_TXT: i32 = 3;

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(default)]
struct BunnyRecord {
    #[serde(rename = "Id", skip_serializing_if = "Option::is_none")]
    id: Option<i64>,
    #[serde(rename = "Type")]
    record_type: i32,
    #[serde(rename = "Ttl")]
    ttl: i32,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "Name")]
    name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BunnyZoneList {
    #[serde(rename = "Items")]
    items: Vec<BunnyZoneItem>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BunnyZoneItem {
    #[serde(rename = "Id")]
    id: i64,
    #[serde(rename = "Domain")]
    domain: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct BunnyZoneDetail {
    #[serde(rename = "Records")]
    records: Vec<BunnyRecord>,
}

pub struct Bunny {
    key: String,
    endpoint: String,
}

impl Bunny {
    fn call<T: DeserializeOwned>(
        &self,
        client: &dyn Client,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        out: Option<&mut T>,
    ) -> Result<(), ProviderError> {
        let mut request = Request::new(method, format!("{}{}", self.endpoint, path))
            .header("AccessKey", self.key.clone())
            .header("Content-Type", "application/json");
        if let Some(body) = body {
            request = request.body(body);
        }
        do_json(client, request, out).map_err(|error| prefixed("Bunny", error))
    }

    fn zone(
        &self,
        client: &dyn Client,
        zone: &str,
    ) -> Result<(i64, Vec<BunnyRecord>), ProviderError> {
        let query = query_encode(&[("search".to_owned(), zone.to_owned())]);
        let mut list = BunnyZoneList::default();
        self.call(
            client,
            "GET",
            &format!("/dnszone?{query}"),
            None,
            Some(&mut list),
        )?;
        for item in list.items {
            if item.domain.to_lowercase() == zone.to_lowercase() {
                let mut detail = BunnyZoneDetail::default();
                self.call(
                    client,
                    "GET",
                    &format!("/dnszone/{}", item.id),
                    None,
                    Some(&mut detail),
                )?;
                return Ok((item.id, detail.records));
            }
        }
        Err(ProviderError::Other(format!(
            "Bunny 账号下未找到域名 {zone}"
        )))
    }
}

fn bunny_type(record_type: &str) -> Result<i32, ProviderError> {
    match record_type {
        "A" => Ok(BUNNY_A),
        "AAAA" => Ok(BUNNY_AAAA),
        "TXT" => Ok(BUNNY_TXT),
        other => Err(ProviderError::Other(format!(
            "Bunny 不支持记录类型 {other}"
        ))),
    }
}

fn bunny_name(sub: &str) -> String {
    if sub == "@" {
        String::new()
    } else {
        sub.to_owned()
    }
}

impl Provider for Bunny {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let record_type = bunny_type(&record.r#type)?;
        let (zone_id, records) = self.zone(client, &record.zone)?;
        let name = bunny_name(&record.rr());
        let mut ttl = if record.ttl <= 0 { 300 } else { record.ttl };
        let base = format!("/dnszone/{zone_id}/records");
        for item in records {
            if item.record_type != record_type || !item.name.eq_ignore_ascii_case(&name) {
                continue;
            }
            if record.ttl <= 0 && item.ttl > 0 {
                ttl = item.ttl;
            }
            if item.value == record.value && (record.ttl <= 0 || item.ttl == ttl) {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            let update = BunnyRecord {
                id: item.id,
                record_type,
                ttl,
                value: record.value.clone(),
                name,
            };
            self.call::<()>(
                client,
                "POST",
                &format!("{base}/{}", item.id.unwrap_or_default()),
                Some(json_bytes(&update)),
                None,
            )?;
            return Ok(ACTION_UPDATED.to_owned());
        }
        let create = BunnyRecord {
            id: None,
            record_type,
            ttl,
            value: record.value.clone(),
            name,
        };
        self.call::<()>(client, "PUT", &base, Some(json_bytes(&create)), None)?;
        Ok(ACTION_CREATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let record_type = bunny_type(&record.r#type)?;
        let (zone_id, records) = self.zone(client, &record.zone)?;
        let name = bunny_name(&record.rr());
        let mut out = Vec::new();
        for item in records {
            if item.record_type == record_type && item.name.eq_ignore_ascii_case(&name) {
                out.push(RemoteRecord {
                    id: item.id.unwrap_or_default().to_string(),
                    scope: zone_id.to_string(),
                    values: vec![item.value],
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
            &format!("/dnszone/{}/records/{}", remote.scope, remote.id),
            None,
            None,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        fn execute(&self, request: &Request) -> Result<crate::Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            let (status, body) = self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or((200, Vec::new()));
            Ok(crate::Response { status, body })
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

    #[test]
    fn dyndns2_uses_basic_auth_and_protocol_responses() {
        let client = ScriptedClient::new(vec![(200, b"good 203.0.113.7\n")]);
        let provider = DynDns2 {
            user: "user".to_owned(),
            pass: "pass".to_owned(),
            endpoint: "http://local/nic/update".to_owned(),
        };
        assert_eq!(provider.upsert(&client, &record()).unwrap(), ACTION_UPDATED);
        let requests = client.requests.lock().unwrap();
        assert_eq!(
            requests[0].url,
            "http://local/nic/update?hostname=www.example.com&myip=203.0.113.7"
        );
        assert!(requests[0]
            .headers
            .iter()
            .any(|(key, value)| key == "Authorization"
                && value == &format!("Basic {}", base64_encode(b"user:pass"))));
        assert!(requests[0]
            .headers
            .iter()
            .any(|(key, value)| key == "User-Agent" && value == "Gately"));
    }

    #[test]
    fn namecheap_parses_xml_error() {
        let client = ScriptedClient::new(vec![(
            200,
            br#"<interface><ErrCount>1</ErrCount><errors><Err1>wrong password</Err1></errors></interface>"#,
        )]);
        let provider = Namecheap {
            password: "secret".to_owned(),
            endpoint: "http://local/update".to_owned(),
        };
        let error = provider.upsert(&client, &record()).unwrap_err();
        assert_eq!(error.to_string(), "Namecheap: wrong password");
        assert_eq!(
            client.requests.lock().unwrap()[0].url,
            "http://local/update?domain=example.com&host=www&ip=203.0.113.7&password=secret"
        );
    }

    #[test]
    fn namecheap_rejects_non_a_records() {
        let client = ScriptedClient::new(Vec::new());
        let provider = Namecheap {
            password: "secret".to_owned(),
            endpoint: "http://local/update".to_owned(),
        };
        let target = Record {
            r#type: "AAAA".to_owned(),
            ..record()
        };
        assert!(provider.upsert(&client, &target).is_err());
        assert!(client.requests.lock().unwrap().is_empty());
    }

    #[test]
    fn gandi_updates_rrset_with_existing_ttl_and_deletes() {
        let client = ScriptedClient::new(vec![
            (200, br#"{"rrset_values":["203.0.113.8"],"rrset_ttl":900}"#),
            (200, br#""#),
            (200, br#"{"rrset_values":["203.0.113.7"],"rrset_ttl":900}"#),
            (200, br#""#),
        ]);
        let provider = Gandi {
            token: "token".to_owned(),
            endpoint: "http://local/v5/livedns".to_owned(),
        };
        assert_eq!(provider.upsert(&client, &record()).unwrap(), ACTION_UPDATED);
        let found = provider.find_records(&client, &record()).unwrap();
        assert_eq!(found[0].values, vec!["203.0.113.7"]);
        provider
            .remove_record(&client, &record(), &found[0])
            .unwrap();
        let requests = client.requests.lock().unwrap();
        assert_eq!(
            requests[0].url,
            "http://local/v5/livedns/domains/example.com/records/www/A"
        );
        assert_eq!(requests[1].method, "PUT");
        assert_eq!(
            String::from_utf8(requests[1].body.clone()).unwrap(),
            r#"{"rrset_values":["203.0.113.7"],"rrset_ttl":900}"#
        );
        assert_eq!(requests[3].method, "DELETE");
    }

    #[test]
    fn ns1_creates_with_default_ttl_and_updates_with_short_ttl() {
        let created = ScriptedClient::new(vec![(404, b"missing"), (200, br#"{}"#)]);
        let provider = Ns1 {
            key: "key".to_owned(),
            endpoint: "http://local/v1".to_owned(),
        };
        assert_eq!(
            provider.upsert(&created, &record()).unwrap(),
            ACTION_CREATED
        );
        let requests = created.requests.lock().unwrap();
        assert_eq!(
            requests[0].url,
            "http://local/v1/zones/example.com/www.example.com/A"
        );
        assert_eq!(requests[1].method, "PUT");
        assert_eq!(
            String::from_utf8(requests[1].body.clone()).unwrap(),
            r#"{"zone":"example.com","domain":"www.example.com","type":"A","ttl":3600,"answers":[{"answer":["203.0.113.7"]}]}"#
        );
        drop(requests);

        let updated = ScriptedClient::new(vec![
            (
                200,
                br#"{"ttl":120,"answers":[{"answer":["203.0.113.8"]}]}"#,
            ),
            (200, br#"{}"#),
        ]);
        assert_eq!(
            provider.upsert(&updated, &record()).unwrap(),
            ACTION_UPDATED
        );
        let requests = updated.requests.lock().unwrap();
        assert_eq!(requests[1].method, "POST");
        assert_eq!(
            String::from_utf8(requests[1].body.clone()).unwrap(),
            r#"{"ttl":60,"answers":[{"answer":["203.0.113.7"]}]}"#
        );
    }

    #[test]
    fn bunny_keeps_existing_ttl_and_uses_record_id_on_delete() {
        let client = ScriptedClient::new(vec![
            (200, br#"{"Items":[{"Id":5,"Domain":"EXAMPLE.COM"}]}"#),
            (
                200,
                br#"{"Records":[{"Id":11,"Type":0,"Ttl":900,"Value":"203.0.113.8","Name":"www"}]}"#,
            ),
            (200, br#""#),
            (200, br#"{"Items":[{"Id":5,"Domain":"example.com"}]}"#),
            (
                200,
                br#"{"Records":[{"Id":11,"Type":0,"Ttl":900,"Value":"203.0.113.7","Name":"WWW"}]}"#,
            ),
            (200, br#""#),
        ]);
        let provider = Bunny {
            key: "key".to_owned(),
            endpoint: "http://local".to_owned(),
        };
        assert_eq!(provider.upsert(&client, &record()).unwrap(), ACTION_UPDATED);
        let found = provider.find_records(&client, &record()).unwrap();
        assert_eq!(found[0].id, "11");
        provider
            .remove_record(&client, &record(), &found[0])
            .unwrap();
        let requests = client.requests.lock().unwrap();
        assert_eq!(requests[0].url, "http://local/dnszone?search=example.com");
        assert_eq!(requests[2].method, "POST");
        assert_eq!(requests[2].url, "http://local/dnszone/5/records/11");
        assert_eq!(
            String::from_utf8(requests[2].body.clone()).unwrap(),
            r#"{"Id":11,"Type":0,"Ttl":900,"Value":"203.0.113.7","Name":"www"}"#
        );
        assert_eq!(requests[5].method, "DELETE");
        assert_eq!(requests[5].url, "http://local/dnszone/5/records/11");
    }
}
