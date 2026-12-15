//! Amazon Route 53。请求使用 AWS Signature V4（服务 route53，区域固定 us-east-1）。

use crate::{
    format_utc, require_credentials, sha256_hex, truncate, unix_seconds, Client, Credentials,
    HttpError, Provider, ProviderError, Record, RemoteRecord, Request, Response, ACTION_CREATED,
    ACTION_UNCHANGED, ACTION_UPDATED,
};
use serde::{Deserialize, Serialize};
use url::Url;

const R53_VERSION: &str = "/2013-04-01";

pub fn register() -> Result<(), ProviderError> {
    crate::register("route53", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(new(credentials, endpoint)?))
}

fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Route53, ProviderError> {
    require_credentials(credentials, true, true)?;
    let trimmed = credentials
        .extra
        .get("hostedZoneId")
        .map(|value| value.trim())
        .unwrap_or("");
    let zone_id = trimmed
        .strip_prefix("/hostedzone/")
        .unwrap_or(trimmed)
        .to_owned();
    let endpoint = endpoint
        .filter(|value| !value.trim().is_empty())
        .unwrap_or("https://route53.amazonaws.com");
    Ok(Route53 {
        ak: credentials.id.clone(),
        sk: credentials.secret.clone(),
        zone_id,
        endpoint: endpoint.trim_end_matches('/').to_owned(),
    })
}

struct Route53 {
    ak: String,
    sk: String,
    zone_id: String,
    endpoint: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
struct R53Set {
    #[serde(default)]
    name: String,
    #[serde(default, rename = "Type")]
    r#type: String,
    #[serde(default, rename = "TTL")]
    ttl: i32,
    #[serde(default, rename = "Value")]
    values: Vec<String>,
}

fn hmac_bytes(key: &[u8], data: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC 接受任意长度密钥");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// RFC 3986 编码，与 Go `QueryEscape` 再替换 `+` 为 `%20` 的结果一致。
fn aws_escape(value: &str) -> String {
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

fn canonical_query(values: &[(&str, &str)]) -> String {
    let mut sorted = values.to_vec();
    sorted.sort_by(|left, right| left.0.cmp(right.0));
    sorted
        .iter()
        .map(|(key, value)| format!("{}={}", aws_escape(key), aws_escape(value)))
        .collect::<Vec<_>>()
        .join("&")
}

/// AWS SigV4 签名要素由请求形态决定，保持与 Go 实现一致的参数签名。
#[allow(clippy::too_many_arguments)]
fn sign_v4(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, &str)],
    payload: &[u8],
    ak: &str,
    sk: &str,
    region: &str,
    service: &str,
    timestamp: i64,
) -> String {
    let mut names = headers.iter().map(|(key, _)| *key).collect::<Vec<_>>();
    names.sort_unstable();
    let mut canonical_headers = String::new();
    for name in &names {
        let value = headers
            .iter()
            .find(|(key, _)| *key == *name)
            .map(|(_, value)| *value)
            .unwrap_or("");
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(value.trim());
        canonical_headers.push('\n');
    }
    let signed_headers = names.join(";");
    let payload_hash = sha256_hex(payload);
    let canonical =
        format!("{method}\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let amz_date = format_utc(timestamp, true);
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let mut key = hmac_bytes(format!("AWS4{sk}").as_bytes(), date.as_bytes());
    key = hmac_bytes(&key, region.as_bytes());
    key = hmac_bytes(&key, service.as_bytes());
    key = hmac_bytes(&key, b"aws4_request");
    let signature = hex::encode(hmac_bytes(&key, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

/// 返回 (是否闭合标签, 本地名, 标签起始位置, 标签结束后的位置, 自闭合)。
fn next_tag(text: &str, from: usize) -> Option<(bool, String, usize, usize, bool)> {
    let bytes = text.as_bytes();
    let mut index = from;
    while index + 1 < bytes.len() {
        if bytes[index] != b'<' {
            index += 1;
            continue;
        }
        let mut cursor = index + 1;
        let closing = if cursor < bytes.len() && bytes[cursor] == b'/' {
            cursor += 1;
            true
        } else {
            false
        };
        if cursor < bytes.len() && (bytes[cursor] == b'!' || bytes[cursor] == b'?') {
            index = cursor + 1;
            continue;
        }
        let name_start = cursor;
        while cursor < bytes.len()
            && !bytes[cursor].is_ascii_whitespace()
            && bytes[cursor] != b'>'
            && bytes[cursor] != b'/'
        {
            cursor += 1;
        }
        if name_start == cursor {
            index += 1;
            continue;
        }
        let raw = &text[name_start..cursor];
        let local = raw.rsplit(':').next().unwrap_or(raw).to_owned();
        while cursor < bytes.len() && bytes[cursor] != b'>' {
            cursor += 1;
        }
        if cursor >= bytes.len() {
            return None;
        }
        let self_closing = !closing && cursor > name_start && bytes[cursor - 1] == b'/';
        return Some((closing, local, index, cursor + 1, self_closing));
    }
    None
}

fn xml_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '&' {
            out.push(ch);
            continue;
        }
        let mut entity = String::new();
        let mut terminated = false;
        while let Some(&next) = chars.peek() {
            chars.next();
            if next == ';' {
                terminated = true;
                break;
            }
            entity.push(next);
            if entity.len() > 12 {
                break;
            }
        }
        if !terminated {
            out.push('&');
            out.push_str(&entity);
            continue;
        }
        match entity.as_str() {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            numeric if numeric.starts_with("#x") || numeric.starts_with("#X") => {
                if let Ok(code) = u32::from_str_radix(&numeric[2..], 16) {
                    if let Some(decoded) = char::from_u32(code) {
                        out.push(decoded);
                    }
                }
            }
            numeric if numeric.starts_with('#') => {
                if let Ok(code) = numeric[1..].parse::<u32>() {
                    if let Some(decoded) = char::from_u32(code) {
                        out.push(decoded);
                    }
                }
            }
            other => {
                out.push('&');
                out.push_str(other);
                out.push(';');
            }
        }
    }
    out
}

fn xml_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&#34;"),
            '\'' => escaped.push_str("&#39;"),
            '\t' => escaped.push_str("&#x9;"),
            '\n' => escaped.push_str("&#xA;"),
            '\r' => escaped.push_str("&#xD;"),
            other if (other as u32) < 0x20 => escaped.push('\u{fffd}'),
            other => escaped.push(other),
        }
    }
    escaped
}

fn xml_find(text: &str, name: &str) -> Option<String> {
    let mut from = 0;
    while let Some((closing, local, _start, after, self_closing)) = next_tag(text, from) {
        from = after;
        if closing || self_closing || local != name {
            continue;
        }
        let content_start = after;
        let content_end;
        let mut cursor = after;
        let mut depth = 1usize;
        loop {
            let (is_close, tag, tag_start, next, self_close) = next_tag(text, cursor)?;
            cursor = next;
            if self_close || tag != local {
                continue;
            }
            if is_close {
                depth -= 1;
                if depth == 0 {
                    content_end = tag_start;
                    break;
                }
            } else {
                depth += 1;
            }
        }
        return Some(xml_unescape(&text[content_start..content_end]));
    }
    None
}

fn xml_blocks(text: &str, name: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut from = 0;
    while let Some((closing, local, _start, after, self_closing)) = next_tag(text, from) {
        from = after;
        if closing || self_closing || local != name {
            continue;
        }
        let content_start = after;
        let mut content_end = after;
        let mut cursor = after;
        let mut depth = 1usize;
        while let Some((is_close, tag, tag_start, next, self_close)) = next_tag(text, cursor) {
            cursor = next;
            if self_close || tag != local {
                continue;
            }
            if is_close {
                depth -= 1;
                if depth == 0 {
                    content_end = tag_start;
                    break;
                }
            } else {
                depth += 1;
            }
        }
        if depth == 0 {
            blocks.push(text[content_start..content_end].to_owned());
        }
    }
    blocks
}

fn xml_nodes(text: &str, name: &str) -> Vec<String> {
    xml_blocks(text, name)
        .into_iter()
        .map(|block| xml_unescape(&block))
        .collect()
}

fn xml_error(raw: &str) -> Option<(String, String)> {
    let code = xml_find(raw, "Code")?;
    if code.is_empty() {
        return None;
    }
    Some((code, xml_find(raw, "Message").unwrap_or_default()))
}

fn body_slice(response: &Response) -> &[u8] {
    let end = response.body.len().min(4 << 20);
    &response.body[..end]
}

fn parse_zones(raw: &str) -> Result<Vec<(String, String)>, ProviderError> {
    if raw.trim().is_empty() {
        return Err(ProviderError::Other(
            "Route 53: 解析响应失败: EOF".to_owned(),
        ));
    }
    Ok(xml_blocks(raw, "HostedZone")
        .into_iter()
        .map(|block| {
            (
                xml_find(&block, "Id").unwrap_or_default(),
                xml_find(&block, "Name").unwrap_or_default(),
            )
        })
        .collect())
}

fn parse_sets(raw: &str) -> Result<Vec<R53Set>, ProviderError> {
    if raw.trim().is_empty() {
        return Err(ProviderError::Other(
            "Route 53: 解析响应失败: EOF".to_owned(),
        ));
    }
    let mut sets = Vec::new();
    for block in xml_blocks(raw, "ResourceRecordSet") {
        let ttl_text = xml_find(&block, "TTL").unwrap_or_default();
        let ttl = if ttl_text.is_empty() {
            0
        } else {
            ttl_text.parse::<i32>().map_err(|error| {
                ProviderError::Other(format!(
                    "Route 53: 解析响应失败: TTL {error}: {}",
                    truncate(raw, 300)
                ))
            })?
        };
        sets.push(R53Set {
            name: xml_find(&block, "Name").unwrap_or_default(),
            r#type: xml_find(&block, "Type").unwrap_or_default(),
            ttl,
            values: xml_nodes(&block, "Value"),
        });
    }
    Ok(sets)
}

impl Route53 {
    fn call(
        &self,
        client: &dyn Client,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Result<Response, ProviderError> {
        let canonical = canonical_query(query);
        let full = if canonical.is_empty() {
            format!("{}{}", self.endpoint, path)
        } else {
            format!("{}{}?{}", self.endpoint, path, canonical)
        };
        let parsed = Url::parse(&self.endpoint)
            .map_err(|error| ProviderError::Other(format!("Route 53: {error}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| ProviderError::Other("Route 53: 接口地址缺少主机".to_owned()))?
            .to_owned();
        let timestamp = unix_seconds();
        let amz_date = format_utc(timestamp, true);
        let payload_hash = sha256_hex(&body);
        let headers = [
            ("host", host.as_str()),
            ("x-amz-content-sha256", payload_hash.as_str()),
            ("x-amz-date", amz_date.as_str()),
        ];
        let authorization = sign_v4(
            method,
            path,
            &canonical,
            &headers,
            &body,
            &self.ak,
            &self.sk,
            "us-east-1",
            "route53",
            timestamp,
        );
        let mut request = Request::new(method, full)
            .header("X-Amz-Date", &amz_date)
            .header("X-Amz-Content-Sha256", &payload_hash)
            .header("Authorization", authorization);
        if !body.is_empty() {
            request = request.header("Content-Type", "text/xml");
        }
        let response = client.execute(&request.body(body))?;
        if !(200..300).contains(&response.status) {
            let raw = String::from_utf8_lossy(body_slice(&response));
            if let Some((code, message)) = xml_error(&raw) {
                return Err(ProviderError::Other(format!("Route 53: {code}: {message}")));
            }
            return Err(ProviderError::Http(HttpError {
                status: response.status,
                body: format!("Route 53: {}", truncate(&raw, 4 << 20)),
            }));
        }
        Ok(response)
    }

    fn hosted_zone(&self, client: &dyn Client, zone: &str) -> Result<String, ProviderError> {
        if !self.zone_id.is_empty() {
            return Ok(self.zone_id.clone());
        }
        let dnsname = format!("{zone}.");
        let response = self.call(
            client,
            "GET",
            &format!("{R53_VERSION}/hostedzonesbyname"),
            &[("dnsname", dnsname.as_str()), ("maxitems", "5")],
            Vec::new(),
        )?;
        let raw = String::from_utf8_lossy(body_slice(&response));
        for (id, name) in parse_zones(&raw)? {
            let name = name.strip_suffix('.').unwrap_or(&name);
            if name.eq_ignore_ascii_case(zone) {
                return Ok(id.strip_prefix("/hostedzone/").unwrap_or(&id).to_owned());
            }
        }
        Err(ProviderError::Other(format!(
            "Route 53 账号下未找到域名 {zone}"
        )))
    }

    fn get_set(
        &self,
        client: &dyn Client,
        zone_id: &str,
        fqdn: &str,
        kind: &str,
    ) -> Result<Option<R53Set>, ProviderError> {
        let name = format!("{fqdn}.");
        let response = self.call(
            client,
            "GET",
            &format!("{R53_VERSION}/hostedzone/{zone_id}/rrset"),
            &[("name", name.as_str()), ("type", kind), ("maxitems", "1")],
            Vec::new(),
        )?;
        let raw = String::from_utf8_lossy(body_slice(&response));
        for set in parse_sets(&raw)? {
            let returned = set.name.strip_suffix('.').unwrap_or(&set.name);
            let returned = returned.replace("\\052", "*");
            if returned.eq_ignore_ascii_case(fqdn) && set.r#type == kind {
                return Ok(Some(set));
            }
        }
        Ok(None)
    }

    // 参数与 Go 的 ChangeResourceRecordSets 请求字段一一对应，保持签名不变。
    #[allow(clippy::too_many_arguments)]
    fn change(
        &self,
        client: &dyn Client,
        zone_id: &str,
        action: &str,
        fqdn: &str,
        kind: &str,
        ttl: i32,
        values: &[String],
    ) -> Result<(), ProviderError> {
        let records = values
            .iter()
            .map(|value| {
                format!(
                    "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                    xml_escape(value)
                )
            })
            .collect::<Vec<_>>()
            .join("");
        let body = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?><ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeBatch><Changes><Change><Action>{action}</Action><ResourceRecordSet><Name>{}</Name><Type>{}</Type><TTL>{}</TTL><ResourceRecords>{}</ResourceRecords></ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"#,
            xml_escape(&format!("{fqdn}.")),
            kind,
            ttl,
            records
        );
        self.call(
            client,
            "POST",
            &format!("{R53_VERSION}/hostedzone/{zone_id}/rrset"),
            &[],
            body.into_bytes(),
        )?;
        Ok(())
    }
}

impl Provider for Route53 {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let zone_id = self.hosted_zone(client, &record.zone)?;
        let fqdn = record.fqdn();
        let current = self.get_set(client, &zone_id, &fqdn, &record.r#type)?;
        let ttl = if record.ttl <= 0 { 300 } else { record.ttl };
        if let Some(set) = &current {
            if set.values.len() == 1
                && set.values[0] == record.value
                && (record.ttl <= 0 || set.ttl == ttl)
            {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
        }
        self.change(
            client,
            &zone_id,
            "UPSERT",
            &fqdn,
            &record.r#type,
            ttl,
            std::slice::from_ref(&record.value),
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
        let zone_id = self.hosted_zone(client, &record.zone)?;
        let Some(current) = self.get_set(client, &zone_id, &record.fqdn(), &record.r#type)? else {
            return Ok(Vec::new());
        };
        Ok(vec![RemoteRecord {
            scope: zone_id,
            values: current.values,
            ttl: current.ttl,
            ..RemoteRecord::default()
        }])
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        self.change(
            client,
            &remote.scope,
            "DELETE",
            &record.fqdn(),
            &record.r#type,
            remote.ttl,
            &remote.values,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    struct FakeClient {
        requests: Mutex<Vec<Request>>,
    }

    impl FakeClient {
        fn new() -> Self {
            Self {
                requests: Mutex::new(Vec::new()),
            }
        }
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(request.clone());
            let body = if request.url.contains("/hostedzonesbyname") {
                br#"<ListHostedZonesResponse><HostedZones><HostedZone><Id>/hostedzone/Z123</Id><Name>example.com.</Name></HostedZone></HostedZones></ListHostedZonesResponse>"#.to_vec()
            } else if request.url.contains("/rrset") && request.method == "GET" {
                br#"<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>www.example.com.</Name><Type>A</Type><TTL>300</TTL><ResourceRecords><ResourceRecord><Value>203.0.113.7</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>"#.to_vec()
            } else {
                Vec::new()
            };
            Ok(Response { status: 200, body })
        }
    }

    fn credentials() -> Credentials {
        Credentials {
            id: "AKID".to_owned(),
            secret: "secret".to_owned(),
            extra: HashMap::new(),
        }
    }

    fn header<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
        request
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn canonical_query_sorts_and_escapes_like_sigv4() {
        assert_eq!(
            canonical_query(&[
                ("type", "A B"),
                ("name", "www.example.com."),
                ("maxitems", "1")
            ]),
            "maxitems=1&name=www.example.com.&type=A%20B"
        );
    }

    #[test]
    fn upsert_unchanged_checks_zone_and_rrset() {
        let client = FakeClient::new();
        let provider = new(&credentials(), None).unwrap();
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "203.0.113.7".to_owned(),
            ..Record::default()
        };
        assert_eq!(provider.upsert(&client, &record).unwrap(), ACTION_UNCHANGED);

        let requests = client.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        let rrset = &requests[1];
        assert!(rrset
            .url
            .contains("maxitems=1&name=www.example.com.&type=A"));
        let authorization = header(rrset, "Authorization").unwrap();
        assert!(authorization.contains("Credential=AKID/"));
        assert!(authorization.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"));
        assert!(header(rrset, "X-Amz-Date").is_some());
    }

    #[test]
    fn delete_uses_existing_record_set() {
        let client = FakeClient::new();
        let provider = new(&credentials(), None).unwrap();
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "203.0.113.7".to_owned(),
            ..Record::default()
        };
        assert_eq!(crate::delete(&client, &provider, &record).unwrap(), 1);

        let requests = client.requests.lock().unwrap();
        let change = requests
            .iter()
            .find(|request| request.method == "POST")
            .expect("变更请求");
        let body = String::from_utf8_lossy(&change.body);
        assert!(body.contains("<Action>DELETE</Action>"));
        assert!(body.contains("<Name>www.example.com.</Name>"));
        assert!(body.contains("<Value>203.0.113.7</Value>"));
        assert_eq!(header(change, "Content-Type"), Some("text/xml"));
    }
}
