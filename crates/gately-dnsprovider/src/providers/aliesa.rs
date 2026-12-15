//! 阿里云 ESA（边缘安全加速 DNS，aliesa）：A/AAAA 合并为 `A/AAAA` 记录。

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::{
    ensure_success, format_utc, hmac_sha1_base64, require_credentials, same_value, truncate,
    unix_seconds, Client, Credentials, Provider, ProviderError, Record, RemoteRecord, Request,
    ACTION_CREATED, ACTION_UNCHANGED, ACTION_UPDATED,
};

const DEFAULT_ENDPOINT: &str = "https://esa.cn-hangzhou.aliyuncs.com";
const API_VERSION: &str = "2024-09-10";
const ADDR_TYPE: &str = "A/AAAA";
const DEFAULT_TTL: i32 = 600;
const MIN_TTL: i32 = 30;
const MAX_TTL: i32 = 86_400;
const PAGE_SIZE: usize = 500;
const MAX_PAGES: usize = 50;

pub fn register() -> Result<(), ProviderError> {
    crate::register("aliesa", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(AliEsa::new(credentials, endpoint)?))
}

pub struct AliEsa {
    id: String,
    secret: String,
    endpoint: String,
}

impl AliEsa {
    pub fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Self, ProviderError> {
        require_credentials(credentials, true, true)?;
        let endpoint = match endpoint {
            Some(value) => value.to_owned(),
            None => {
                let configured = credentials
                    .extra
                    .get("endpoint")
                    .map(String::as_str)
                    .unwrap_or("")
                    .trim();
                if configured.is_empty() {
                    DEFAULT_ENDPOINT.to_owned()
                } else {
                    let parsed = url::Url::parse(configured);
                    let valid = matches!(parsed, Ok(ref url) if url.scheme() == "https" && url.host_str().is_some_and(|host| !host.is_empty()));
                    if !valid {
                        return Err(ProviderError::Other(
                            "接口地址无效，需要 https:// 开头的完整地址".to_owned(),
                        ));
                    }
                    configured.to_owned()
                }
            }
        };
        Ok(Self {
            id: credentials.id.clone(),
            secret: credentials.secret.clone(),
            endpoint,
        })
    }

    fn call<T: DeserializeOwned + Default>(
        &self,
        client: &dyn Client,
        method: &str,
        action: &str,
        params: &BTreeMap<String, String>,
        parse: bool,
    ) -> Result<T, ProviderError> {
        let mut all = BTreeMap::new();
        all.insert("Format".to_owned(), "JSON".to_owned());
        all.insert("Version".to_owned(), API_VERSION.to_owned());
        all.insert("AccessKeyId".to_owned(), self.id.clone());
        all.insert("SignatureMethod".to_owned(), "HMAC-SHA1".to_owned());
        all.insert("SignatureVersion".to_owned(), "1.0".to_owned());
        all.insert("SignatureNonce".to_owned(), nonce_hex());
        all.insert("Timestamp".to_owned(), format_utc(unix_seconds(), false));
        all.insert("Action".to_owned(), action.to_owned());
        for (key, value) in params {
            all.insert(key.clone(), value.clone());
        }
        let query = esa_sign(method, &all, &self.secret);
        let url = format!("{}/?{}", self.endpoint.trim_end_matches('/'), query);
        let response = client
            .execute(&Request::new(method, url))
            .map_err(|error| ProviderError::Other(format!("阿里云 ESA {action}: {error}")))?;
        if !(200..300).contains(&response.status) {
            if let Ok(api_error) = serde_json::from_slice::<EsaError>(&response.body) {
                if !api_error.code.is_empty() {
                    return Err(ProviderError::Other(format!(
                        "阿里云 ESA {action}: {} ({})",
                        api_error.message, api_error.code
                    )));
                }
            }
            match ensure_success(&response) {
                Ok(()) => unreachable!(),
                Err(error) => {
                    return Err(ProviderError::Other(format!(
                        "阿里云 ESA {action}: {error}"
                    )))
                }
            }
        }
        if !parse || response.body.is_empty() {
            return Ok(T::default());
        }
        serde_json::from_slice(&response.body).map_err(|error| {
            ProviderError::Other(format!(
                "阿里云 ESA {action}: 解析响应失败: {error}: {}",
                truncate(&String::from_utf8_lossy(&response.body), 300)
            ))
        })
    }

    fn site(&self, client: &dyn Client, zone: &str) -> Result<EsaSite, ProviderError> {
        let name = zone.trim().trim_end_matches('.');
        for page in 1..=MAX_PAGES {
            let mut params = BTreeMap::new();
            params.insert("SiteName".to_owned(), name.to_owned());
            params.insert("PageNumber".to_owned(), page.to_string());
            params.insert("PageSize".to_owned(), PAGE_SIZE.to_string());
            let response: EsaSites = self.call(client, "GET", "ListSites", &params, true)?;
            for site in &response.sites {
                if site.site_name.eq_ignore_ascii_case(name) {
                    return Ok(site.clone());
                }
            }
            if response.sites.len() < PAGE_SIZE || page * PAGE_SIZE >= response.total_count {
                break;
            }
        }
        Err(ProviderError::Other(format!(
            "阿里云 ESA 账号下未找到站点 {zone}"
        )))
    }

    fn list_records(
        &self,
        client: &dyn Client,
        site_id: i64,
        fqdn: &str,
        typ: &str,
    ) -> Result<Vec<EsaRecord>, ProviderError> {
        let mut out = Vec::new();
        for page in 1..=MAX_PAGES {
            let mut params = BTreeMap::new();
            params.insert("SiteId".to_owned(), site_id.to_string());
            params.insert("RecordName".to_owned(), fqdn.to_owned());
            params.insert("Type".to_owned(), typ.to_owned());
            params.insert("PageNumber".to_owned(), page.to_string());
            params.insert("PageSize".to_owned(), PAGE_SIZE.to_string());
            let response: EsaRecords = self.call(client, "GET", "ListRecords", &params, true)?;
            let page_count = response.records.len();
            for rec in response.records {
                let type_ok = rec.record_type.is_empty()
                    || rec.record_type == typ
                    || (typ == ADDR_TYPE && (rec.record_type == "A" || rec.record_type == "AAAA"));
                if rec.record_name.eq_ignore_ascii_case(fqdn) && type_ok {
                    out.push(rec);
                }
            }
            if page_count < PAGE_SIZE || page * PAGE_SIZE >= response.total_count {
                break;
            }
        }
        Ok(out)
    }

    fn create_record(
        &self,
        client: &dyn Client,
        site: &EsaSite,
        fqdn: &str,
        typ: &str,
        value: &str,
        ttl: i32,
    ) -> Result<(), ProviderError> {
        let mut params = BTreeMap::new();
        params.insert("SiteId".to_owned(), site.site_id.to_string());
        params.insert("RecordName".to_owned(), fqdn.to_owned());
        params.insert("Type".to_owned(), typ.to_owned());
        params.insert("Data".to_owned(), esa_data(value));
        params.insert("Ttl".to_owned(), ttl.to_string());
        if typ == ADDR_TYPE && site.access_type.eq_ignore_ascii_case("CNAME") {
            params.insert("Proxied".to_owned(), "true".to_owned());
            params.insert("BizName".to_owned(), "web".to_owned());
        }
        let _: () = self.call(client, "POST", "CreateRecord", &params, false)?;
        Ok(())
    }

    fn update_record(
        &self,
        client: &dyn Client,
        id: i64,
        typ: &str,
        value: &str,
        ttl: i32,
    ) -> Result<(), ProviderError> {
        let mut params = BTreeMap::new();
        params.insert("RecordId".to_owned(), id.to_string());
        params.insert("Type".to_owned(), typ.to_owned());
        params.insert("Data".to_owned(), esa_data(value));
        params.insert("Ttl".to_owned(), ttl.to_string());
        let _: () = self.call(client, "POST", "UpdateRecord", &params, false)?;
        Ok(())
    }

    fn delete_record(&self, client: &dyn Client, id: i64) -> Result<(), ProviderError> {
        let mut params = BTreeMap::new();
        params.insert("RecordId".to_owned(), id.to_string());
        let _: () = self.call(client, "POST", "DeleteRecord", &params, false)?;
        Ok(())
    }
}

impl Provider for AliEsa {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let site = self.site(client, &record.zone)?;
        let typ = esa_type(&record.r#type);
        let recs = self.list_records(client, site.site_id, &record.fqdn(), &typ)?;
        let mut ttl = esa_ttl(record.ttl);
        if recs.is_empty() {
            if ttl == 0 {
                ttl = DEFAULT_TTL;
            }
            self.create_record(client, &site, &record.fqdn(), &typ, &record.value, ttl)?;
            return Ok(ACTION_CREATED.to_owned());
        }
        let rec = &recs[0];
        let same;
        let mut value = record.value.clone();
        if typ == ADDR_TYPE {
            let want_v6 = record.r#type == "AAAA";
            let mut keep = Vec::new();
            let mut current = Vec::new();
            for item in esa_split(&rec.data.value) {
                if esa_is_v6(&item) == want_v6 {
                    current.push(item);
                } else {
                    keep.push(item);
                }
            }
            same = current.len() == 1 && esa_same_ip(&current[0], &record.value);
            keep.push(record.value.clone());
            value = esa_join(&keep);
        } else {
            same = same_value(&record.r#type, &rec.data.value, &record.value);
        }
        if same && (ttl == 0 || rec.ttl == ttl) {
            return Ok(ACTION_UNCHANGED.to_owned());
        }
        if ttl == 0 {
            ttl = rec.ttl;
            if ttl <= 0 {
                ttl = DEFAULT_TTL;
            }
        }
        self.update_record(client, rec.record_id, &typ, &value, ttl)?;
        Ok(ACTION_UPDATED.to_owned())
    }

    fn find_records(
        &self,
        client: &dyn Client,
        record: &Record,
    ) -> Result<Vec<RemoteRecord>, ProviderError> {
        let site = self.site(client, &record.zone)?;
        let recs = self.list_records(
            client,
            site.site_id,
            &record.fqdn(),
            &esa_type(&record.r#type),
        )?;
        let mut out = Vec::new();
        for rec in recs {
            let mut values = esa_split(&rec.data.value);
            if esa_type(&record.r#type) == ADDR_TYPE {
                values.retain(|value| esa_is_v6(value) == (record.r#type == "AAAA"));
            } else {
                values = vec![rec.data.value.clone()];
            }
            if values.is_empty() {
                continue;
            }
            out.push(RemoteRecord {
                id: rec.record_id.to_string(),
                scope: site.site_id.to_string(),
                values,
                ttl: rec.ttl,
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
        let id = remote.id.parse::<i64>().unwrap_or(0);
        if esa_type(&record.r#type) != ADDR_TYPE {
            return self.delete_record(client, id);
        }
        let site_id = remote.scope.parse::<i64>().unwrap_or(0);
        let recs = self.list_records(client, site_id, &record.fqdn(), ADDR_TYPE)?;
        for cur in recs {
            if cur.record_id != id {
                continue;
            }
            let mut remain = Vec::new();
            for value in esa_split(&cur.data.value) {
                if esa_is_v6(&value) == (record.r#type == "AAAA")
                    && esa_same_ip(&value, &record.value)
                {
                    continue;
                }
                remain.push(value);
            }
            if remain.is_empty() {
                return self.delete_record(client, id);
            }
            let mut ttl = cur.ttl;
            if ttl <= 0 {
                ttl = DEFAULT_TTL;
            }
            return self.update_record(client, id, ADDR_TYPE, &esa_join(&remain), ttl);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct EsaSite {
    #[serde(rename = "SiteId")]
    site_id: i64,
    #[serde(rename = "SiteName")]
    site_name: String,
    #[serde(rename = "AccessType")]
    access_type: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct EsaData {
    #[serde(rename = "Value")]
    value: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct EsaRecord {
    #[serde(rename = "RecordId")]
    record_id: i64,
    #[serde(rename = "RecordName")]
    record_name: String,
    #[serde(rename = "RecordType")]
    record_type: String,
    #[serde(rename = "Ttl")]
    ttl: i32,
    #[serde(rename = "Data")]
    data: EsaData,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct EsaSites {
    #[serde(rename = "TotalCount")]
    total_count: usize,
    #[serde(rename = "Sites")]
    sites: Vec<EsaSite>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct EsaRecords {
    #[serde(rename = "TotalCount")]
    total_count: usize,
    #[serde(rename = "Records")]
    records: Vec<EsaRecord>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct EsaError {
    #[serde(rename = "Code")]
    code: String,
    #[serde(rename = "Message")]
    message: String,
}

fn nonce_hex() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    hex::encode(&nanos.to_be_bytes()[4..16])
}

fn esa_percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// 写操作参与签名的 HTTP 方法是 POST，读取是 GET。
fn esa_sign(method: &str, params: &BTreeMap<String, String>, secret: &str) -> String {
    let canonical = params
        .iter()
        .map(|(key, value)| format!("{}={}", esa_percent_encode(key), esa_percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("{}&%2F&{}", method, esa_percent_encode(&canonical));
    let signature = hmac_sha1_base64(format!("{secret}&").as_bytes(), string_to_sign.as_bytes());
    format!("{canonical}&Signature={}", esa_percent_encode(&signature))
}

fn esa_type(typ: &str) -> String {
    if typ == "A" || typ == "AAAA" {
        ADDR_TYPE.to_owned()
    } else {
        typ.to_owned()
    }
}

fn esa_ttl(ttl: i32) -> i32 {
    if ttl <= 1 {
        0
    } else {
        ttl.clamp(MIN_TTL, MAX_TTL)
    }
}

fn esa_split(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn esa_is_v6(value: &str) -> bool {
    value.contains(':')
}

fn esa_same_ip(left: &str, right: &str) -> bool {
    use std::net::IpAddr;
    use std::str::FromStr;
    let left = left.trim();
    let right = right.trim();
    match (IpAddr::from_str(left), IpAddr::from_str(right)) {
        (Ok(a), Ok(b)) => a == b,
        _ => left.eq_ignore_ascii_case(right),
    }
}

fn esa_join(values: &[String]) -> String {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for value in values {
        if esa_is_v6(value) {
            v6.push(value.clone());
        } else {
            v4.push(value.clone());
        }
    }
    v4.extend(v6);
    v4.join(",")
}

fn esa_data(value: &str) -> String {
    serde_json::json!({ "Value": value }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;
    use std::sync::Mutex;

    #[test]
    fn signature_depends_on_method_and_is_order_independent() {
        let first = BTreeMap::from([
            ("AccessKeyId".to_owned(), "AK".to_owned()),
            ("Action".to_owned(), "ListSites".to_owned()),
            ("Format".to_owned(), "JSON".to_owned()),
        ]);
        let second = BTreeMap::from([
            ("Format".to_owned(), "JSON".to_owned()),
            ("Action".to_owned(), "ListSites".to_owned()),
            ("AccessKeyId".to_owned(), "AK".to_owned()),
        ]);
        let get = esa_sign("GET", &first, "SK");
        assert_eq!(get, esa_sign("GET", &second, "SK"));
        assert_ne!(get, esa_sign("POST", &first, "SK"));
        assert!(get.contains("&Signature="));
    }

    #[test]
    fn value_helpers_match_go() {
        assert_eq!(esa_ttl(1), 0);
        assert_eq!(esa_ttl(5), 30);
        assert_eq!(esa_ttl(90_000), 86_400);
        assert_eq!(
            esa_split(" 1.1.1.1, ,2001:db8::1 "),
            vec!["1.1.1.1", "2001:db8::1"]
        );
        assert_eq!(
            esa_join(&esa_split("2001:db8::1,1.1.1.1")),
            "1.1.1.1,2001:db8::1"
        );
        assert!(esa_same_ip("2001:0DB8::1", "2001:db8::1"));
        assert_eq!(esa_data("1.1.1.1"), r#"{"Value":"1.1.1.1"}"#);
    }

    struct FakeClient {
        requests: Mutex<Vec<Request>>,
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            let action = url::form_urlencoded::parse(
                request.url.rsplit('/').next().unwrap_or("").as_bytes(),
            )
            .find(|(key, _)| key == "Action")
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default();
            let body = if action == "ListRecords" {
                br#"{"TotalCount":1,"Records":[{"RecordId":7,"RecordName":"home.example.com","RecordType":"A/AAAA","Ttl":600,"Data":{"Value":"203.0.113.1,2001:db8::1"}}]}"#.to_vec()
            } else {
                br#"{"RequestId":"x"}"#.to_vec()
            };
            self.requests.lock().unwrap().push(request.clone());
            Ok(Response { status: 200, body })
        }
    }

    #[test]
    fn delete_keeps_other_ip_family() {
        let client = FakeClient {
            requests: Mutex::new(Vec::new()),
        };
        let provider = AliEsa::new(
            &Credentials {
                id: "AK".into(),
                secret: "SK".into(),
                ..Credentials::default()
            },
            Some("http://local"),
        )
        .unwrap();
        let record = Record {
            zone: "example.com".into(),
            sub: "home".into(),
            r#type: "A".into(),
            value: "203.0.113.1".into(),
            ..Record::default()
        };
        let remote = RemoteRecord {
            id: "7".into(),
            scope: "77".into(),
            values: vec!["203.0.113.1".into()],
            ttl: 600,
        };
        provider.remove_record(&client, &record, &remote).unwrap();
        let requests = client.requests.lock().unwrap();
        let last = requests.last().unwrap();
        assert_eq!(last.method, "POST");
        let params: Vec<(String, String)> =
            url::form_urlencoded::parse(last.url.rsplit('/').next().unwrap_or("").as_bytes())
                .into_owned()
                .collect();
        let action = params
            .iter()
            .find(|(key, _)| key == "Action")
            .map(|(_, value)| value.as_str())
            .unwrap_or_default();
        assert_eq!(action, "UpdateRecord");
        let data = params
            .iter()
            .find(|(key, _)| key == "Data")
            .map(|(_, value)| value.as_str())
            .unwrap_or_default();
        let parsed: serde_json::Value = serde_json::from_str(data).unwrap();
        assert_eq!(parsed["Value"], "2001:db8::1");
    }
}
