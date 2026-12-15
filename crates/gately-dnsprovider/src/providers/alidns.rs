//! 阿里云云解析 DNS（alidns）：RPC 风格 GET 接口，签名算法 HMAC-SHA1 v1.0。

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::Deserialize;

use crate::{
    ensure_success, format_utc, hmac_sha1_base64, require_credentials, truncate, unix_seconds,
    Client, Credentials, Provider, ProviderError, Record, RemoteRecord, Request, ACTION_CREATED,
    ACTION_UNCHANGED, ACTION_UPDATED,
};

const DEFAULT_ENDPOINT: &str = "https://alidns.aliyuncs.com/";

pub fn register() -> Result<(), ProviderError> {
    crate::register("alidns", true, constructor)
}

fn constructor(
    credentials: &Credentials,
    endpoint: Option<&str>,
) -> Result<Box<dyn Provider>, ProviderError> {
    Ok(Box::new(AliDns::new(credentials, endpoint)?))
}

pub struct AliDns {
    id: String,
    secret: String,
    endpoint: String,
}

impl AliDns {
    pub fn new(credentials: &Credentials, endpoint: Option<&str>) -> Result<Self, ProviderError> {
        require_credentials(credentials, true, true)?;
        Ok(Self {
            id: credentials.id.clone(),
            secret: credentials.secret.clone(),
            endpoint: endpoint.unwrap_or(DEFAULT_ENDPOINT).to_owned(),
        })
    }

    fn signed_query(&self, action: &str, params: &BTreeMap<String, String>) -> String {
        let mut all = BTreeMap::new();
        all.insert("Format".to_owned(), "JSON".to_owned());
        all.insert("Version".to_owned(), "2015-01-09".to_owned());
        all.insert("AccessKeyId".to_owned(), self.id.clone());
        all.insert("SignatureMethod".to_owned(), "HMAC-SHA1".to_owned());
        all.insert("SignatureVersion".to_owned(), "1.0".to_owned());
        all.insert("SignatureNonce".to_owned(), nonce_hex());
        all.insert("Timestamp".to_owned(), format_utc(unix_seconds(), false));
        all.insert("Action".to_owned(), action.to_owned());
        for (key, value) in params {
            all.insert(key.clone(), value.clone());
        }
        ali_sign(&all, &self.secret)
    }

    fn call<T: DeserializeOwned + Default>(
        &self,
        client: &dyn Client,
        action: &str,
        params: &BTreeMap<String, String>,
        parse: bool,
    ) -> Result<T, ProviderError> {
        let url = format!("{}?{}", self.endpoint, self.signed_query(action, params));
        let request = Request::new("GET", url);
        let response = client.execute(&request)?;
        if !(200..300).contains(&response.status) {
            if let Ok(api_error) = serde_json::from_slice::<AliError>(&response.body) {
                if !api_error.code.is_empty() {
                    return Err(ProviderError::Other(format!(
                        "阿里云 {action}: {} ({})",
                        api_error.message, api_error.code
                    )));
                }
            }
            ensure_success(&response)?;
        }
        if !parse || response.body.is_empty() {
            return Ok(T::default());
        }
        serde_json::from_slice(&response.body).map_err(|error| {
            ProviderError::Other(format!(
                "解析响应失败: {error}: {}",
                truncate(&String::from_utf8_lossy(&response.body), 300)
            ))
        })
    }

    fn list(&self, client: &dyn Client, record: &Record) -> Result<AliList, ProviderError> {
        let mut params = BTreeMap::new();
        params.insert("SubDomain".to_owned(), record.fqdn());
        params.insert("DomainName".to_owned(), record.zone.clone());
        params.insert("Type".to_owned(), record.r#type.clone());
        params.insert("PageSize".to_owned(), "100".to_owned());
        self.call(client, "DescribeSubDomainRecords", &params, true)
    }

    fn set_remark(&self, client: &dyn Client, id: &str, remark: &str) -> Result<(), ProviderError> {
        let mut params = BTreeMap::new();
        params.insert("RecordId".to_owned(), id.to_owned());
        params.insert("Remark".to_owned(), remark.to_owned());
        let _: () = self.call(client, "UpdateDomainRecordRemark", &params, false)?;
        Ok(())
    }
}

impl Provider for AliDns {
    fn upsert(&self, client: &dyn Client, record: &Record) -> Result<String, ProviderError> {
        let list = self.list(client, record)?;
        let remark = ali_remark(&record.remark);
        let mut params = BTreeMap::new();
        params.insert("RR".to_owned(), record.rr());
        params.insert("Type".to_owned(), record.r#type.clone());
        params.insert("Value".to_owned(), record.value.clone());
        if record.ttl > 0 {
            params.insert("TTL".to_owned(), record.ttl.to_string());
        }
        if !record.line.is_empty() {
            params.insert("Line".to_owned(), record.line.clone());
        }
        let want_line = if record.line.is_empty() {
            "default"
        } else {
            record.line.as_str()
        };
        for rec in list.domain_records.record {
            if rec.r#type != record.r#type || (!rec.line.is_empty() && rec.line != want_line) {
                continue;
            }
            let value_same =
                rec.value == record.value && (record.ttl == 0 || rec.ttl == record.ttl);
            let remark_same = remark.is_empty() || rec.remark == remark;
            if value_same && remark_same {
                return Ok(ACTION_UNCHANGED.to_owned());
            }
            if !value_same {
                if record.ttl <= 0 {
                    // 未指定 TTL 时更新为默认的 600
                    params.insert("TTL".to_owned(), "600".to_owned());
                }
                params.insert("RecordId".to_owned(), rec.record_id.clone());
                let _: () = self.call(client, "UpdateDomainRecord", &params, false)?;
            }
            if !remark_same {
                self.set_remark(client, &rec.record_id, &remark)?;
            }
            return Ok(ACTION_UPDATED.to_owned());
        }
        params.insert("DomainName".to_owned(), record.zone.clone());
        let created: AliCreated = self.call(client, "AddDomainRecord", &params, true)?;
        if !remark.is_empty() && !created.record_id.is_empty() {
            self.set_remark(client, &created.record_id, &remark)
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
        let list = self.list(client, record)?;
        let mut out = Vec::new();
        for rec in list.domain_records.record {
            if rec.r#type != record.r#type || !line_matches(&rec.line, &record.line) {
                continue;
            }
            out.push(RemoteRecord {
                id: rec.record_id,
                values: vec![rec.value],
                ..RemoteRecord::default()
            });
        }
        Ok(out)
    }

    fn remove_record(
        &self,
        client: &dyn Client,
        _record: &Record,
        remote: &RemoteRecord,
    ) -> Result<(), ProviderError> {
        let mut params = BTreeMap::new();
        params.insert("RecordId".to_owned(), remote.id.clone());
        let _: () = self.call(client, "DeleteDomainRecord", &params, false)?;
        Ok(())
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AliRecord {
    #[serde(rename = "RecordId")]
    record_id: String,
    #[serde(rename = "Type")]
    r#type: String,
    #[serde(rename = "Value")]
    value: String,
    #[serde(rename = "TTL")]
    ttl: i32,
    #[serde(rename = "Line")]
    line: String,
    #[serde(rename = "Remark")]
    remark: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AliDomainRecords {
    #[serde(rename = "Record")]
    record: Vec<AliRecord>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AliList {
    #[serde(rename = "DomainRecords")]
    domain_records: AliDomainRecords,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AliCreated {
    #[serde(rename = "RecordId")]
    record_id: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AliError {
    #[serde(rename = "Code")]
    code: String,
    #[serde(rename = "Message")]
    message: String,
}

fn line_matches(got: &str, want: &str) -> bool {
    if want.is_empty() {
        got.is_empty() || got == "default"
    } else {
        got == want
    }
}

fn nonce_hex() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    hex::encode(&nanos.to_be_bytes()[4..16])
}

/// RFC3986 编码：空格为 %20，`*` 为 %2A，`~` 保留。
fn ali_percent_encode(value: &str) -> String {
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

fn ali_sign(params: &BTreeMap<String, String>, secret: &str) -> String {
    let canonical = params
        .iter()
        .map(|(key, value)| format!("{}={}", ali_percent_encode(key), ali_percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("GET&%2F&{}", ali_percent_encode(&canonical));
    let signature = hmac_sha1_base64(format!("{secret}&").as_bytes(), string_to_sign.as_bytes());
    format!("{canonical}&Signature={}", ali_percent_encode(&signature))
}

fn is_han(c: char) -> bool {
    matches!(
        c as u32,
        0x2E80..=0x2E99
            | 0x2E9B..=0x2EF3
            | 0x2F00..=0x2FD5
            | 0x3005..=0x3007
            | 0x3021..=0x3029
            | 0x3038..=0x303B
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFA6D
            | 0xFA70..=0xFAD9
            | 0x20000..=0x2A6DF
            | 0x2A700..=0x2B739
            | 0x2B740..=0x2B81D
            | 0x2B820..=0x2CEA1
            | 0x2CEB0..=0x2EBE0
            | 0x2F800..=0x2FA1D
            | 0x30000..=0x3134A
            | 0x31350..=0x323AF
    )
}

/// 只保留数字、中文、英文字母与 `_-,.，。`，连续下划线合并，最多 50 个字符。
fn ali_remark(value: &str) -> String {
    let mut out = String::new();
    let mut count = 0usize;
    let mut last_underscore = false;
    for original in value.chars() {
        let allowed = original.is_ascii_alphanumeric()
            || matches!(original, '_' | '-' | ',' | '.' | '，' | '。')
            || is_han(original);
        let c = if allowed { original } else { '_' };
        if c == '_' && last_underscore {
            continue;
        }
        if count == 50 {
            break;
        }
        last_underscore = c == '_';
        out.push(c);
        count += 1;
    }
    out.trim_matches('_').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;
    use std::sync::Mutex;

    #[test]
    fn signature_matches_aliyun_example() {
        let params = BTreeMap::from([
            ("Format".to_owned(), "XML".to_owned()),
            ("AccessKeyId".to_owned(), "testid".to_owned()),
            ("Action".to_owned(), "DescribeDomainRecords".to_owned()),
            ("SignatureMethod".to_owned(), "HMAC-SHA1".to_owned()),
            ("DomainName".to_owned(), "example.com".to_owned()),
            (
                "SignatureNonce".to_owned(),
                "f59ed6a9-83fc-473b-9cc6-99c95df3856e".to_owned(),
            ),
            ("SignatureVersion".to_owned(), "1.0".to_owned()),
            ("Version".to_owned(), "2015-01-09".to_owned()),
            ("Timestamp".to_owned(), "2016-03-24T16:41:54Z".to_owned()),
        ]);
        let query = ali_sign(&params, "testsecret");
        let signature = url::form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == "Signature")
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default();
        assert_eq!(signature, "uRpHwaSEt3J+6KQD//svCh/x+pI=");
    }

    #[test]
    fn remark_normalizes_like_go() {
        assert_eq!(
            ali_remark("Gately 备注测试：阿里云"),
            "Gately_备注测试_阿里云"
        );
        assert_eq!(ali_remark("!!!"), "");
        assert_eq!(ali_remark("  a  b  "), "a_b");
        assert_eq!(ali_remark("长".repeat(80).as_str()).chars().count(), 50);
    }

    struct FakeClient {
        body: &'static [u8],
        requests: Mutex<Vec<Request>>,
    }

    impl Client for FakeClient {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            Ok(Response {
                status: 200,
                body: self.body.to_vec(),
            })
        }
    }

    #[test]
    fn delete_uses_default_line_and_exact_record_id() {
        let client = FakeClient {
            body: br#"{"DomainRecords":{"Record":[{"RecordId":"r1","Type":"A","Value":"1.1.1.1","Line":"default"},{"RecordId":"r2","Type":"A","Value":"1.1.1.1","Line":"CMCC"},{"RecordId":"r3","Type":"AAAA","Value":"::1"}]}}"#,
            requests: Mutex::new(Vec::new()),
        };
        let provider = AliDns::new(
            &Credentials {
                id: "ak".into(),
                secret: "sk".into(),
                ..Credentials::default()
            },
            Some("http://local"),
        )
        .unwrap();
        let record = Record {
            zone: "example.com".into(),
            sub: "www".into(),
            r#type: "A".into(),
            value: "1.1.1.1".into(),
            ..Record::default()
        };
        let found = provider.find_records(&client, &record).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "r1");
        provider.remove_record(&client, &record, &found[0]).unwrap();
        let requests = client.requests.lock().unwrap();
        let remove = requests.last().unwrap();
        assert_eq!(remove.method, "GET");
        assert!(remove.url.contains("Action=DeleteDomainRecord"));
        assert!(remove.url.contains("RecordId=r1"));
        assert!(remove.url.contains("Signature="));
    }
}
