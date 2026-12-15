//! 新网互联（Eranet）：与时代互联共用同一套独立解析 API。
//!
//! 签名与各接口参数见同目录 tnethk.rs。

use super::tnethk::new_nowcn_provider;
use crate::ProviderError;

pub fn register() -> Result<(), ProviderError> {
    crate::register("eranet", true, |credentials, endpoint| {
        new_nowcn_provider("新网互联", "https://www.eranet.com", credentials, endpoint)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Client, Credentials, Provider, Record, Request, Response, ACTION_CREATED};
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fake {
        requests: Mutex<Vec<Request>>,
        responses: Mutex<VecDeque<Response>>,
    }

    impl Fake {
        fn push(&self, body: &str) {
            self.push_status(200, body);
        }

        fn push_status(&self, status: u16, body: &str) {
            self.responses.lock().unwrap().push_back(Response {
                status,
                body: body.as_bytes().to_vec(),
            });
        }
    }

    impl Client for Fake {
        fn execute(&self, request: &Request) -> Result<Response, ProviderError> {
            self.requests.lock().unwrap().push(request.clone());
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Response {
                    status: 200,
                    body: Vec::new(),
                }))
        }
    }

    #[test]
    fn creates_record_against_eranet_endpoint() {
        let fake = Fake::default();
        fake.push(r#"{"error":"","Data":[]}"#);
        fake.push("true");
        let credentials = Credentials {
            id: "ID".to_owned(),
            secret: "SECRET".to_owned(),
            ..Credentials::default()
        };
        let provider = new_nowcn_provider(
            "新网互联",
            "https://www.eranet.com",
            &credentials,
            Some("https://eranet.test"),
        )
        .unwrap();
        let record = Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "203.0.113.7".to_owned(),
            ..Record::default()
        };
        assert_eq!(provider.upsert(&fake, &record).unwrap(), ACTION_CREATED);
        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[0]
            .url
            .starts_with("https://eranet.test/api/dns/DescribeRecordIndex?"));
        assert!(requests[1].url.contains("/api/dns/AddDomainRecord?"));
    }

    fn credentials() -> Credentials {
        Credentials {
            id: "ID".to_owned(),
            secret: "SECRET".to_owned(),
            ..Credentials::default()
        }
    }

    fn record() -> Record {
        Record {
            zone: "example.com".to_owned(),
            sub: "www".to_owned(),
            r#type: "A".to_owned(),
            value: "203.0.113.7".to_owned(),
            ..Record::default()
        }
    }

    fn eranet_provider() -> Box<dyn Provider> {
        new_nowcn_provider(
            "新网互联",
            "https://www.eranet.com",
            &credentials(),
            Some("https://eranet.test"),
        )
        .unwrap()
    }

    #[test]
    fn delete_reuses_nowcn_provider_against_eranet_endpoint() {
        let fake = Fake::default();
        fake.push(r#"{"error":"","Data":[{"id":12,"Host":"www","Type":"A","Value":"203.0.113.7","Ttl":"600"}]}"#);
        fake.push("true");
        let provider = eranet_provider();
        assert_eq!(
            crate::delete(&fake, provider.as_ref(), &record()).unwrap(),
            1
        );
        let requests = fake.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests[1]
            .url
            .starts_with("https://eranet.test/api/dns/DeleteDomainRecord?"));
        assert!(requests[1].url.contains("Id=12"));
        assert!(requests[1].url.contains("Domain=example.com"));
        assert!(requests[1].url.contains("Signature="));
    }

    #[test]
    fn delete_returns_zero_when_no_records() {
        let fake = Fake::default();
        fake.push(r#"{"error":"","Data":[]}"#);
        let provider = eranet_provider();
        assert_eq!(
            crate::delete(&fake, provider.as_ref(), &record()).unwrap(),
            0
        );
        assert_eq!(fake.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn delete_refuses_value_mismatch() {
        let fake = Fake::default();
        fake.push(r#"{"error":"","Data":[{"id":12,"Host":"www","Type":"A","Value":"203.0.113.8","Ttl":"600"}]}"#);
        let provider = eranet_provider();
        assert!(crate::delete(&fake, provider.as_ref(), &record()).is_err());
        assert_eq!(fake.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn delete_reports_http_error() {
        let fake = Fake::default();
        fake.push(r#"{"error":"","Data":[{"id":12,"Host":"www","Type":"A","Value":"203.0.113.7","Ttl":"600"}]}"#);
        fake.push_status(500, "boom");
        let provider = eranet_provider();
        let error = crate::delete(&fake, provider.as_ref(), &record()).unwrap_err();
        assert!(
            matches!(&error, ProviderError::Http(http) if http.status == 500),
            "unexpected error: {error}"
        );
    }
}
