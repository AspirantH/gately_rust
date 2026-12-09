#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub domain: String,
    pub write: bool,
}

impl Scope {
    pub fn parse(value: &str) -> Option<Self> {
        let (domain, access) = value.rsplit_once(':')?;
        match access {
            "read" => Some(Self {
                domain: domain.into(),
                write: false,
            }),
            "write" => Some(Self {
                domain: domain.into(),
                write: true,
            }),
            _ => None,
        }
    }

    pub fn matches(&self, method: &str, path: &str) -> bool {
        if required(method, path).forbidden || required(method, path).session_only {
            return false;
        }
        let write = matches!(method, "POST" | "PUT" | "PATCH" | "DELETE");
        if write && !self.write {
            return false;
        }
        if self.domain == "*" {
            return true;
        }
        match path_domain(path) {
            Some(domain) => self.domain == domain,
            None => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Required {
    pub forbidden: bool,
    pub session_only: bool,
    pub domains: Vec<String>,
}

pub fn required(_method: &str, path: &str) -> Required {
    let forbidden = path.starts_with("/api/system/security/ack")
        || path.starts_with("/api/tokens")
        || path.starts_with("/api/account");
    let session_only = path.starts_with("/api/account")
        || path.starts_with("/api/login")
        || path.starts_with("/api/system/confirm");
    let domain = path_domain(path);
    Required {
        forbidden,
        session_only,
        domains: domain.into_iter().map(str::to_string).collect(),
    }
}

pub fn path_domain(path: &str) -> Option<&str> {
    let rest = path.strip_prefix("/api/")?;
    let domain = rest.split('/').next()?;
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

#[cfg(test)]
mod tests {
    use super::{path_domain, required, Scope};

    #[test]
    fn parses_scopes() {
        assert_eq!(
            Scope::parse("frp:read"),
            Some(Scope {
                domain: "frp".into(),
                write: false
            })
        );
        assert_eq!(
            Scope::parse("*:write"),
            Some(Scope {
                domain: "*".into(),
                write: true
            })
        );
        assert_eq!(Scope::parse("frp:admin"), None);
    }

    #[test]
    fn marks_sensitive_paths() {
        assert!(required("PUT", "/api/system/security/ack").forbidden);
        assert!(required("GET", "/api/account").session_only);
        assert_eq!(path_domain("/api/frp/instances"), Some("frp"));
    }
}
