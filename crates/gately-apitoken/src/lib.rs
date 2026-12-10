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

pub const PREFIX: &str = "gtl_";
pub const LEVEL_READ: &str = "read";
pub const LEVEL_WRITE: &str = "write";
pub const ANY: &str = "";
pub const DENIED: &str = "!denied";
pub const DOMAIN_STATUS: &str = "status";
pub const DOMAIN_LOGS: &str = "logs";
pub const DOMAIN_IMPORT: &str = "import";
pub const DOMAIN_METRICS: &str = "metrics";
pub const DOMAIN_FILE_USERS: &str = "fileusers";

const SHARED_FILE_USER_SCOPE: &str = "webdav:write,ftp:write,smb:write";

const FORBIDDEN_PREFIXES: &[&str] = &[
    "/api/account",
    "/api/audit",
    "/api/history",
    "/api/tokens",
    "/api/system/settings",
    "/api/system/token",
    "/api/system/backup",
    "/api/system/diagnostics",
    "/api/system/restore",
    "/api/system/restart",
    "/api/system/security/ack",
    "/api/system/confirm",
    "/api/system/changeset",
    "/api/system/access-path",
    "/api/system/upgrade",
    "/api/system/selfcheck",
    "/api/system/onboarding",
    "/api/system/probe",
    "/api/webterminal/security",
    "/api/backup/local",
    "/api/login",
    "/api/logout",
];

const SESSION_ONLY: &[(&str, &str)] = &[
    ("PUT", "/api/easytier/settings"),
    ("PUT", "/api/tailscale/settings"),
    ("PUT", "/api/netbird/settings"),
    ("GET", "/api/backup/secrets"),
    ("POST", "/api/system/public-ip"),
    ("DELETE", "/api/system/nettraffic"),
    ("PUT", "/api/system/server-name"),
];

const SENSITIVE_GET_SEGMENTS: &[&str] = &[
    "ws",
    "exec",
    "download",
    "export",
    "read",
    "config",
    "preview-archive",
    "secrets",
    "files",
    "sftp",
];

/// 明文令牌只返回一次，磁盘上保存的为其 SHA-256 十六进制摘要。
pub fn hash_of(raw: &str) -> String {
    gately_core::crypto::sha256_hex(raw.as_bytes())
}

/// 用于列表辨认的令牌提示串，保留前缀后的 4 位与末 4 位。
pub fn hint_of(raw: &str) -> String {
    if raw.len() <= 10 {
        return format!("{}…", &raw[..raw.len().min(4)]);
    }
    format!("{}…{}", &raw[..PREFIX.len() + 4], &raw[raw.len() - 4..])
}

/// 判断单个权限字符串是否合法。
pub fn valid_scope(value: &str, domains: &std::collections::HashSet<String>) -> bool {
    if value == "*" {
        return true;
    }
    let Some((module, level)) = value.split_once(':') else {
        return false;
    };
    (level == LEVEL_READ || level == LEVEL_WRITE) && (module == "*" || domains.contains(module))
}

/// 返回访问 method+path 所需的权限；多权限用逗号分隔，须全部具备。
pub fn required_scope(method: &str, path: &str) -> String {
    if !path.starts_with("/api/") {
        return DENIED.to_string();
    }
    for prefix in FORBIDDEN_PREFIXES {
        if path == *prefix || path.starts_with(&format!("{prefix}/")) {
            return DENIED.to_string();
        }
    }
    if SESSION_ONLY.iter().any(|(m, p)| *m == method && *p == path) {
        return DENIED.to_string();
    }

    let level = if method == "GET" || method == "HEAD" {
        LEVEL_READ
    } else {
        LEVEL_WRITE
    };
    match path {
        "/api/session" | "/api/openapi.json" | "/api/geoip/lookup" => return ANY.to_string(),
        "/api/status"
        | "/api/system/info"
        | "/api/system/update"
        | "/api/system/update/state"
        | "/api/system/public-ip"
        | "/api/system/nettraffic" => return format!("{DOMAIN_STATUS}:{LEVEL_READ}"),
        "/api/logs" | "/api/logs/sources" | "/api/logs/export" => {
            return format!("{DOMAIN_LOGS}:{LEVEL_READ}")
        }
        "/api/import/lucky" => return format!("{DOMAIN_IMPORT}:{LEVEL_WRITE}"),
        _ => {}
    }

    let rest = &path[5..];
    let (module, tail) = rest.split_once('/').unwrap_or((rest, ""));
    if module.is_empty() {
        return DENIED.to_string();
    }
    if level == LEVEL_WRITE && tail == "shared-users" && matches!(module, "webdav" | "ftp" | "smb")
    {
        return SHARED_FILE_USER_SCOPE.to_string();
    }
    if module == "wol" {
        let need = wol_terminal_scope(method, tail);
        if !need.is_empty() {
            return need.to_string();
        }
    }
    if level == LEVEL_READ && (tail == "logs/export" || tail == "logs/sources") {
        return format!("{module}:{LEVEL_READ}");
    }
    if level == LEVEL_READ
        && tail
            .split('/')
            .any(|seg| SENSITIVE_GET_SEGMENTS.contains(&seg))
    {
        return format!("{module}:{LEVEL_WRITE}");
    }
    format!("{module}:{level}")
}

fn wol_terminal_scope(method: &str, tail: &str) -> &'static str {
    let parts: Vec<&str> = tail.split('/').collect();
    if method == "GET" && tail == "ssh-targets" {
        return "wol:read,webterminal:read";
    }
    if (method == "POST" && tail == "devices")
        || (method == "PUT" && parts.len() == 2 && parts[0] == "devices")
        || (method == "POST"
            && parts.len() == 3
            && parts[0] == "devices"
            && (parts[2] == "copy" || parts[2] == "shutdown"))
    {
        return "wol:write,webterminal:write";
    }
    ""
}

/// 判断令牌权限列表是否满足所需权限。
pub fn matches_scopes(scopes: &[String], need: &str) -> bool {
    if need == ANY {
        return true;
    }
    if need == DENIED {
        return false;
    }
    if need.contains(',') {
        return need.split(',').all(|one| matches_scopes(scopes, one));
    }
    let (module, level) = need.split_once(':').unwrap_or((need, ""));
    scopes.iter().any(|scope| {
        if scope == "*" {
            return true;
        }
        let Some((scope_module, scope_level)) = scope.split_once(':') else {
            return false;
        };
        (scope_module == "*" || scope_module == module)
            && (scope_level == LEVEL_WRITE || scope_level == level)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn required_scopes_match_go() {
        let cases = [
            ("GET", "/api/ddns/tasks", "ddns:read"),
            ("POST", "/api/ddns/tasks", "ddns:write"),
            ("GET", "/api/ddns/logs", "ddns:read"),
            ("DELETE", "/api/ddns/logs", "ddns:write"),
            ("GET", "/api/status", "status:read"),
            ("GET", "/api/system/update/state", "status:read"),
            ("GET", "/api/logs", "logs:read"),
            ("GET", "/api/logs/sources", "logs:read"),
            ("GET", "/api/logs/export", "logs:read"),
            ("GET", "/api/webservice/logs/sources", "webservice:read"),
            ("GET", "/api/webservice/logs/export", "webservice:read"),
            ("GET", "/api/docker/images/abc/export", "docker:write"),
            ("POST", "/api/import/lucky", "import:write"),
            ("GET", "/api/session", ANY),
            ("GET", "/api/openapi.json", ANY),
            ("GET", "/api/geoip/lookup", ANY),
            ("GET", "/api/ssl/certs/abc/download", "ssl:write"),
            (
                "GET",
                "/api/webterminal/connections/abc/ws",
                "webterminal:write",
            ),
            (
                "GET",
                "/api/docker/containers/abc/files/read",
                "docker:write",
            ),
            ("GET", "/api/docker/containers/abc/logs", "docker:read"),
            ("GET", "/api/webservice/connections", "webservice:read"),
            (
                "POST",
                "/api/webservice/connections/close",
                "webservice:write",
            ),
            (
                "GET",
                "/api/docker/containers/abc/files/list",
                "docker:write",
            ),
            ("GET", "/api/storage/files/k/list", "storage:write"),
            ("GET", "/api/webterminal/sftp/k/list", "webterminal:write"),
            ("GET", "/api/docker/containers/abc", "docker:read"),
            ("GET", "/api/frp/clients/abc/secrets", "frp:write"),
            ("GET", "/api/netbird/instances/abc/status", "netbird:read"),
            ("PUT", "/api/webdav/shared-users", SHARED_FILE_USER_SCOPE),
            ("GET", "/api/ftp/shared-users", "ftp:read"),
            ("GET", "/api/wol/ssh-targets", "wol:read,webterminal:read"),
            (
                "POST",
                "/api/wol/devices/abc/shutdown",
                "wol:write,webterminal:write",
            ),
            ("GET", "/api/tokens", DENIED),
            ("PUT", "/api/account", DENIED),
            ("GET", "/api/webterminal/security/2fa/disable", DENIED),
            ("GET", "/index.html", DENIED),
        ];
        for (method, path, want) in cases {
            assert_eq!(required_scope(method, path), want, "{method} {path}");
        }
    }

    #[test]
    fn scope_matching_rules() {
        let cases: [(&[&str], &str, bool); 12] = [
            (&["ddns:read"], "ddns:read", true),
            (&["ddns:read"], "ddns:write", false),
            (&["ddns:write"], "ddns:read", true),
            (&["*:read"], "stun:read", true),
            (&["*:read"], "stun:write", false),
            (&["*"], "stun:write", true),
            (&["ddns:read"], ANY, true),
            (&["*"], DENIED, false),
            (&[], "ddns:read", false),
            (&["webdav:write"], SHARED_FILE_USER_SCOPE, false),
            (
                &["webdav:write", "ftp:write", "smb:write"],
                SHARED_FILE_USER_SCOPE,
                true,
            ),
            (&["*:write"], SHARED_FILE_USER_SCOPE, true),
        ];
        for (scopes, need, want) in cases {
            let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
            assert_eq!(matches_scopes(&scopes, need), want, "{need}");
        }
    }

    #[test]
    fn token_hash_and_hint() {
        let raw = "gtl_0123456789abcdef";
        assert_eq!(
            hash_of(raw),
            "10464d4e96da0c9661aec0c0a3c1cb92631f09c3381e47d73aedc96af6bc2a2c"
        );
        assert_eq!(hint_of(raw), "gtl_0123…cdef");
        assert_eq!(hint_of("short"), "shor…");
    }

    #[test]
    fn validates_scopes_against_domains() {
        let domains: std::collections::HashSet<String> =
            ["ddns", "status"].into_iter().map(str::to_string).collect();
        assert!(valid_scope("ddns:read", &domains));
        assert!(valid_scope("*:write", &domains));
        assert!(!valid_scope("unknown:read", &domains));
        assert!(!valid_scope("ddns:admin", &domains));
    }
}
