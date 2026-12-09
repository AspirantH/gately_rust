use gately_module::Info;

pub const CORE_MODULES: &[&str] = &["portforward", "ssl", "webservice"];

pub const MODULE_IDS: &[&str] = &[
    "portforward",
    "protoroute",
    "ddns",
    "stun",
    "tailscale",
    "netbird",
    "easytier",
    "frp",
    "cloudflared",
    "ssl",
    "waf",
    "webservice",
    "guard",
    "knock",
    "wol",
    "webterminal",
    "cron",
    "docker",
    "webdav",
    "ftp",
    "smb",
    "filebrowser",
    "storage",
    "notify",
    "ntfy",
    "perf",
    "nettools",
    "backup",
];

pub fn catalog() -> impl Iterator<Item = Info> {
    MODULE_IDS.iter().map(|id| Info { id, title: id })
}

pub fn requires(id: &str) -> &'static [&'static str] {
    match id {
        "webservice" => &["ssl", "waf"],
        "ftp" | "webdav" => &["ssl"],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::{catalog, requires, CORE_MODULES, MODULE_IDS};

    #[test]
    fn catalog_matches_contract_count() {
        assert_eq!(catalog().count(), 28);
        assert_eq!(MODULE_IDS.len(), 28);
    }

    #[test]
    fn core_and_dependencies_match_go() {
        assert_eq!(CORE_MODULES, &["portforward", "ssl", "webservice"]);
        assert_eq!(requires("webservice"), &["ssl", "waf"]);
        assert_eq!(requires("backup"), &[] as &[&str]);
    }
}
