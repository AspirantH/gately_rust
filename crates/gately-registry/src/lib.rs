//! Go 版 `internal/modules/registry` 的 Rust 对应物。
//!
//! `Cargo.toml` 中的 `no_<module>` feature 对应 Go 的 `//go:build !no_<module>` build tag。
//! 默认构建包含全部 28 个模块，顺序与 `contracts/modules.json` 一致。

#[cfg(not(feature = "no_backup"))]
use gately_backup::Module as BackupModule;
#[cfg(not(feature = "no_cloudflared"))]
use gately_cloudflared::Module as CloudflaredModule;
#[cfg(not(feature = "no_cron"))]
use gately_cron::Module as CronModule;
#[cfg(not(feature = "no_ddns"))]
use gately_ddns::Module as DdnsModule;
#[cfg(not(feature = "no_docker"))]
use gately_docker::Module as DockerModule;
#[cfg(not(feature = "no_easytier"))]
use gately_easytier::Module as EasyTierModule;
#[cfg(not(feature = "no_filebrowser"))]
use gately_filebrowser::Module as FileBrowserModule;
#[cfg(not(feature = "no_frp"))]
use gately_frp::Module as FrpModule;
#[cfg(not(feature = "no_ftp"))]
use gately_ftp::Module as FtpModule;
#[cfg(not(feature = "no_guard"))]
use gately_guard::GuardModule;
#[cfg(not(feature = "no_knock"))]
use gately_knock::Module as KnockModule;
use gately_module::{Info, Module};
#[cfg(not(feature = "no_netbird"))]
use gately_netbird::Module as NetBirdModule;
#[cfg(not(feature = "no_nettools"))]
use gately_nettools::Module as NettoolsModule;
#[cfg(not(feature = "no_notify"))]
use gately_notify::Module as NotifyModule;
#[cfg(not(feature = "no_ntfy"))]
use gately_ntfy::Module as NtfyModule;
#[cfg(not(feature = "no_perf"))]
use gately_perf::{Module as PerfModule, SystemSource};
use gately_portforward::Module as PortForwardModule;
#[cfg(not(feature = "no_protoroute"))]
use gately_protoroute::Module as ProtoRouteModule;
#[cfg(not(feature = "no_smb"))]
use gately_smb::Module as SmbModule;
use gately_ssl::Module as SslModule;
#[cfg(not(feature = "no_storage"))]
use gately_storage::Module as StorageModule;
#[cfg(not(feature = "no_stun"))]
use gately_stun::Module as StunModule;
#[cfg(not(feature = "no_tailscale"))]
use gately_tailscale::Module as TailscaleModule;
#[cfg(not(feature = "no_waf"))]
use gately_waf::Module as WafModule;
#[cfg(not(feature = "no_webdav"))]
use gately_webdav::Module as WebDavModule;
use gately_webservice::Module as WebServiceModule;
#[cfg(not(feature = "no_webterminal"))]
use gately_webterminal::Module as WebTerminalModule;
#[cfg(not(feature = "no_wol"))]
use gately_wol::Module as WolModule;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
#[cfg(not(feature = "no_perf"))]
use std::sync::Arc;

#[cfg(all(feature = "no_storage", not(feature = "no_backup")))]
compile_error!("backup 依赖 storage：请同时启用 no_backup，或保留 storage 模块");

/// 不参与条件编译的核心模块。
pub const CORE_MODULES: &[&str] = &["portforward", "ssl", "webservice"];

/// 全部模块（含未编译模块）的唯一显示顺序表。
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
    MODULE_IDS.iter().map(|id| Info::new(id, id))
}

pub fn title_of(id: &str) -> &'static str {
    match MODULE_IDS.iter().find(|item| **item == id) {
        Some(id) => id,
        None => "",
    }
}

pub fn order(id: &str) -> usize {
    MODULE_IDS
        .iter()
        .position(|item| *item == id)
        .unwrap_or(usize::MAX)
}

pub fn requires(id: &str) -> &'static [&'static str] {
    match id {
        "webservice" => &["ssl", "waf"],
        "ftp" | "webdav" => &["ssl"],
        _ => &[],
    }
}

#[cfg(test)]
fn is_built(id: &str) -> bool {
    match id {
        "portforward" | "ssl" | "webservice" => true,
        "protoroute" => !cfg!(feature = "no_protoroute"),
        "ddns" => !cfg!(feature = "no_ddns"),
        "stun" => !cfg!(feature = "no_stun"),
        "tailscale" => !cfg!(feature = "no_tailscale"),
        "netbird" => !cfg!(feature = "no_netbird"),
        "easytier" => !cfg!(feature = "no_easytier"),
        "frp" => !cfg!(feature = "no_frp"),
        "cloudflared" => !cfg!(feature = "no_cloudflared"),
        "waf" => !cfg!(feature = "no_waf"),
        "guard" => !cfg!(feature = "no_guard"),
        "knock" => !cfg!(feature = "no_knock"),
        "wol" => !cfg!(feature = "no_wol"),
        "webterminal" => !cfg!(feature = "no_webterminal"),
        "cron" => !cfg!(feature = "no_cron"),
        "docker" => !cfg!(feature = "no_docker"),
        "webdav" => !cfg!(feature = "no_webdav"),
        "ftp" => !cfg!(feature = "no_ftp"),
        "smb" => !cfg!(feature = "no_smb"),
        "filebrowser" => !cfg!(feature = "no_filebrowser"),
        "storage" => !cfg!(feature = "no_storage"),
        "notify" => !cfg!(feature = "no_notify"),
        "ntfy" => !cfg!(feature = "no_ntfy"),
        "perf" => !cfg!(feature = "no_perf"),
        "nettools" => !cfg!(feature = "no_nettools"),
        "backup" => !cfg!(feature = "no_backup"),
        _ => false,
    }
}

/// 模块装配过程中共享的能力表，对应 Go 的 `wiring`。
#[derive(Debug, Clone, Default)]
pub struct Wiring {
    pub config_dir: PathBuf,
    capabilities: HashSet<&'static str>,
    #[cfg(not(feature = "no_waf"))]
    waf_state: Option<gately_waf::StateHandle>,
}

impl Wiring {
    fn new(config_dir: PathBuf) -> Self {
        Self {
            config_dir,
            capabilities: HashSet::new(),
            #[cfg(not(feature = "no_waf"))]
            waf_state: None,
        }
    }

    fn prepare(&mut self, capability: &'static str) {
        self.capabilities.insert(capability);
    }

    #[cfg(not(feature = "no_waf"))]
    fn prepare_waf_state(&mut self, state: gately_waf::StateHandle) {
        self.waf_state = Some(state);
    }

    #[cfg(not(feature = "no_waf"))]
    fn waf_state(&self) -> Option<&gately_waf::StateHandle> {
        self.waf_state.as_ref()
    }

    #[cfg(not(feature = "no_waf"))]
    fn waf_instances(&self) -> Option<Arc<dyn gately_module::HasInstance>> {
        self.waf_state
            .as_ref()
            .map(|state| Arc::new(state.clone()) as Arc<dyn gately_module::HasInstance>)
    }

    pub fn has_capability(&self, capability: &str) -> bool {
        self.capabilities.contains(capability)
    }
}

type CreateFn = fn(&Wiring, &'static str) -> Box<dyn Module>;

/// 一个模块的注册信息：先按 `order` 排序，再执行 `prepare`，最后执行 `create`。
#[derive(Clone, Copy)]
pub struct Part {
    pub id: &'static str,
    pub order: usize,
    pub requires: &'static [&'static str],
    prepare_capability: Option<&'static str>,
    create: CreateFn,
}

impl Part {
    pub fn new(id: &'static str, create: CreateFn) -> Self {
        Self {
            id,
            order: order(id),
            requires: requires(id),
            prepare_capability: None,
            create,
        }
    }

    pub fn with_capability(mut self, capability: &'static str) -> Self {
        self.prepare_capability = Some(capability);
        self
    }
}

fn default_parts() -> Vec<Part> {
    let mut parts = vec![Part::new("portforward", portforward_module)];
    #[cfg(not(feature = "no_protoroute"))]
    parts.push(Part::new("protoroute", protoroute_module));
    #[cfg(not(feature = "no_ddns"))]
    parts.push(Part::new("ddns", ddns_module));
    #[cfg(not(feature = "no_stun"))]
    parts.push(Part::new("stun", stun_module));
    #[cfg(not(feature = "no_tailscale"))]
    parts.push(Part::new("tailscale", tailscale_module));
    #[cfg(not(feature = "no_netbird"))]
    parts.push(Part::new("netbird", netbird_module));
    #[cfg(not(feature = "no_easytier"))]
    parts.push(Part::new("easytier", easytier_module));
    #[cfg(not(feature = "no_frp"))]
    parts.push(Part::new("frp", frp_module));
    #[cfg(not(feature = "no_cloudflared"))]
    parts.push(Part::new("cloudflared", cloudflared_module));
    parts.push(Part::new("ssl", ssl_module).with_capability("certs"));
    #[cfg(not(feature = "no_waf"))]
    parts.push(Part::new("waf", waf_module).with_capability("waf"));
    parts.push(Part::new("webservice", webservice_module).with_capability("web"));
    #[cfg(not(feature = "no_guard"))]
    parts.push(Part::new("guard", guard_module));
    #[cfg(not(feature = "no_knock"))]
    parts.push(Part::new("knock", knock_module));
    #[cfg(not(feature = "no_wol"))]
    parts.push(Part::new("wol", wol_module));
    #[cfg(not(feature = "no_webterminal"))]
    parts.push(Part::new("webterminal", webterminal_module));
    #[cfg(not(feature = "no_cron"))]
    parts.push(Part::new("cron", cron_module));
    #[cfg(not(feature = "no_docker"))]
    parts.push(Part::new("docker", docker_module));
    #[cfg(not(feature = "no_webdav"))]
    parts.push(Part::new("webdav", webdav_module));
    #[cfg(not(feature = "no_ftp"))]
    parts.push(Part::new("ftp", ftp_module));
    #[cfg(not(feature = "no_smb"))]
    parts.push(Part::new("smb", smb_module));
    #[cfg(not(feature = "no_filebrowser"))]
    parts.push(Part::new("filebrowser", filebrowser_module));
    #[cfg(not(feature = "no_storage"))]
    parts.push(Part::new("storage", storage_module).with_capability("storage"));
    #[cfg(not(feature = "no_notify"))]
    parts.push(Part::new("notify", notify_module).with_capability("notifier"));
    #[cfg(not(feature = "no_ntfy"))]
    parts.push(Part::new("ntfy", ntfy_module));
    #[cfg(not(feature = "no_perf"))]
    parts.push(Part::new("perf", perf_module));
    #[cfg(not(feature = "no_nettools"))]
    parts.push(Part::new("nettools", nettools_module));
    #[cfg(not(feature = "no_backup"))]
    parts.push(Part::new("backup", backup_module));
    parts
}

/// 注册表：保存已编译模块的注册信息，装配时执行两阶段 `prepare` / `create`。
pub struct Registry {
    parts: Vec<Part>,
    wiring: Wiring,
}

impl Registry {
    pub fn new(config_dir: impl Into<PathBuf>) -> Self {
        Self::from_parts(default_parts(), config_dir)
    }

    pub fn from_parts(parts: Vec<Part>, config_dir: impl Into<PathBuf>) -> Self {
        Self {
            parts,
            wiring: Wiring::new(config_dir.into()),
        }
    }

    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    fn sorted_parts(&self) -> Vec<Part> {
        let mut parts = self.parts.clone();
        parts.sort_by_key(|part| part.order);
        parts
    }

    pub fn built(&self) -> Vec<&'static str> {
        self.sorted_parts()
            .into_iter()
            .map(|part| part.id)
            .collect()
    }

    pub fn absent(&self) -> Vec<Info> {
        let built: HashSet<&str> = self.parts.iter().map(|part| part.id).collect();
        MODULE_IDS
            .iter()
            .filter(|id| !built.contains(**id))
            .map(|id| Info::new(id, id))
            .collect()
    }

    /// 只保留已编译依赖的模块需求表，对应 Go 的 `Requires()`。
    pub fn requires(&self) -> HashMap<&'static str, Vec<&'static str>> {
        let built: HashSet<&str> = self.parts.iter().map(|part| part.id).collect();
        self.parts
            .iter()
            .filter_map(|part| {
                let deps: Vec<&'static str> = requires(part.id)
                    .iter()
                    .copied()
                    .filter(|dep| built.contains(dep))
                    .collect();
                (!deps.is_empty()).then_some((part.id, deps))
            })
            .collect()
    }

    /// 先执行全部 `prepare`，再按 `order` 创建模块。
    pub fn build(&self) -> Vec<Box<dyn Module>> {
        let mut wiring = self.wiring.clone();
        for part in &self.parts {
            if let Some(capability) = part.prepare_capability {
                wiring.prepare(capability);
            }
            #[cfg(not(feature = "no_waf"))]
            if part.id == "waf" {
                wiring.prepare_waf_state(gately_waf::StateHandle::default());
            }
        }
        self.sorted_parts()
            .into_iter()
            .map(|part| (part.create)(&wiring, part.id))
            .collect()
    }
}

fn webservice_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    let module = WebServiceModule::new();
    #[cfg(not(feature = "no_waf"))]
    let module = match _wiring.waf_instances() {
        Some(instances) => module.with_waf_instances(instances),
        None => module,
    };
    Box::new(module)
}

#[cfg(not(feature = "no_cloudflared"))]
fn cloudflared_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(CloudflaredModule::new())
}

fn portforward_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(PortForwardModule::new())
}

#[cfg(not(feature = "no_protoroute"))]
fn protoroute_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(ProtoRouteModule::new())
}

#[cfg(not(feature = "no_stun"))]
fn stun_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(StunModule::new())
}

#[cfg(not(feature = "no_webterminal"))]
fn webterminal_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(WebTerminalModule::new())
}

#[cfg(not(feature = "no_cron"))]
fn cron_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(CronModule::new())
}

#[cfg(not(feature = "no_ddns"))]
fn ddns_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(DdnsModule::new())
}

#[cfg(not(feature = "no_docker"))]
fn docker_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(DockerModule::new())
}

#[cfg(not(feature = "no_guard"))]
fn guard_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(GuardModule::new())
}

#[cfg(not(feature = "no_nettools"))]
fn nettools_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(NettoolsModule::new())
}

#[cfg(not(feature = "no_notify"))]
fn notify_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(NotifyModule::new())
}

#[cfg(not(feature = "no_webdav"))]
fn webdav_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(WebDavModule::new())
}

#[cfg(not(feature = "no_ftp"))]
fn ftp_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(FtpModule::new())
}

#[cfg(not(feature = "no_smb"))]
fn smb_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(SmbModule::new())
}

#[cfg(not(feature = "no_filebrowser"))]
fn filebrowser_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(FileBrowserModule::new())
}

#[cfg(not(feature = "no_knock"))]
fn knock_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(KnockModule::new())
}

#[cfg(not(feature = "no_wol"))]
fn wol_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(WolModule::new())
}

#[cfg(not(feature = "no_perf"))]
fn perf_module(wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(PerfModule::with_source(Arc::new(SystemSource::new(
        wiring.config_dir.clone(),
    ))))
}

#[cfg(not(feature = "no_ntfy"))]
fn ntfy_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(NtfyModule::new())
}

#[cfg(not(feature = "no_tailscale"))]
fn tailscale_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(TailscaleModule::new())
}

#[cfg(not(feature = "no_netbird"))]
fn netbird_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(NetBirdModule::new())
}

#[cfg(not(feature = "no_easytier"))]
fn easytier_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(EasyTierModule::new())
}

#[cfg(not(feature = "no_frp"))]
fn frp_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(FrpModule::new())
}

fn ssl_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(SslModule::new())
}

#[cfg(not(feature = "no_waf"))]
fn waf_module(wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    match wiring.waf_state() {
        Some(state) => Box::new(WafModule::from_state(state.clone())),
        None => Box::new(WafModule::new()),
    }
}

#[cfg(not(feature = "no_storage"))]
fn storage_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(StorageModule::new())
}

#[cfg(not(feature = "no_backup"))]
fn backup_module(_wiring: &Wiring, _id: &'static str) -> Box<dyn Module> {
    Box::new(BackupModule::new())
}

#[cfg(test)]
mod tests {
    use super::{catalog, is_built, order, requires, Registry, CORE_MODULES, MODULE_IDS};

    #[test]
    fn catalog_matches_contract_count() {
        assert_eq!(catalog().count(), 28);
        assert_eq!(MODULE_IDS.len(), 28);
        assert_eq!(order("backup"), 27);
    }

    #[test]
    fn core_and_dependencies_match_go() {
        assert_eq!(CORE_MODULES, &["portforward", "ssl", "webservice"]);
        assert_eq!(requires("webservice"), &["ssl", "waf"]);
        assert_eq!(requires("ftp"), &["ssl"]);
        assert_eq!(requires("backup"), &[] as &[&str]);
    }

    #[test]
    fn default_registry_builds_in_catalog_order() {
        let registry = Registry::new(".");
        let built: Vec<&str> = MODULE_IDS
            .iter()
            .copied()
            .filter(|id| is_built(id))
            .collect();
        assert_eq!(registry.built(), built);
        let absent = registry.absent();
        assert_eq!(absent.len(), MODULE_IDS.len() - built.len());
        for info in &absent {
            assert!(!is_built(info.id), "{} 不应出现在 absent 列表", info.id);
        }
        let modules = registry.build();
        assert_eq!(modules.len(), built.len());
        for (module, expected) in modules.iter().zip(built.iter()) {
            assert_eq!(module.id(), *expected);
        }
    }

    #[cfg(not(feature = "no_waf"))]
    #[test]
    fn registry_wires_waf_instance_check_into_webservice_batch() {
        use gately_module::Request;

        fn json_request(method: &str, path: &str, body: &[u8]) -> Request {
            let mut request = Request::new(method, path);
            request.body = body.to_vec();
            request
        }

        fn key_starting(body: &[u8], prefix: &str) -> String {
            let text = String::from_utf8_lossy(body);
            text.split("\"key\":\"")
                .filter_map(|part| part.split('"').next())
                .find(|key| key.starts_with(prefix))
                .expect("响应应包含目标 key")
                .to_owned()
        }

        let modules = Registry::new(".").build();
        let waf = modules
            .iter()
            .find(|module| module.id() == "waf")
            .expect("waf 应已注册");
        let webservice = modules
            .iter()
            .find(|module| module.id() == "webservice")
            .expect("webservice 应已注册");

        let created = waf
            .handle(&json_request(
                "POST",
                "/api/waf/instances",
                br#"{"name":"w1"}"#,
            ))
            .expect("WAF 应处理实例创建");
        assert_eq!(created.status, 200);
        let waf_key = key_starting(&created.body, "waf");
        assert!(!waf_key.is_empty());

        let created = webservice
            .handle(&json_request(
                "POST",
                "/api/webservice/listeners",
                br#"{"name":"web","port":80,"sites":[{"key":"a","name":"a","domains":["a.example.com"],"targets":["http://127.0.0.1:8080"]}]}"#,
            ))
            .expect("webservice 应处理监听创建");
        assert_eq!(
            created.status,
            200,
            "{}",
            String::from_utf8_lossy(&created.body)
        );
        let listener_key = key_starting(&created.body, "listeners");

        let unknown_body = format!(
            r#"{{"sites":[{{"listener":"{listener_key}","site":"a"}}],"action":"set","options":{{"waf":"missing"}}}}"#
        );
        let rejected = webservice
            .handle(&json_request(
                "POST",
                "/api/webservice/sites/batch",
                unknown_body.as_bytes(),
            ))
            .expect("webservice 应处理批量设置");
        assert_eq!(rejected.status, 400);
        assert!(String::from_utf8_lossy(&rejected.body).contains("引用的 WAF 实例不存在"));

        let known_body = format!(
            r#"{{"sites":[{{"listener":"{listener_key}","site":"a"}}],"action":"set","options":{{"waf":"{waf_key}"}}}}"#
        );
        let accepted = webservice
            .handle(&json_request(
                "POST",
                "/api/webservice/sites/batch",
                known_body.as_bytes(),
            ))
            .expect("webservice 应处理批量设置");
        assert_eq!(
            accepted.status,
            200,
            "{}",
            String::from_utf8_lossy(&accepted.body)
        );
    }

    #[test]
    fn webservice_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "webservice")
            .expect("webservice 应已注册");
        assert_eq!(module.title(), "Web 服务");
        let routes = module.routes();
        assert_eq!(routes.len(), 82);
        assert!(routes
            .contains(&gately_module::Route::new("GET", "settings").scoped("webservice:read")));
    }

    #[test]
    fn portforward_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "portforward")
            .expect("portforward 应已注册");
        assert_eq!(module.title(), "端口转发");
        let routes = module.routes();
        assert_eq!(routes.len(), 12);
        for route in [
            gately_module::Route::new("GET", "rules").scoped("portforward:read"),
            gately_module::Route::new("POST", "rules").scoped("portforward:write"),
            gately_module::Route::new("POST", "rules/{key}/copy").scoped("portforward:write"),
            gately_module::Route::new("PUT", "rules/{key}").scoped("portforward:write"),
            gately_module::Route::new("DELETE", "rules/{key}").scoped("portforward:write"),
            gately_module::Route::new("PUT", "rules-group").scoped("portforward:write"),
            gately_module::Route::new("GET", "settings").scoped("portforward:read"),
            gately_module::Route::new("PUT", "settings").scoped("portforward:write"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }

    #[cfg(not(feature = "no_protoroute"))]
    #[test]
    fn protoroute_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "protoroute")
            .expect("protoroute 应已注册");
        assert_eq!(module.title(), "协议分流");
        let routes = module.routes();
        assert_eq!(routes.len(), 12);
        for route in [
            gately_module::Route::new("GET", "rules").scoped("protoroute:read"),
            gately_module::Route::new("POST", "rules").scoped("protoroute:write"),
            gately_module::Route::new("PUT", "rules-order").scoped("protoroute:write"),
            gately_module::Route::new("POST", "rules-delete").scoped("protoroute:write"),
            gately_module::Route::new("PUT", "settings").scoped("protoroute:write"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }

    #[cfg(not(feature = "no_stun"))]
    #[test]
    fn stun_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "stun")
            .expect("stun 应已注册");
        assert_eq!(module.title(), "STUN 穿透");
        let routes = module.routes();
        assert_eq!(routes.len(), 15);
        for route in [
            gately_module::Route::new("GET", "rules").scoped("stun:read"),
            gately_module::Route::new("POST", "rules/{key}/restart").scoped("stun:write"),
            gately_module::Route::new("GET", "netinterfaces").scoped("stun:read"),
            gately_module::Route::new("POST", "test-hook").scoped("stun:write"),
            gately_module::Route::new("GET", "settings").scoped("stun:read"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }

    #[cfg(not(feature = "no_webdav"))]
    #[test]
    fn webdav_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "webdav")
            .expect("webdav 应已注册");
        assert_eq!(module.title(), "WebDAV 服务");
        assert_eq!(module.routes().len(), 5);
    }

    #[cfg(not(feature = "no_ftp"))]
    #[test]
    fn ftp_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "ftp")
            .expect("ftp 应已注册");
        assert_eq!(module.title(), "FTP 服务");
        assert_eq!(module.routes().len(), 5);
    }

    #[cfg(not(feature = "no_smb"))]
    #[test]
    fn smb_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "smb")
            .expect("smb 应已注册");
        assert_eq!(module.title(), "SMB 服务");
        assert_eq!(module.routes().len(), 5);
    }

    #[cfg(not(feature = "no_filebrowser"))]
    #[test]
    fn filebrowser_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "filebrowser")
            .expect("filebrowser 应已注册");
        assert_eq!(module.title(), "File Browser");
        assert_eq!(module.routes().len(), 21);
    }

    #[cfg(not(feature = "no_knock"))]
    #[test]
    fn knock_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "knock")
            .expect("knock 应已注册");
        assert_eq!(module.title(), "端口敲门");
        assert_eq!(module.routes().len(), 16);
    }

    #[cfg(not(feature = "no_wol"))]
    #[test]
    fn wol_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "wol")
            .expect("wol 应已注册");
        assert_eq!(module.title(), "网络唤醒");
        assert_eq!(module.routes().len(), 22);
    }

    #[cfg(not(feature = "no_perf"))]
    #[test]
    fn perf_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "perf")
            .expect("perf 应已注册");
        assert_eq!(module.title(), "性能监控");
        assert_eq!(module.routes().len(), 15);
    }

    #[cfg(not(feature = "no_ntfy"))]
    #[test]
    fn ntfy_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "ntfy")
            .expect("ntfy 应已注册");
        assert_eq!(module.title(), "ntfy");
        assert_eq!(module.routes().len(), 13);
    }

    #[cfg(not(feature = "no_tailscale"))]
    #[test]
    fn tailscale_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "tailscale")
            .expect("tailscale 应已注册");
        assert_eq!(module.title(), "Tailscale 组网");
        let routes = module.routes();
        assert_eq!(routes.len(), 24);
        assert!(
            routes.contains(&gately_module::Route::new("GET", "settings").scoped("tailscale:read"))
        );
        assert!(
            routes.contains(&gately_module::Route::new("GET", "status").scoped("tailscale:read"))
        );
    }

    #[cfg(not(feature = "no_netbird"))]
    #[test]
    fn netbird_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "netbird")
            .expect("netbird 应已注册");
        assert_eq!(module.title(), "NetBird 组网");
        let routes = module.routes();
        assert_eq!(routes.len(), 24);
        assert!(
            routes.contains(&gately_module::Route::new("GET", "settings").scoped("netbird:read"))
        );
        assert!(routes.contains(&gately_module::Route::new("GET", "status").scoped("netbird:read")));
    }

    #[cfg(not(feature = "no_easytier"))]
    #[test]
    fn easytier_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "easytier")
            .expect("easytier 应已注册");
        assert_eq!(module.title(), "EasyTier 组网");
        let routes = module.routes();
        assert_eq!(routes.len(), 23);
        assert!(
            routes.contains(&gately_module::Route::new("GET", "settings").scoped("easytier:read"))
        );
        assert!(
            routes.contains(&gately_module::Route::new("GET", "status").scoped("easytier:read"))
        );
    }

    #[cfg(not(feature = "no_frp"))]
    #[test]
    fn frp_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "frp")
            .expect("frp 应已注册");
        assert_eq!(module.title(), "frp 内网穿透");
        let routes = module.routes();
        assert_eq!(routes.len(), 47);
        assert!(routes.contains(&gately_module::Route::new("GET", "settings").scoped("frp:read")));
        assert!(routes.contains(&gately_module::Route::new("GET", "status").scoped("frp:read")));
    }

    #[test]
    fn ssl_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "ssl")
            .expect("ssl 应已注册");
        assert_eq!(module.title(), "SSL 证书");
        let routes = module.routes();
        assert_eq!(routes.len(), 20);
        for route in [
            gately_module::Route::new("GET", "certs").scoped("ssl:read"),
            gately_module::Route::new("POST", "certs/{key}/copy").scoped("ssl:write"),
            gately_module::Route::new("GET", "settings").scoped("ssl:read"),
            gately_module::Route::new("PUT", "settings").scoped("ssl:write"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }

    #[cfg(not(feature = "no_waf"))]
    #[test]
    fn waf_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "waf")
            .expect("waf 应已注册");
        assert_eq!(module.title(), "WAF 防火墙");
        let routes = module.routes();
        assert_eq!(routes.len(), 13);
        for route in [
            gately_module::Route::new("GET", "instances").scoped("waf:read"),
            gately_module::Route::new("POST", "safeline/test").scoped("waf:write"),
            gately_module::Route::new("GET", "crs").scoped("waf:read"),
            gately_module::Route::new("GET", "crs/{file}").scoped("waf:read"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }

    #[cfg(not(feature = "no_storage"))]
    #[test]
    fn storage_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "storage")
            .expect("storage 应已注册");
        assert_eq!(module.title(), "存储挂载");
        let routes = module.routes();
        assert_eq!(routes.len(), 36);
        for route in [
            gately_module::Route::new("GET", "mounts").scoped("storage:read"),
            gately_module::Route::new("POST", "mounts/{key}/copy").scoped("storage:write"),
            gately_module::Route::new("GET", "mounts/{key}/secrets").scoped("storage:write"),
            gately_module::Route::new("GET", "rclone").scoped("storage:read"),
            gately_module::Route::new("DELETE", "files/{key}").scoped("storage:write"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }

    #[cfg(not(feature = "no_backup"))]
    #[test]
    fn backup_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "backup")
            .expect("backup 应已注册");
        assert_eq!(module.title(), "配置备份");
        let routes = module.routes();
        assert_eq!(routes.len(), 18);
        for route in [
            gately_module::Route::new("GET", "targets").scoped("backup:read"),
            gately_module::Route::new("POST", "run").scoped("backup:write"),
            gately_module::Route::new("GET", "secrets").scoped("!denied"),
            gately_module::Route::new("GET", "local/{name}").scoped("!denied"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }

    #[test]
    fn requires_only_keeps_compiled_dependencies() {
        let registry = Registry::new(".");
        let deps = registry.requires();
        #[cfg(not(feature = "no_waf"))]
        assert_eq!(
            deps.get("webservice").map(Vec::as_slice),
            Some(&["ssl", "waf"][..])
        );
        #[cfg(feature = "no_waf")]
        assert_eq!(
            deps.get("webservice").map(Vec::as_slice),
            Some(&["ssl"][..])
        );
    }

    #[test]
    fn absent_modules_report_catalog_entries() {
        let registry = Registry::new(".");
        let absent = registry.absent();
        for id in MODULE_IDS {
            let expected = !is_built(id);
            assert_eq!(
                absent.iter().any(|info| info.id == *id),
                expected,
                "模块 {} 的 absent 状态与 feature 不一致",
                id
            );
        }
        assert!(is_built("portforward"));
    }

    #[cfg(not(feature = "no_webterminal"))]
    #[test]
    fn webterminal_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "webterminal")
            .expect("webterminal 应已注册");
        assert_eq!(module.title(), "Web 终端");
        let routes = module.routes();
        assert_eq!(routes.len(), 60);
        for route in [
            gately_module::Route::new("GET", "connections"),
            gately_module::Route::new("GET", "connections/{key}/secrets"),
            gately_module::Route::new("POST", "connections/test"),
            gately_module::Route::new("GET", "credentials/{key}/secrets"),
            gately_module::Route::new("GET", "sessions"),
            gately_module::Route::new("POST", "security/verify2fa"),
            gately_module::Route::new("GET", "sftp/{key}/preview-archive"),
            gately_module::Route::new("DELETE", "splitlayout"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }

    #[cfg(not(feature = "no_docker"))]
    #[test]
    fn docker_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "docker")
            .expect("docker 应已注册");
        assert_eq!(module.title(), "Docker");
        let routes = module.routes();
        assert_eq!(routes.len(), 65);
        for route in [
            gately_module::Route::new("GET", "tasks"),
            gately_module::Route::new("GET", "settings/secrets"),
            gately_module::Route::new("POST", "images/upgrade-check"),
            gately_module::Route::new("POST", "containers/{id}/upgrade"),
            gately_module::Route::new("POST", "containers/{id}/files/upload"),
            gately_module::Route::new("GET", "containers/{id}/exec"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }

    #[cfg(not(feature = "no_guard"))]
    #[test]
    fn guard_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "guard")
            .expect("guard 应已注册");
        assert_eq!(module.title(), "入侵防护");
        let routes = module.routes();
        assert_eq!(routes.len(), 19);
        for route in [
            gately_module::Route::new("GET", "jails").scoped("guard:read"),
            gately_module::Route::new("POST", "jails/{key}/copy").scoped("guard:write"),
            gately_module::Route::new("PUT", "jails-group").scoped("guard:write"),
            gately_module::Route::new("POST", "jails/test").scoped("guard:write"),
            gately_module::Route::new("GET", "status").scoped("guard:read"),
            gately_module::Route::new("DELETE", "bans").scoped("guard:write"),
            gately_module::Route::new("GET", "firewall/rules").scoped("guard:read"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }

    #[cfg(not(feature = "no_nettools"))]
    #[test]
    fn nettools_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "nettools")
            .expect("nettools 应已注册");
        assert_eq!(module.title(), "网络诊断");
        assert_eq!(
            module.routes(),
            vec![
                gately_module::Route::new("POST", "run"),
                gately_module::Route::new("GET", "tasks"),
                gately_module::Route::new("GET", "tasks/{id}"),
                gately_module::Route::new("DELETE", "tasks/{id}"),
                gately_module::Route::new("GET", "settings"),
                gately_module::Route::new("PUT", "settings"),
                gately_module::Route::new("GET", "networks"),
            ]
        );
    }

    #[cfg(not(feature = "no_cron"))]
    #[test]
    fn cron_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "cron")
            .expect("cron 应已注册");
        assert_eq!(module.title(), "计划任务");
        assert_eq!(
            module.routes(),
            vec![
                gately_module::Route::new("GET", "tasks"),
                gately_module::Route::new("POST", "tasks"),
                gately_module::Route::new("POST", "tasks/{key}/copy"),
                gately_module::Route::new("PUT", "tasks/{key}"),
                gately_module::Route::new("DELETE", "tasks/{key}"),
                gately_module::Route::new("PUT", "tasks/{key}/enable"),
                gately_module::Route::new("PUT", "tasks-order"),
                gately_module::Route::new("PUT", "tasks-enable"),
                gately_module::Route::new("POST", "tasks-delete"),
                gately_module::Route::new("PUT", "tasks-group"),
                gately_module::Route::new("POST", "tasks/{key}/run"),
                gately_module::Route::new("POST", "test"),
                gately_module::Route::new("POST", "parse"),
            ]
        );
    }

    #[cfg(not(feature = "no_ddns"))]
    #[test]
    fn ddns_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "ddns")
            .expect("ddns 应已注册");
        assert_eq!(module.title(), "动态域名");
        assert_eq!(
            module.routes(),
            vec![
                gately_module::Route::new("GET", "tasks"),
                gately_module::Route::new("POST", "tasks"),
                gately_module::Route::new("PUT", "tasks/{key}"),
                gately_module::Route::new("DELETE", "tasks/{key}"),
                gately_module::Route::new("POST", "tasks/{key}/copy"),
                gately_module::Route::new("PUT", "tasks/{key}/enable"),
                gately_module::Route::new("PUT", "tasks-order"),
                gately_module::Route::new("PUT", "tasks-enable"),
                gately_module::Route::new("POST", "tasks-delete"),
                gately_module::Route::new("PUT", "tasks-group"),
                gately_module::Route::new("GET", "tasks/{key}/secrets"),
                gately_module::Route::new("POST", "tasks/{key}/sync"),
                gately_module::Route::new("DELETE", "tasks/{key}/records/{rec}"),
                gately_module::Route::new("POST", "tasks/{key}/remote-delete"),
                gately_module::Route::new("PUT", "tasks/{key}/records-layout"),
                gately_module::Route::new("GET", "providers"),
                gately_module::Route::new("GET", "netinterfaces"),
                gately_module::Route::new("POST", "iptest"),
                gately_module::Route::new("POST", "test-webhook"),
                gately_module::Route::new("GET", "defaults"),
                gately_module::Route::new("GET", "settings"),
                gately_module::Route::new("PUT", "settings"),
            ]
        );
    }

    #[cfg(not(feature = "no_cloudflared"))]
    #[test]
    fn cloudflared_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "cloudflared")
            .expect("cloudflared 应已注册");
        assert_eq!(module.title(), "Cloudflare 隧道");
        let routes = module.routes();
        assert_eq!(routes.len(), 23);
        for route in [
            gately_module::Route::new("GET", "tunnels").scoped("cloudflared:read"),
            gately_module::Route::new("POST", "tunnels/{key}/restart").scoped("cloudflared:write"),
            gately_module::Route::new("PUT", "tunnels/{key}/ingress").scoped("cloudflared:write"),
            gately_module::Route::new("POST", "install").scoped("cloudflared:write"),
            gately_module::Route::new("DELETE", "install/backups/{id}").scoped("cloudflared:write"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }

    #[cfg(not(feature = "no_notify"))]
    #[test]
    fn notify_module_uses_go_route_contract() {
        let modules = Registry::new(".").build();
        let module = modules
            .iter()
            .find(|module| module.id() == "notify")
            .expect("notify 应已注册");
        assert_eq!(module.title(), "通知中心");
        let routes = module.routes();
        assert_eq!(routes.len(), 29);
        for route in [
            gately_module::Route::new("GET", "channels"),
            gately_module::Route::new("GET", "channels/{key}/secrets"),
            gately_module::Route::new("GET", "rules"),
            gately_module::Route::new("PUT", "settings"),
            gately_module::Route::new("GET", "event-types"),
            gately_module::Route::new("POST", "channels/test-webhook"),
            gately_module::Route::new("DELETE", "pending"),
        ] {
            assert!(routes.contains(&route), "缺少路由 {:?}", route);
        }
    }
}
