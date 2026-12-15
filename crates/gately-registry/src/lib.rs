//! Go 版 `internal/modules/registry` 的 Rust 对应物。
//!
//! `Cargo.toml` 中的 `no_<module>` feature 对应 Go 的 `//go:build !no_<module>` build tag。
//! 默认构建包含全部 28 个模块，顺序与 `contracts/modules.json` 一致。

#[cfg(not(feature = "no_cloudflared"))]
use gately_cloudflared::Module as CloudflaredModule;
#[cfg(not(feature = "no_cron"))]
use gately_cron::Module as CronModule;
#[cfg(not(feature = "no_ddns"))]
use gately_ddns::Module as DdnsModule;
#[cfg(not(feature = "no_docker"))]
use gately_docker::Module as DockerModule;
#[cfg(not(feature = "no_guard"))]
use gately_guard::GuardModule;
use gately_module::{Env, Info, Module, ModuleError, Route, Runtime};
#[cfg(not(feature = "no_nettools"))]
use gately_nettools::Module as NettoolsModule;
#[cfg(not(feature = "no_notify"))]
use gately_notify::Module as NotifyModule;
use gately_portforward::Module as PortForwardModule;
#[cfg(not(feature = "no_protoroute"))]
use gately_protoroute::Module as ProtoRouteModule;
#[cfg(not(feature = "no_stun"))]
use gately_stun::Module as StunModule;
#[cfg(not(feature = "no_webterminal"))]
use gately_webterminal::Module as WebTerminalModule;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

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
}

impl Wiring {
    fn new(config_dir: PathBuf) -> Self {
        Self {
            config_dir,
            capabilities: HashSet::new(),
        }
    }

    fn prepare(&mut self, capability: &'static str) {
        self.capabilities.insert(capability);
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

macro_rules! part {
    ($id:expr) => {
        Part::new($id, placeholder_module)
    };
    ($id:expr, $capability:expr) => {
        Part::new($id, placeholder_module).with_capability($capability)
    };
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
    parts.push(part!("tailscale"));
    #[cfg(not(feature = "no_netbird"))]
    parts.push(part!("netbird"));
    #[cfg(not(feature = "no_easytier"))]
    parts.push(part!("easytier"));
    #[cfg(not(feature = "no_frp"))]
    parts.push(part!("frp"));
    #[cfg(not(feature = "no_cloudflared"))]
    parts.push(Part::new("cloudflared", cloudflared_module));
    parts.push(part!("ssl", "certs"));
    #[cfg(not(feature = "no_waf"))]
    parts.push(part!("waf", "waf"));
    parts.push(Part::new("webservice", webservice_module).with_capability("web"));
    #[cfg(not(feature = "no_guard"))]
    parts.push(Part::new("guard", guard_module));
    #[cfg(not(feature = "no_knock"))]
    parts.push(part!("knock"));
    #[cfg(not(feature = "no_wol"))]
    parts.push(part!("wol"));
    #[cfg(not(feature = "no_webterminal"))]
    parts.push(Part::new("webterminal", webterminal_module));
    #[cfg(not(feature = "no_cron"))]
    parts.push(Part::new("cron", cron_module));
    #[cfg(not(feature = "no_docker"))]
    parts.push(Part::new("docker", docker_module));
    #[cfg(not(feature = "no_webdav"))]
    parts.push(part!("webdav"));
    #[cfg(not(feature = "no_ftp"))]
    parts.push(part!("ftp"));
    #[cfg(not(feature = "no_smb"))]
    parts.push(part!("smb"));
    #[cfg(not(feature = "no_filebrowser"))]
    parts.push(part!("filebrowser"));
    #[cfg(not(feature = "no_storage"))]
    parts.push(part!("storage", "storage"));
    #[cfg(not(feature = "no_notify"))]
    parts.push(Part::new("notify", notify_module).with_capability("notifier"));
    #[cfg(not(feature = "no_ntfy"))]
    parts.push(part!("ntfy"));
    #[cfg(not(feature = "no_perf"))]
    parts.push(part!("perf"));
    #[cfg(not(feature = "no_nettools"))]
    parts.push(Part::new("nettools", nettools_module));
    #[cfg(not(feature = "no_backup"))]
    parts.push(part!("backup"));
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
        }
        self.sorted_parts()
            .into_iter()
            .map(|part| (part.create)(&wiring, part.id))
            .collect()
    }
}

struct PlaceholderModule {
    info: Info,
    config_dir: PathBuf,
    initialized: bool,
    started: bool,
    stopped: bool,
    access_logger: bool,
}

impl PlaceholderModule {
    fn new(id: &'static str, config_dir: PathBuf, access_logger: bool) -> Self {
        Self {
            info: Info::new(id, id),
            config_dir,
            initialized: false,
            started: false,
            stopped: false,
            access_logger,
        }
    }
}

impl Module for PlaceholderModule {
    fn id(&self) -> &'static str {
        self.info.id
    }

    fn title(&self) -> &'static str {
        self.info.title
    }

    fn init(&mut self, env: &Env) -> Result<(), ModuleError> {
        self.config_dir = env.config_dir.clone();
        self.initialized = true;
        Ok(())
    }

    fn start(&mut self, runtime: &Runtime) -> Result<(), ModuleError> {
        if runtime.is_cancelled() {
            return Err(ModuleError("runtime cancelled".into()));
        }
        self.started = true;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), ModuleError> {
        self.stopped = true;
        Ok(())
    }

    fn routes(&self) -> Vec<Route> {
        vec![Route::new("GET", format!("/api/{}/", self.info.id))]
    }

    fn is_access_logger(&self) -> bool {
        self.access_logger
    }
}

fn placeholder_module(wiring: &Wiring, id: &'static str) -> Box<dyn Module> {
    Box::new(PlaceholderModule::new(id, wiring.config_dir.clone(), false))
}

fn webservice_module(wiring: &Wiring, id: &'static str) -> Box<dyn Module> {
    Box::new(PlaceholderModule::new(id, wiring.config_dir.clone(), true))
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
