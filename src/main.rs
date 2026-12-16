use gately_app::{AppHandler, Options};
use gately_http::Server;
use gately_module::Runtime;
use gately_registry::{catalog, requires, Registry};
use std::env;
use std::sync::Arc;

#[derive(Debug, Default)]
struct Cli {
    command: Option<String>,
    config_dir: Option<String>,
    listen: Option<String>,
    safe_path: Option<String>,
    demo: bool,
    api_docs: Option<String>,
}

fn parse_args(args: &[String]) -> Cli {
    let mut cli = Cli::default();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "-c" => {
                if let Some(value) = args.get(index + 1) {
                    cli.config_dir = Some(value.clone());
                    index += 1;
                }
            }
            "-listen" => {
                if let Some(value) = args.get(index + 1) {
                    cli.listen = Some(value.clone());
                    index += 1;
                }
            }
            "-safe-path" => {
                if let Some(value) = args.get(index + 1) {
                    cli.safe_path = Some(value.clone());
                    index += 1;
                }
            }
            "-demo" => cli.demo = true,
            "-api-docs" => {
                if let Some(value) = args.get(index + 1) {
                    cli.api_docs = Some(value.clone());
                    index += 1;
                }
            }
            "-version" => cli.command = Some("version".into()),
            "-modules" => cli.command = Some("modules".into()),
            "version" | "modules" | "serve" => {
                cli.command = Some(args[index].clone());
            }
            other => eprintln!("unknown argument: {other}"),
        }
        index += 1;
    }
    cli
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some(gately_docker::SELF_UPGRADE_COMMAND) {
        std::process::exit(gately_docker::run_self_upgrade_cli(&args[1..]));
    }
    gately_knockgate::install();
    let cli = parse_args(&args);
    if cli.demo {
        env::set_var("GATELY_DEMO", "1");
    }
    if let Some(dir) = cli.api_docs.clone() {
        match gately_openapi::export_api_docs(&dir) {
            Ok(count) => println!("exported {count} API docs files to {dir}"),
            Err(err) => {
                eprintln!("api docs export error: {err}");
                std::process::exit(1);
            }
        }
        return;
    }
    match cli.command.as_deref() {
        Some("version") => println!("gately-rust {}", env!("CARGO_PKG_VERSION")),
        Some("modules") => {
            for module in catalog() {
                println!("{} {}", module.id, module.title);
                for dep in requires(module.id) {
                    println!("  requires: {}", dep);
                }
            }
        }
        Some("serve") | None => {
            let config_dir = cli
                .config_dir
                .unwrap_or_else(|| env::var("GATELY_CONFIG_DIR").unwrap_or_else(|_| "data".into()));
            let registry = Registry::new(&config_dir);
            let mut opts = Options::new(&config_dir);
            opts.listen = cli.listen;
            opts.safe_path = cli.safe_path;
            opts.modules = registry.build();
            match gately_app::App::new(opts) {
                Ok(mut app) => {
                    let settings = app.settings().clone();
                    app.init_all();
                    let runtime = Runtime::new();
                    app.start_all(&runtime);
                    let handler = match AppHandler::with_auth(app, &config_dir) {
                        Ok(handler) => {
                            let restart = Arc::clone(&runtime);
                            Arc::new(handler.with_restart(move || restart.cancel()))
                        }
                        Err(err) => {
                            eprintln!("authentication setup error: {err}");
                            return;
                        }
                    };
                    if !gately_app::demo_enabled() {
                        handler.start_net_traffic_sampler(Arc::clone(&runtime));
                    }
                    match Server::bind(settings, handler.clone()) {
                        Ok(server) => {
                            // 用实际监听地址登记后台，端口 0 或 ":port" 配置也能正确识别回环请求。
                            match server.local_addr() {
                                Ok(addr) => {
                                    println!("gately-rust listening on {addr}");
                                    gately_webservice::set_admin_listen(&[addr.to_string()]);
                                }
                                Err(err) => eprintln!("local address error: {err}"),
                            }
                            if let Err(err) = server.run(&runtime) {
                                eprintln!("http server error: {err}");
                            }
                            gately_webservice::set_admin_listen(&[]);
                        }
                        Err(err) => eprintln!("listen error: {err}"),
                    }
                    handler.flush_net_traffic();
                    let app = handler.app();
                    app.lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .stop_all();
                    runtime.cancel();
                }
                Err(err) => eprintln!("configuration error: {err}"),
            }
        }
        Some(other) => eprintln!("unknown command: {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::parse_args;

    #[test]
    fn parses_openwrt_init_arguments() {
        let args = vec![
            "-c".into(),
            "/etc/gately".into(),
            "-listen".into(),
            ":16681".into(),
            "-safe-path".into(),
            "/entry".into(),
            "-demo".into(),
        ];
        let cli = parse_args(&args);
        assert_eq!(cli.config_dir.as_deref(), Some("/etc/gately"));
        assert_eq!(cli.listen.as_deref(), Some(":16681"));
        assert_eq!(cli.safe_path.as_deref(), Some("/entry"));
        assert!(cli.demo);
    }

    #[test]
    fn parses_api_docs_output_directory() {
        let args = vec!["-api-docs".into(), "docs/api".into()];
        let cli = parse_args(&args);
        assert_eq!(cli.api_docs.as_deref(), Some("docs/api"));
    }
}
