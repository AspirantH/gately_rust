use gately_app::Options;
use gately_registry::{catalog, requires, Registry};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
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
            let registry = Registry::new("data");
            let mut opts = Options::new("data");
            opts.modules = registry.build();
            match gately_app::App::new(opts) {
                Ok(app) => println!(
                    "gately-rust skeleton: {} modules registered, HTTP server not implemented yet",
                    app.modules().len()
                ),
                Err(err) => eprintln!("configuration error: {err}"),
            }
        }
        Some(other) => eprintln!("unknown command: {}", other),
    }
}
