use gately_registry::{catalog, requires};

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
            println!("gately-rust skeleton: server not implemented yet");
        }
        Some(other) => eprintln!("unknown command: {}", other),
    }
}
