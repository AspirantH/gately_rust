//! 扫描工作区的 `web/dist`，生成编译期静态资源表。
//!
//! 生成文件只保存请求路径（以 `/` 开头的逻辑路径）、`include_bytes!` 数据、
//! content-type 与是否为 gzip 字节；不会把构建机绝对路径写进响应内容。

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

struct Asset {
    /// 相对 `CARGO_MANIFEST_DIR` 的源文件路径，供 `include_bytes!` 使用。
    source: String,
    content_type: &'static str,
    gzip: bool,
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("缺少 CARGO_MANIFEST_DIR"));
    let dist = manifest_dir.join("../../web/dist");
    println!("cargo:rerun-if-changed={}", dist.display());

    let mut plain = BTreeMap::new();
    let mut gzip = BTreeMap::new();
    if dist.is_dir() {
        collect(&dist, &dist, &mut plain, &mut gzip);
    }

    // 同名文件非 gzip 版本优先；gzip 版本仅在不存在原文件时提供逻辑路径。
    let mut entries = plain;
    for (path, asset) in gzip {
        entries.entry(path).or_insert(asset);
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("缺少 OUT_DIR"));
    fs::write(out_dir.join("web_assets.rs"), render(&entries)).expect("无法写入 web_assets.rs");
}

fn collect(
    root: &Path,
    dir: &Path,
    plain: &mut BTreeMap<String, Asset>,
    gzip: &mut BTreeMap<String, Asset>,
) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = read_dir
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    paths.sort();

    for path in paths {
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.is_dir() {
            collect(root, &path, plain, gzip);
            continue;
        }
        if !metadata.is_file() {
            continue;
        }
        let Some(relative) = path.strip_prefix(root).ok() else {
            continue;
        };
        let Some(url_path) = safe_url_path(relative) else {
            continue;
        };
        let Some(source) = source_path(relative) else {
            continue;
        };

        if let Some(logical) = url_path.strip_suffix(".gz") {
            if logical.is_empty() {
                continue;
            }
            gzip.insert(
                logical.to_owned(),
                Asset {
                    source,
                    content_type: content_type(logical),
                    gzip: true,
                },
            );
        } else {
            let content_type = content_type(&url_path);
            plain.insert(
                url_path,
                Asset {
                    source,
                    content_type,
                    gzip: false,
                },
            );
        }
    }
}

/// 只接受由普通文件名组成的相对路径，拒绝 `.`/`..`、隐藏文件及会破坏 URL 或 Rust 字符串的字符。
fn safe_url_path(path: &Path) -> Option<String> {
    let mut segments = Vec::new();
    for component in path.components() {
        let Component::Normal(name) = component else {
            return None;
        };
        let name = name.to_str()?;
        if name.is_empty()
            || name.starts_with('.')
            || name.chars().any(|c| {
                c.is_control() || matches!(c, '/' | '\\' | ':' | '"' | '\'' | '?' | '#' | ' ')
            })
        {
            return None;
        }
        segments.push(name);
    }
    if segments.is_empty() {
        return None;
    }
    Some(format!("/{}", segments.join("/")))
}

fn source_path(path: &Path) -> Option<String> {
    let mut segments = Vec::new();
    for component in path.components() {
        let Component::Normal(name) = component else {
            return None;
        };
        segments.push(name.to_str()?.to_owned());
    }
    (!segments.is_empty()).then(|| segments.join("/"))
}

fn content_type(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    let extension = lower
        .rsplit_once('.')
        .map(|(_, extension)| extension)
        .unwrap_or("");
    match extension {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "wasm" => "application/wasm",
        "map" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn render(entries: &BTreeMap<String, Asset>) -> String {
    let mut output = String::from("// 由 build.rs 生成，请勿手工编辑。\n");
    output.push_str("pub(crate) static WEB_ASSETS: &[WebAsset] = &[\n");
    for (path, asset) in entries {
        output.push_str("    WebAsset {\n");
        output.push_str(&format!("        path: {},\n", rust_string(path)));
        output.push_str(&format!(
            "        bytes: include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../../web/dist/{}\")),\n",
            asset.source
        ));
        output.push_str(&format!(
            "        content_type: {},\n",
            rust_string(asset.content_type)
        ));
        output.push_str(&format!("        gzip: {},\n", asset.gzip));
        output.push_str("    },\n");
    }
    output.push_str("];\n");
    output
}

fn rust_string(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + 2);
    escaped.push('"');
    for c in value.chars() {
        match c {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            _ => escaped.push(c),
        }
    }
    escaped.push('"');
    escaped
}
