//! `GET /api/webservice/errorpages/styles` 的内置错误页样式。
//!
//! 模板源从 Go `internal/webpage` 抽取到 `errorstyles.json`，这里用 std-only 的迷你
//! `html/template` 子集渲染：支持 `define/template/if/else if/else/end/with/not/or/ge/eq`
//! 与字段插值，插值按 Go 的 HTML 转义规则输出，预览页再插入 CSP/referrer meta。

use crate::runtime;
use gately_i18n::Lang;
use gately_module::{Request, Response};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::OnceLock;

const SAMPLE_HOST: &str = "www.example.com";
const SAMPLE_PATH: &str = "/missing/page";
const DEFAULT_PREVIEW_CODE: u16 = 502;
const VOID_TAGS: [&str; 14] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

const STYLE_TEXTS: [(&str, &str); 17] = [
    ("retry", "重新加载"),
    ("home", "返回首页"),
    ("status", "状态码"),
    ("host", "主机"),
    ("time", "时间"),
    ("browser", "浏览器"),
    ("you", "你"),
    ("gateway", "网关"),
    ("site", "站点"),
    ("ok", "正常"),
    ("failed", "出错"),
    ("missing", "未找到"),
    ("what", "发生了什么？"),
    ("todo", "我该怎么办？"),
    (
        "todo5xx",
        "请稍后重试；如果问题持续出现，请联系网站管理员。",
    ),
    ("todo404", "请检查地址是否正确，或返回首页。"),
    ("todoOther", "请检查访问地址，或返回首页。"),
];

#[derive(Debug, Deserialize)]
struct StyleData {
    id: String,
    src: String,
}

#[derive(Debug, Deserialize)]
struct TemplateData {
    layout: String,
    error_body: String,
    shared: String,
    styles: Vec<StyleData>,
}

#[derive(Debug)]
enum Node {
    Text(String),
    Field(String),
    Template(String),
    If {
        branches: Vec<(String, Vec<Node>)>,
        else_nodes: Vec<Node>,
    },
}

#[derive(Debug)]
struct Partials {
    named: HashMap<String, Vec<Node>>,
    styles: Vec<(String, Vec<Node>)>,
}

#[derive(Debug)]
struct RenderData {
    code: u16,
    status: String,
    title: String,
    detail: String,
    hint: String,
    host: String,
    path: String,
    time: String,
    lang: String,
    icon: &'static str,
    retry: bool,
    home: bool,
    action: String,
    action_text: String,
    texts: HashMap<&'static str, String>,
}

/// `GET /api/webservice/errorpages/styles` 的处理器。
pub fn handle_error_styles(request: &Request) -> Response {
    let code = preview_code(&request.query);
    let accept_language = request
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("accept-language"))
        .map(|(_, value)| value.as_str())
        .unwrap_or_default();
    let lang = gately_i18n::request_lang(accept_language);
    let data = render_data(code, lang);
    let partials = partials();
    let mut previews = Vec::with_capacity(partials.styles.len() + 1);
    previews.push(json!({"id": "", "html": render_style("", &data, partials)}));
    for (id, _) in &partials.styles {
        previews.push(json!({"id": id, "html": render_style(id, &data, partials)}));
    }
    super::json_response(json!(previews))
}

/// 与 Go `webpage.HasStyle` 一致：判断是否为内置风格（不含空 ID 的默认样式）。
pub(crate) fn has_style(id: &str) -> bool {
    templates().styles.iter().any(|style| style.id == id)
}

fn templates() -> &'static TemplateData {
    static DATA: OnceLock<TemplateData> = OnceLock::new();
    DATA.get_or_init(|| {
        serde_json::from_str(include_str!("errorstyles.json")).unwrap_or_else(|error| {
            panic!("内置错误页样式数据无效: {error}");
        })
    })
}

fn partials() -> &'static Partials {
    static DATA: OnceLock<Partials> = OnceLock::new();
    DATA.get_or_init(|| {
        let templates = templates();
        let mut sources = HashMap::new();
        sources.extend(extract_defines(&templates.layout));
        sources.extend(extract_defines(&templates.error_body));
        sources.extend(extract_defines(&templates.shared));
        let mut named = HashMap::with_capacity(sources.len());
        for (name, body) in sources {
            let mut cursor = 0;
            let (nodes, _) = parse_nodes(&body, &mut cursor);
            named.insert(name, nodes);
        }
        let mut styles = Vec::with_capacity(templates.styles.len());
        for style in &templates.styles {
            let sources = extract_defines(&style.src);
            let body = sources.get("page").cloned().unwrap_or_default();
            let mut cursor = 0;
            let (nodes, _) = parse_nodes(&body, &mut cursor);
            styles.push((style.id.clone(), nodes));
        }
        Partials { named, styles }
    })
}

fn extract_defines(source: &str) -> HashMap<String, String> {
    let mut defines = HashMap::new();
    let mut cursor = 0;
    while let Some(offset) = source[cursor..].find("{{define ") {
        let start = cursor + offset;
        let Some(end_offset) = source[start..].find("}}") else {
            break;
        };
        let action = &source[start + 2..start + end_offset];
        let name = quoted_name(action);
        let body_start = start + end_offset + 2;
        let mut position = body_start;
        let mut depth = 1;
        let mut body_end = source.len();
        while let Some(relative) = source[position..].find("{{") {
            let action_start = position + relative;
            let Some(relative_end) = source[action_start..].find("}}") else {
                break;
            };
            let action_end = action_start + relative_end;
            let inner = source[action_start + 2..action_end].trim();
            if inner.starts_with("if ")
                || inner.starts_with("with ")
                || inner.starts_with("define ")
            {
                depth += 1;
            } else if inner == "end" {
                depth -= 1;
                if depth == 0 {
                    body_end = action_start;
                    position = action_end + 2;
                    break;
                }
            }
            position = action_end + 2;
        }
        defines.insert(name, source[body_start..body_end].to_owned());
        cursor = position.max(body_start);
    }
    defines
}

fn parse_nodes(source: &str, cursor: &mut usize) -> (Vec<Node>, Option<String>) {
    let mut nodes = Vec::new();
    while *cursor < source.len() {
        let rest = &source[*cursor..];
        let Some(offset) = rest.find("{{") else {
            nodes.push(Node::Text(rest.to_owned()));
            *cursor = source.len();
            break;
        };
        if offset > 0 {
            nodes.push(Node::Text(rest[..offset].to_owned()));
        }
        let start = *cursor + offset;
        let Some(end_offset) = source[start + 2..].find("}}") else {
            nodes.push(Node::Text(source[start..].to_owned()));
            *cursor = source.len();
            break;
        };
        let end = start + 2 + end_offset;
        let action = source[start + 2..end].trim().to_owned();
        *cursor = end + 2;
        if action == "end" || action == "else" || action.starts_with("else if ") {
            return (nodes, Some(action));
        }
        if let Some(condition) = action.strip_prefix("if ") {
            let condition = condition.trim().to_owned();
            let (then_nodes, mut stop) = parse_nodes(source, cursor);
            let mut branches = vec![(condition, then_nodes)];
            while let Some(value) = stop.as_deref() {
                let Some(next) = value.strip_prefix("else if ") else {
                    break;
                };
                let condition = next.trim().to_owned();
                let (branch_nodes, next_stop) = parse_nodes(source, cursor);
                branches.push((condition, branch_nodes));
                stop = next_stop;
            }
            let else_nodes = if stop.as_deref() == Some("else") {
                let (nodes, _) = parse_nodes(source, cursor);
                nodes
            } else {
                Vec::new()
            };
            nodes.push(Node::If {
                branches,
                else_nodes,
            });
            continue;
        }
        if action.starts_with("with ") {
            let (then_nodes, mut stop) = parse_nodes(source, cursor);
            let mut branches = vec![(".Look".to_owned(), then_nodes)];
            while let Some(value) = stop.as_deref() {
                let Some(next) = value.strip_prefix("else if ") else {
                    break;
                };
                let condition = next.trim().to_owned();
                let (branch_nodes, next_stop) = parse_nodes(source, cursor);
                branches.push((condition, branch_nodes));
                stop = next_stop;
            }
            let else_nodes = if stop.as_deref() == Some("else") {
                let (nodes, _) = parse_nodes(source, cursor);
                nodes
            } else {
                Vec::new()
            };
            nodes.push(Node::If {
                branches,
                else_nodes,
            });
            continue;
        }
        if action.starts_with("template ") {
            nodes.push(Node::Template(quoted_name(&action)));
            continue;
        }
        if action.starts_with('.') {
            nodes.push(Node::Field(action));
        }
    }
    (nodes, None)
}

fn quoted_name(action: &str) -> String {
    let Some(start) = action.find('"') else {
        return String::new();
    };
    let rest = &action[start + 1..];
    rest.find('"')
        .map(|end| rest[..end].to_owned())
        .unwrap_or_default()
}

fn render_style(id: &str, data: &RenderData, partials: &Partials) -> String {
    let nodes = if id.is_empty() {
        partials.named.get("layout")
    } else {
        partials
            .styles
            .iter()
            .find(|(style_id, _)| style_id == id)
            .map(|(_, nodes)| nodes)
    };
    let Some(nodes) = nodes else {
        return render_style("", data, partials);
    };
    let mut page = String::new();
    render_nodes(nodes, data, &mut page, partials);
    normalize_preview(&runtime::insert_preview_meta(&page))
}

/// 复刻 `x/net/html` 渲染预览时的 DOCTYPE 大写与空元素自闭合。
fn normalize_preview(page: &str) -> String {
    let page = page.replacen("<!doctype html>", "<!DOCTYPE html>", 1);
    let bytes = page.as_bytes();
    let mut out = String::with_capacity(page.len() + 64);
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'<' {
            let mut matched = None;
            for tag in VOID_TAGS {
                let after = index + 1 + tag.len();
                if after < bytes.len()
                    && bytes[index + 1..after].eq_ignore_ascii_case(tag.as_bytes())
                    && (bytes[after].is_ascii_whitespace() || matches!(bytes[after], b'>' | b'/'))
                {
                    matched = Some(tag);
                    break;
                }
            }
            if let Some(tag) = matched {
                let start = index;
                let mut cursor = index + 1 + tag.len();
                let mut quote = None;
                while cursor < bytes.len() {
                    let byte = bytes[cursor];
                    if let Some(expected) = quote {
                        if byte == expected {
                            quote = None;
                        }
                    } else if matches!(byte, b'"' | b'\'') {
                        quote = Some(byte);
                    } else if byte == b'>' {
                        out.push_str(&page[start..cursor]);
                        if cursor.checked_sub(1).and_then(|i| bytes.get(i)) != Some(&b'/') {
                            out.push('/');
                        }
                        out.push('>');
                        index = cursor + 1;
                        break;
                    }
                    cursor += 1;
                }
                if index > start {
                    continue;
                }
            }
        }
        let character = page[index..].chars().next().unwrap_or('\0');
        out.push(character);
        index += character.len_utf8();
    }
    out
}

fn render_nodes(nodes: &[Node], data: &RenderData, out: &mut String, partials: &Partials) {
    for node in nodes {
        match node {
            Node::Text(text) => out.push_str(text),
            Node::Field(field) => out.push_str(&runtime::html_escape(&field_value(field, data))),
            Node::Template(name) => {
                if let Some(nodes) = partials.named.get(name) {
                    render_nodes(nodes, data, out, partials);
                }
            }
            Node::If {
                branches,
                else_nodes,
            } => {
                let mut matched = false;
                for (condition, nodes) in branches {
                    if eval_condition(condition, data) {
                        render_nodes(nodes, data, out, partials);
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    render_nodes(else_nodes, data, out, partials);
                }
            }
        }
    }
}

fn field_value(field: &str, data: &RenderData) -> String {
    match field {
        ".Code" => data.code.to_string(),
        ".Status" => data.status.clone(),
        ".Title" => data.title.clone(),
        ".Detail" => data.detail.clone(),
        ".Hint" => data.hint.clone(),
        ".Host" => data.host.clone(),
        ".Path" => data.path.clone(),
        ".Time" => data.time.clone(),
        ".Lang" => data.lang.clone(),
        ".Icon" => data.icon.to_owned(),
        ".PageTitle" => format!("{} · {}", data.code, data.title),
        ".Action" => data.action.clone(),
        ".ActionText" => data.action_text.clone(),
        _ if field.starts_with(".T.") => data.texts.get(&field[3..]).cloned().unwrap_or_default(),
        _ => String::new(),
    }
}

fn eval_condition(condition: &str, data: &RenderData) -> bool {
    let condition = condition.trim();
    if let Some(rest) = condition.strip_prefix("not ") {
        return !eval_condition(rest, data);
    }
    if let Some(rest) = condition.strip_prefix("or ") {
        return rest
            .split_whitespace()
            .any(|part| eval_condition(part, data));
    }
    if let Some(rest) = condition.strip_prefix("ge .Code ") {
        return rest
            .trim()
            .parse::<u16>()
            .is_ok_and(|limit| data.code >= limit);
    }
    if let Some(rest) = condition.strip_prefix("eq .Icon ") {
        return data.icon == quoted_name(rest);
    }
    match condition {
        ".Hint" => !data.hint.is_empty(),
        ".Host" => !data.host.is_empty(),
        ".Path" => !data.path.is_empty(),
        ".NotFound" => data.code == 404,
        ".Server" => data.code >= 500,
        ".Retry" => data.retry,
        ".Home" => data.home,
        ".Action" => !data.action.is_empty(),
        ".Look" => false,
        _ => false,
    }
}

fn render_data(code: u16, lang: Lang) -> RenderData {
    let (title, detail) = runtime::sample_problem(code, lang);
    let texts = STYLE_TEXTS
        .iter()
        .map(|(key, source)| (*key, gately_i18n::tr(lang, source)))
        .collect();
    RenderData {
        code,
        status: status_text(code).to_owned(),
        title,
        detail,
        hint: String::new(),
        host: SAMPLE_HOST.to_owned(),
        path: SAMPLE_PATH.to_owned(),
        time: format!("{} UTC", runtime::utc_stamp()),
        lang: lang.as_str().to_owned(),
        icon: problem_icon(code),
        retry: code >= 500,
        home: true,
        action: String::new(),
        action_text: String::new(),
        texts,
    }
}

fn problem_icon(code: u16) -> &'static str {
    match code {
        401 | 403 => "lock",
        404 => "search",
        502..=504 => "unplug",
        _ => "alert",
    }
}

fn preview_code(query: &str) -> u16 {
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name == "code" {
            if let Ok(code) = value.parse::<u16>() {
                if (400..=599).contains(&code) {
                    return code;
                }
            }
        }
    }
    DEFAULT_PREVIEW_CODE
}

fn status_text(code: u16) -> &'static str {
    match code {
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Content Too Large",
        414 => "Request-URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Requested Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn request(query: &str, language: &str) -> Request {
        let mut request = Request::new("GET", format!("/api/webservice/errorpages/styles{query}"));
        request.query = query.trim_start_matches('?').to_owned();
        if !language.is_empty() {
            request
                .headers
                .push(("accept-language".to_owned(), language.to_owned()));
        }
        request
    }

    fn previews(response: &Response) -> Vec<Value> {
        serde_json::from_slice::<Value>(&response.body)
            .unwrap()
            .as_array()
            .cloned()
            .unwrap()
    }

    #[test]
    fn styles_response_has_default_and_ten_styles() {
        let response = handle_error_styles(&request("", ""));
        assert_eq!(response.status, 200);
        let values = previews(&response);
        assert_eq!(values.len(), 11);
        let ids: Vec<&str> = values
            .iter()
            .map(|value| value["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids[0], "");
        assert_eq!(
            ids[1..],
            [
                "minimal",
                "terminal",
                "neon",
                "space",
                "paper",
                "brutalist",
                "aurora",
                "pixel",
                "blueprint",
                "status"
            ]
        );
        for value in &values {
            let html = value["html"].as_str().unwrap();
            assert!(html.starts_with("<!DOCTYPE html>"));
            assert!(html.contains("<meta charset=\"utf-8\"/>"));
            assert!(html.contains("http-equiv=\"Content-Security-Policy\""));
            assert!(html.contains("name=\"referrer\""));
            assert!(html.contains("name=\"viewport\""));
        }
    }

    #[test]
    fn query_code_and_language_are_applied() {
        let response = handle_error_styles(&request("?code=404", "en-US,en;q=0.9"));
        let values = previews(&response);
        assert!(values.iter().all(|value| {
            let html = value["html"].as_str().unwrap();
            html.contains("404") && html.contains("lang=\"en\"")
        }));
        let fallback = handle_error_styles(&request("?code=99", ""));
        let values = previews(&fallback);
        assert!(values
            .iter()
            .all(|value| value["html"].as_str().unwrap().contains("502")));
    }

    #[test]
    fn malicious_host_and_path_are_escaped() {
        let mut data = render_data(502, Lang::ZhCN);
        data.host = "evil.example\"><script>alert(1)</script>".into();
        data.path = "/a\"><img src=x onerror=alert(1)>".into();
        let partials = partials();
        let mut ids: Vec<&str> = partials.styles.iter().map(|(id, _)| id.as_str()).collect();
        ids.push("");
        for id in ids {
            let html = render_style(id, &data, partials);
            assert!(!html.contains("<script"), "{id} contains script");
            assert!(!html.contains("<img"), "{id} contains img");
            assert!(
                !html.contains("evil.example\">"),
                "{id} contains unescaped host attribute"
            );
            assert!(
                !html.contains("/a\">"),
                "{id} contains unescaped path attribute"
            );
        }
        let terminal = render_style("terminal", &data, partials);
        assert!(terminal.contains("&lt;script&gt;"));
        assert!(terminal.contains("&lt;img"));
    }

    #[test]
    fn unknown_style_falls_back_to_default() {
        let data = render_data(502, Lang::ZhCN);
        let partials = partials();
        assert_eq!(
            render_style("nope", &data, partials),
            render_style("", &data, partials)
        );
    }

    #[test]
    fn status_text_matches_go_status_codes() {
        assert_eq!(status_text(404), "Not Found");
        assert_eq!(status_text(503), "Service Unavailable");
        assert_eq!(status_text(599), "");
    }
}
