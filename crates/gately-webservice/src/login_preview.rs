//! `POST /api/webservice/loginpage/preview` 的实现。
//!
//! 模板源从 Go `internal/modules/webservice/auth.go` 与 `internal/webpage` 抽取到
//! `login_preview.json`，使用与 `error_styles` 相同的 std-only 迷你模板引擎渲染。
//! 预览页面使用登录页专用 CSP，去掉脚本与 autofocus，并保持 Go `ForLoginPreview` 的
//! HTML 规范化行为（DOCTYPE 大写、空元素自闭合）。

use crate::config::{LoginPage, LOGIN_STYLE_IDS};
use crate::runtime::{html_escape, utc_stamp};
use gately_i18n::Lang;
use gately_module::{Request, Response};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::OnceLock;

const PREVIEW_HOST: &str = "app.example.com";
const LOGIN_STYLE_DEFAULT: &str = "default";
const AUTH_PATH: &str = "/__gately_auth";
const PASSWORD_SUFFIX: &str = "/password";
const OAUTH_START: &str = "/__gately_auth/oauth/start";
const PREVIEW_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data: http: https:; font-src data: http: https:; base-uri 'none'; form-action 'none'";
const PREVIEW_REFERRER: &str = "no-referrer";
const VOID_TAGS: [&str; 14] = [
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source",
    "track", "wbr",
];

/// Go `loginTexts`：中文原文为 i18n 键。
const LOGIN_TEXTS: [(&str, &str); 21] = [
    ("pageTitle", "登录"),
    ("title", "登录以继续访问"),
    ("subtitle", "此站点已开启访问保护，请先验证身份"),
    ("clientSubtitle", "验证身份后将继续登录 %s"),
    ("username", "用户名"),
    ("usernamePh", "请输入用户名"),
    ("password", "密码"),
    ("passwordPh", "请输入密码"),
    ("showPassword", "显示或隐藏密码"),
    ("submit", "登录"),
    ("or", "或使用以下方式"),
    ("loginWith", "使用 %s 登录"),
    ("totpTitle", "两步验证"),
    (
        "totpPrompt",
        "打开验证器应用，输入当前显示的 6 位动态验证码",
    ),
    ("code", "动态验证码"),
    ("verify", "验证"),
    ("totpAuto", "输满 6 位后自动提交"),
    ("back", "返回重新登录"),
    ("changePassword", "修改密码"),
    ("passkeyLogin", "使用 Passkey 登录"),
    ("passkeyManage", "管理 Passkey"),
];

/// Go `LoginPreviewRequest`。`#[serde(default)]` 与 Go 的零值解码行为一致。
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct LoginPreviewRequest {
    pub login_page: LoginPage,
    pub styles: Vec<String>,
    pub state: String,
}

#[derive(Debug, Deserialize)]
struct SkinData {
    id: String,
    css: String,
}

#[derive(Debug, Deserialize)]
struct TemplateData {
    layout: String,
    body: String,
    skins: Vec<SkinData>,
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
    /// Go 的 `range` 在预览数据中始终为空（Providers/Passkey 未设置）。
    Range,
}

#[derive(Debug)]
struct Partials {
    named: HashMap<String, Vec<Node>>,
}

#[derive(Debug)]
struct RenderData {
    lang: String,
    page_title: String,
    body_class: String,
    decor: String,
    style: String,
    logo: String,
    title: String,
    subtitle: String,
    pending: String,
    username: String,
    error: String,
    host: String,
    action: String,
    next: String,
    password_url: String,
    start_url: String,
    texts: HashMap<&'static str, String>,
}

/// `POST /api/webservice/loginpage/preview` 的处理器。
pub(crate) fn handle(request: &Request) -> Response {
    let mut req: LoginPreviewRequest = match super::parse_body(request) {
        Ok(value) => value,
        Err(response) => return response,
    };
    if let Err(error) = req.login_page.validate() {
        return super::json_error(400, error);
    }
    let mut ids = req.styles;
    if ids.is_empty() {
        ids.push(LOGIN_STYLE_DEFAULT.to_owned());
        ids.extend(LOGIN_STYLE_IDS.iter().map(|id| (*id).to_owned()));
    }
    if ids.len() > 32 {
        return super::json_error(400, "参数无效");
    }
    for id in &ids {
        if id != LOGIN_STYLE_DEFAULT && !skin_exists(id) {
            return super::json_error(400, format!("未知的登录页样式 {:?}", id));
        }
    }
    let accept_language = request
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("accept-language"))
        .map(|(_, value)| value.as_str())
        .unwrap_or_default();
    let lang = gately_i18n::request_lang(accept_language);
    let texts: HashMap<&'static str, String> = LOGIN_TEXTS
        .iter()
        .map(|(key, source)| (*key, gately_i18n::tr(lang, source)))
        .collect();
    let page_title = format!("{} · {}", texts["pageTitle"], PREVIEW_HOST);
    let error_text = gately_i18n::tr(lang, "用户名或密码错误");
    let partials = partials();
    let mut out = Vec::with_capacity(ids.len());
    for id in &ids {
        let data = render_data(
            &req.login_page,
            id,
            lang,
            &texts,
            &page_title,
            &error_text,
            &req.state,
        );
        out.push(json!({"id": id, "html": render_page(&data, partials)}));
    }
    super::json_response(json!(out))
}

fn templates() -> &'static TemplateData {
    static DATA: OnceLock<TemplateData> = OnceLock::new();
    DATA.get_or_init(|| {
        serde_json::from_str(include_str!("login_preview.json")).unwrap_or_else(|error| {
            panic!("内置登录页模板数据无效: {error}");
        })
    })
}

fn skin_exists(id: &str) -> bool {
    templates().skins.iter().any(|skin| skin.id == id)
}

fn partials() -> &'static Partials {
    static DATA: OnceLock<Partials> = OnceLock::new();
    DATA.get_or_init(|| {
        let templates = templates();
        let mut sources = HashMap::new();
        sources.extend(extract_defines(&templates.layout));
        sources.extend(extract_defines(&templates.body));
        let mut named = HashMap::with_capacity(sources.len());
        for (name, body) in sources {
            let mut cursor = 0;
            let (nodes, _) = parse_nodes(&body, &mut cursor);
            named.insert(name, nodes);
        }
        Partials { named }
    })
}

/// Go `html/template` 的 `define` 块抽取；与 `error_styles` 一致并额外处理 `range`。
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
                || inner.starts_with("range ")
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
            let (then_nodes, mut stop) = parse_nodes(source, cursor);
            let mut branches = vec![(condition.trim().to_owned(), then_nodes)];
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
                parse_nodes(source, cursor).0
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
                parse_nodes(source, cursor).0
            } else {
                Vec::new()
            };
            nodes.push(Node::If {
                branches,
                else_nodes,
            });
            continue;
        }
        if action.starts_with("range ") {
            let (_, _) = parse_nodes(source, cursor);
            nodes.push(Node::Range);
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

fn render_data(
    page: &LoginPage,
    style_id: &str,
    lang: Lang,
    texts: &HashMap<&'static str, String>,
    page_title: &str,
    error_text: &str,
    state: &str,
) -> RenderData {
    let skin = if style_id == LOGIN_STYLE_DEFAULT {
        ""
    } else {
        style_id
    };
    let (pending, username, error) = match state {
        "totp" => ("preview".to_owned(), "alice".to_owned(), String::new()),
        "error" => (String::new(), "alice".to_owned(), error_text.to_owned()),
        _ => (String::new(), String::new(), String::new()),
    };
    let mut body_class = format!(
        "skin-{}",
        if skin.is_empty() {
            LOGIN_STYLE_DEFAULT
        } else {
            skin
        }
    );
    let mut css = templates()
        .skins
        .iter()
        .find(|item| item.id == skin)
        .map_or_else(String::new, |item| item.css.clone());
    css.push_str(LOGO_CSS);
    if !page.color.is_empty() {
        css.push_str(&brand_color_css(&page.color));
    }
    if !page.background.is_empty() {
        body_class.push_str(" has-bg");
        css.push_str(&background_css(&page.background, page.bg_dim));
    }
    if page.hide_brand {
        css.push_str(".foot .brand,.foot .sep{display:none}");
    }
    if !page.css.is_empty() {
        css.push_str("\n/* custom */\n");
        css.push_str(&safe_style_text(&page.css));
    }
    RenderData {
        lang: lang.as_str().to_owned(),
        page_title: page_title.to_owned(),
        body_class,
        decor: look_decor(skin, &page.logo, lang),
        style: css,
        logo: page.logo.clone(),
        title: if page.title.is_empty() {
            texts["title"].clone()
        } else {
            page.title.clone()
        },
        subtitle: if page.subtitle.is_empty() {
            texts["subtitle"].clone()
        } else {
            page.subtitle.clone()
        },
        pending,
        username,
        error,
        host: PREVIEW_HOST.to_owned(),
        action: format!("{AUTH_PATH}/login"),
        next: "/".to_owned(),
        password_url: format!("{AUTH_PATH}{PASSWORD_SUFFIX}"),
        start_url: OAUTH_START.to_owned(),
        texts: texts.clone(),
    }
}

const LOGO_CSS: &str = "
.icon.logo{display:grid!important;background:none!important;box-shadow:none!important;border:0!important;border-radius:0!important;transform:none!important}
.icon.logo img{width:100%;height:100%;object-fit:contain}
.skin-split .card .icon.logo{display:none!important}
.mark img{width:100%;height:100%;object-fit:contain}.mark.logo{background:none;box-shadow:none}";

fn safe_style_text(css: &str) -> String {
    css.replace('\0', "").replace('<', "\\3c ")
}

fn css_url(value: &str) -> String {
    let mut out = String::from("url(\"");
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '<' => out.push_str("\\3c "),
            '\n' | '\r' => {}
            _ => out.push(character),
        }
    }
    out.push_str("\")");
    out
}

fn brand_color_css(hex: &str) -> String {
    let bytes = hex.as_bytes();
    let channel = |offset: usize| {
        u8::from_str_radix(
            std::str::from_utf8(&bytes[offset..offset + 2]).unwrap_or("00"),
            16,
        )
        .unwrap_or(0)
    };
    let (r, g, b) = (channel(1), channel(3), channel(5));
    let mix = |value: u8| value + (255 - value) * 18 / 100;
    format!(
        concat!(
            "\n:root{{--brand:{0}!important;--brand-2:#{1:02x}{2:02x}{3:02x}!important;--brand-soft:rgba({4},{5},{6},.12)!important;--ink:{0}!important;--on-brand:#fff!important}}",
            "\n.skin-lockscreen .btn.primary,.skin-blueprint .btn.primary{{background:var(--brand)!important;color:#fff!important}}"
        ),
        hex,
        mix(r),
        mix(g),
        mix(b),
        r,
        g,
        b
    )
}

fn background_css(url: &str, dim: i64) -> String {
    let opacity = (dim.clamp(0, 90) as f64) / 100.0;
    format!(
        "\n.bg{{display:block!important;background:#111 {} center/cover no-repeat!important}}\n.bg::before,.bg>i{{display:none!important}}\n.bg::after{{content:\"\"!important;display:block!important;position:absolute;inset:0;background:rgba(0,0,0,{opacity:.2})!important;-webkit-mask-image:none!important;mask-image:none!important;opacity:1!important}}\nbody.has-bg:not(.skin-split) .foot{{color:rgba(255,255,255,.82);text-shadow:0 1px 2px rgba(0,0,0,.5)}}\nbody.has-bg:not(.skin-split) .foot .brand{{color:#fff}}",
        css_url(url),
        opacity = opacity
    )
}

fn look_decor(skin: &str, logo: &str, lang: Lang) -> String {
    match skin {
        "lockscreen" => {
            let stamp = utc_stamp();
            let clock = stamp.get(11..16).unwrap_or("00:00");
            format!(
                "<div class=\"clock\"><b id=\"lk-t\">{clock}</b><span id=\"lk-d\"></span></div><script>(function(){{var t=document.getElementById('lk-t'),d=document.getElementById('lk-d'),l=document.documentElement.lang||undefined;function f(){{var n=new Date();try{{t.textContent=n.toLocaleTimeString(l,{{hour:'2-digit',minute:'2-digit'}});d.textContent=n.toLocaleDateString(l,{{month:'long',day:'numeric',weekday:'long'}});}}catch(e){{}}}}f();setInterval(f,10000);}})();</script>"
            )
        }
        "split" => {
            let mark = if logo.is_empty() {
                "<div class=\"mark\"><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"12\" cy=\"16\" r=\"1\"/><rect x=\"3\" y=\"10\" width=\"18\" height=\"12\" rx=\"2\"/><path d=\"M7 10V7a5 5 0 0 1 10 0v3\"/></svg></div>".to_owned()
            } else {
                format!(
                    "<div class=\"mark logo\"><img src=\"{}\" alt=\"\"></div>",
                    html_escape(logo)
                )
            };
            format!(
                "<div class=\"hero\">{mark}<div class=\"host\">{}</div><div class=\"line\">{}</div></div>",
                html_escape(PREVIEW_HOST),
                html_escape(&gately_i18n::tr(lang, "受保护的站点"))
            )
        }
        "aurora" => "<i class=\"a1\"></i><i class=\"a2\"></i><i class=\"a3\"></i>".to_owned(),
        "pixel" => "<i class=\"st\"></i>".to_owned(),
        _ => String::new(),
    }
}

fn render_page(data: &RenderData, partials: &Partials) -> String {
    let mut page = String::new();
    if let Some(nodes) = partials.named.get("layout") {
        render_nodes(nodes, data, &mut page, partials);
    }
    let page = strip_scripts(&page);
    let page = remove_autofocus(&page);
    normalize_preview(&insert_preview_meta(&page))
}

fn render_nodes(nodes: &[Node], data: &RenderData, out: &mut String, partials: &Partials) {
    for node in nodes {
        match node {
            Node::Text(text) => out.push_str(text),
            Node::Field(field) => {
                let (value, raw) = field_value(field, data);
                if raw {
                    out.push_str(&value);
                } else {
                    out.push_str(&html_escape(&value));
                }
            }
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
            Node::Range => {}
        }
    }
}

fn field_value(field: &str, data: &RenderData) -> (String, bool) {
    match field {
        ".Lang" => (data.lang.clone(), false),
        ".PageTitle" => (data.page_title.clone(), false),
        ".Look" => (String::new(), false),
        // 外壳使用 `{{with .Look}}`，此时字段路径为 `.BodyClass` 等。
        ".BodyClass" | ".Look.BodyClass" => (data.body_class.clone(), false),
        ".Decor" | ".Look.Decor" => (data.decor.clone(), true),
        ".Style" | ".Look.Style" => (data.style.clone(), true),
        ".Look.Logo" => (data.logo.clone(), true),
        ".Look.Title" => (data.title.clone(), false),
        ".Look.Subtitle" => (data.subtitle.clone(), false),
        ".Host" => (data.host.clone(), false),
        ".Action" => (data.action.clone(), false),
        ".Next" => (data.next.clone(), false),
        ".PasswordURL" => (data.password_url.clone(), false),
        ".StartURL" => (data.start_url.clone(), false),
        ".Pending" => (data.pending.clone(), false),
        ".Username" => (data.username.clone(), false),
        ".Error" => (data.error.clone(), false),
        _ if field.starts_with(".T.") => (
            data.texts.get(&field[3..]).cloned().unwrap_or_default(),
            false,
        ),
        _ => (String::new(), false),
    }
}

fn eval_condition(condition: &str, data: &RenderData) -> bool {
    let mut condition = condition.trim();
    if condition.starts_with('(') && condition.ends_with(')') {
        condition = condition[1..condition.len() - 1].trim();
    }
    if let Some(rest) = condition.strip_prefix("not ") {
        return !eval_condition(rest, data);
    }
    if let Some(rest) = condition.strip_prefix("and ") {
        return split_condition_terms(rest)
            .iter()
            .all(|part| eval_condition(part, data));
    }
    if let Some(rest) = condition.strip_prefix("or ") {
        return split_condition_terms(rest)
            .iter()
            .any(|part| eval_condition(part, data));
    }
    match condition {
        ".Look" => true,
        ".Look.Logo" => !data.logo.is_empty(),
        ".Look.Title" => !data.title.is_empty(),
        ".Look.Subtitle" => !data.subtitle.is_empty(),
        ".Client" | ".Providers" | ".Passkey" => false,
        ".HasPassword" => true,
        ".PasswordURL" => !data.password_url.is_empty(),
        ".Pending" => !data.pending.is_empty(),
        ".Error" => !data.error.is_empty(),
        ".Username" => !data.username.is_empty(),
        _ => false,
    }
}

/// 拆分 `and`/`or` 参数，保留括号内的表达式（如 `(not .Pending)`）。
fn split_condition_terms(source: &str) -> Vec<&str> {
    let mut terms = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    for (index, character) in source.char_indices() {
        match character {
            '(' => {
                depth += 1;
                start.get_or_insert(index);
            }
            ')' => depth = depth.saturating_sub(1),
            value if value.is_whitespace() && depth == 0 => {
                if let Some(begin) = start.take() {
                    if begin < index {
                        terms.push(&source[begin..index]);
                    }
                }
            }
            _ => {
                start.get_or_insert(index);
            }
        }
    }
    if let Some(begin) = start {
        terms.push(&source[begin..]);
    }
    terms
}

/// 去掉 `<script>` 元素及其内容；`ForLoginPreview` 还会去掉 autofocus。
fn strip_scripts(page: &str) -> String {
    let lower = page.to_ascii_lowercase();
    let mut out = String::with_capacity(page.len());
    let mut index = 0;
    while index < page.len() {
        if lower[index..].starts_with("<script")
            && lower
                .as_bytes()
                .get(index + 7)
                .is_some_and(|byte| byte.is_ascii_whitespace() || *byte == b'>')
        {
            if let Some(relative) = lower[index..].find("</script>") {
                index += relative + "</script>".len();
                continue;
            }
        }
        let character = page[index..].chars().next().unwrap_or('\0');
        out.push(character);
        index += character.len_utf8();
    }
    out
}

fn remove_autofocus(page: &str) -> String {
    let bytes = page.as_bytes();
    let mut out = String::with_capacity(page.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'<' {
            let end = tag_end(bytes, index);
            out.push_str(&strip_autofocus_attr(&page[index..end]));
            index = end;
        } else {
            let character = page[index..].chars().next().unwrap_or('\0');
            out.push(character);
            index += character.len_utf8();
        }
    }
    out
}

fn tag_end(bytes: &[u8], start: usize) -> usize {
    let mut quote = None;
    let mut index = start + 1;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(expected) = quote {
            if byte == expected {
                quote = None;
            }
        } else if byte == b'"' || byte == b'\'' {
            quote = Some(byte);
        } else if byte == b'>' {
            return index + 1;
        }
        index += 1;
    }
    bytes.len()
}

fn strip_autofocus_attr(tag: &str) -> String {
    let lower = tag.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(tag.len());
    let mut index = 0;
    while let Some(relative) = lower[index..].find("autofocus") {
        let position = index + relative;
        let before_ok = position == 0 || !attr_name_byte(bytes[position - 1]);
        let after_ok = bytes
            .get(position + 9)
            .is_none_or(|byte| !attr_name_byte(*byte));
        if before_ok && after_ok {
            let keep = if position > 0 && bytes[position - 1].is_ascii_whitespace() {
                position - 1
            } else {
                position
            };
            out.push_str(&tag[index..keep]);
            let mut cursor = position + 9;
            if bytes.get(cursor) == Some(&b'=') {
                cursor += 1;
                match bytes.get(cursor) {
                    Some(quote @ (b'"' | b'\'')) => {
                        cursor += 1;
                        while cursor < bytes.len() && bytes.get(cursor) != Some(quote) {
                            cursor += 1;
                        }
                        if cursor < bytes.len() {
                            cursor += 1;
                        }
                    }
                    _ => {
                        while cursor < bytes.len()
                            && !bytes[cursor].is_ascii_whitespace()
                            && bytes[cursor] != b'>'
                        {
                            cursor += 1;
                        }
                    }
                }
            }
            index = cursor;
        } else {
            out.push_str(&tag[index..position + 9]);
            index = position + 9;
        }
    }
    out.push_str(&tag[index..]);
    out
}

fn attr_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':')
}

fn insert_preview_meta(page: &str) -> String {
    let lower = page.to_ascii_lowercase();
    let Some(head) = lower.find("<head") else {
        return page.to_owned();
    };
    let Some(offset) = page[head..].find('>') else {
        return page.to_owned();
    };
    let insert = head + offset + 1;
    format!(
        "{}<meta http-equiv=\"Content-Security-Policy\" content=\"{}\"><meta name=\"referrer\" content=\"{}\">{}",
        &page[..insert], PREVIEW_CSP, PREVIEW_REFERRER, &page[insert..]
    )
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn preview_request(value: Value, language: &str) -> Request {
        let mut request = Request::new("POST", "/api/webservice/loginpage/preview");
        request.body = serde_json::to_vec(&value).unwrap();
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
    fn default_returns_all_skins_in_go_order() {
        let response = handle(&preview_request(json!({}), ""));
        assert_eq!(response.status, 200);
        let values = previews(&response);
        let ids: Vec<&str> = values
            .iter()
            .map(|value| value["id"].as_str().unwrap())
            .collect();
        let mut expected = vec![LOGIN_STYLE_DEFAULT];
        expected.extend(LOGIN_STYLE_IDS);
        assert_eq!(ids, expected);
        for (index, value) in values.iter().enumerate() {
            let html = value["html"].as_str().unwrap();
            assert!(html.starts_with("<!DOCTYPE html>"));
            assert!(html.contains(PREVIEW_CSP));
            assert!(html.contains(&format!("skin-{}", ids[index])));
            assert!(!html.contains("<script"));
            assert!(!html.contains("autofocus"));
        }
    }

    #[test]
    fn requested_styles_keep_order_and_duplicates() {
        let response = handle(&preview_request(
            json!({"styles": ["paper", "default", "paper"]}),
            "",
        ));
        assert_eq!(response.status, 200);
        let values = previews(&response);
        let ids: Vec<&str> = values
            .iter()
            .map(|value| value["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, ["paper", "default", "paper"]);
    }

    #[test]
    fn states_render_totp_error_and_plain_login() {
        let totp = handle(&preview_request(json!({"state": "totp"}), "zh-CN"));
        assert_eq!(totp.status, 200);
        let totp_values = previews(&totp);
        let totp_html = totp_values[0]["html"].as_str().unwrap();
        assert!(totp_html.contains("aria-labelledby=\"totp-title\""));
        assert!(totp_html.contains("id=\"otp\""));
        assert!(totp_html.contains("alice"));

        let error = handle(&preview_request(json!({"state": "error"}), "zh-CN"));
        assert_eq!(error.status, 200);
        let error_values = previews(&error);
        let error_html = error_values[0]["html"].as_str().unwrap();
        assert!(error_html.contains("用户名或密码错误"));
        assert!(error_html.contains("alice"));
        assert!(!error_html.contains("id=\"otp\""));

        let login = handle(&preview_request(json!({"state": "login"}), "zh-CN"));
        let login_values = previews(&login);
        let login_html = login_values[0]["html"].as_str().unwrap();
        assert!(!login_html.contains("id=\"otp\""));
        assert!(!login_html.contains(">alice<"));
    }

    #[test]
    fn title_and_preview_host_are_localized() {
        let response = handle(&preview_request(json!({}), "en-US,en;q=0.9"));
        let values = previews(&response);
        let html = values[0]["html"].as_str().unwrap();
        assert!(html.contains(" · app.example.com"));
        assert!(html.contains("app.example.com</span>"));
        assert!(html.contains("lang=\"en\""));
    }

    #[test]
    fn invalid_inputs_return_bad_request() {
        let invalid_page = handle(&preview_request(
            json!({"loginPage": {"style": "nope"}}),
            "",
        ));
        assert_eq!(invalid_page.status, 400);
        let unknown = handle(&preview_request(json!({"styles": ["x"]}), ""));
        assert_eq!(unknown.status, 400);
        let many = handle(&preview_request(json!({"styles": vec!["default"; 33]}), ""));
        assert_eq!(many.status, 400);
    }
}
