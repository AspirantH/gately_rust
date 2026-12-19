//! `POST /api/webservice/panels/preview` 的实现。
//!
//! 对齐 Go `internal/modules/webservice/panel_api.go` 的预览语义：校验编辑中的面板，
//! 按管理后台请求的 Host 展开链接变量，使用 `lan` 选择内外网地址，以 preview=true、
//! authed=true 渲染完整面板页面。页面不输出脚本、搜索框与主屏幕图标声明，并由
//! `webpage.ForPreview` 对应的 CSP/referrer meta 保护。
//!
//! CSS 与皮肤数据从 Go `internal/webpage` 抽取到 `panel_preview.json` 与
//! `panel_preview_themes.json`，沿用 `error_styles`/`login_preview` 的 std-only 内嵌数据范式。
//! STUN 规则当前没有 Rust 侧缓存，为避免网络请求，这里使用固定的演示地址作为占位。

use crate::config::Panel;
use crate::runtime::html_escape;
use gately_i18n::Lang;
use gately_module::{Request, Response};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::OnceLock;

const PREVIEW_HOST: &str = "app.example.com";
const PREVIEW_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data: https: http:; base-uri 'none'; form-action 'none'";
const PREVIEW_REFERRER: &str = "no-referrer";
const STUN_PREVIEW_IP: &str = "203.0.113.10";
const STUN_PREVIEW_PORT: &str = "8443";
const STUN_PREVIEW_ADDR: &str = "203.0.113.10:8443";
const MAX_PANEL_URL_LEN: usize = 2048;
const BUILTIN_PREFIX: &str = "builtin:";
const PALETTE: [&str; 10] = [
    "#0e7c66", "#2563eb", "#7c3aed", "#db2777", "#ea580c", "#b45309", "#15803d", "#0e7490",
    "#4f46e5", "#dc2626",
];

const DEFAULT_FAVICON: &str = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='9' fill='%230e7c66'/%3E%3Cpath d='M21.7 10.3A8 8 0 1 0 24 16h-7' stroke='%23fff' stroke-width='3' fill='none' stroke-linecap='round' stroke-linejoin='round'/%3E%3Ccircle cx='23.6' cy='8.6' r='2.2' fill='%239ff3dc'/%3E%3C/svg%3E";
const LOCK_ICON: &str = r#"<svg class="lock" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><title>登录后可见</title><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>"#;
const CHEVRON_ICON: &str = r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>"#;
const FOOTER_ICON: &str = r##"<svg viewBox="0 0 32 32" aria-hidden="true"><rect width="32" height="32" rx="9" fill="currentColor"/><path d="M21.7 10.3A8 8 0 1 0 24 16h-7" stroke="#fff" stroke-width="3" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

/// Go `panelTexts` 中与预览页面有关的文案。
const PANEL_TEXTS: &[(&str, &str)] = &[
    ("lan", "内网"),
    ("wan", "外网"),
    ("toLan", "切换到内网"),
    ("toWan", "切换到外网"),
    ("auto", "自动识别"),
    ("netHint", "当前使用的地址"),
    ("empty", "还没有添加链接"),
    ("off", "暂不可用"),
    ("loginHint", "登录后可查看更多链接"),
    ("locked", "登录后可见"),
    ("noMatch", "没有匹配的链接"),
    ("foldHint", "展开或收起分组"),
    ("addrCount", "{n} 个访问地址"),
    ("moreAddr", "右键或长按可选择其他访问地址"),
];

/// Go `PanelPreviewRequest`。缺省值与 Go 的零值解码一致。
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct PanelPreviewRequest {
    pub panel: Panel,
    pub lan: bool,
}

#[derive(Debug, Deserialize)]
struct Assets {
    panel_css: String,
    ui_css: String,
    layout_css: String,
    skin_css: String,
}

#[derive(Debug, Deserialize)]
struct ThemeData {
    default: String,
    families: Vec<SkinFamily>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SkinFamily {
    id: String,
    radius: i64,
    light: Option<SkinPalette>,
    dark: Option<SkinPalette>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SkinPalette {
    primary: String,
    page: String,
    card: String,
    border: String,
    text: String,
    text_sub: String,
    logo: [String; 3],
}

#[derive(Clone, Default)]
struct IconData {
    image: String,
    text: String,
    class: String,
}

#[derive(Clone)]
struct AltData {
    name: String,
    href: String,
    title: String,
}

#[derive(Clone)]
struct LinkData {
    name: String,
    description: String,
    address: String,
    href: String,
    new_tab: bool,
    locked: bool,
    small: bool,
    wide: bool,
    big: bool,
    hide_name: bool,
    hide_desc: bool,
    addr_count: usize,
    addr_title: String,
    show_badge: bool,
    key: String,
    search: String,
    icon: IconData,
    alts: Vec<AltData>,
}

struct GroupData {
    name: String,
    links: Vec<LinkData>,
}

#[derive(Default)]
struct Scene {
    groups: Vec<GroupData>,
    colors: Vec<String>,
    color_index: HashMap<String, usize>,
    switchable: bool,
    total: usize,
    head: IconData,
    favicon: String,
}

impl Scene {
    fn color_class(&mut self, color: &str) -> String {
        let index = match self.color_index.get(color) {
            Some(index) => *index,
            None => {
                let index = self.colors.len();
                self.color_index.insert(color.to_owned(), index);
                self.colors.push(color.to_owned());
                index
            }
        };
        format!("c{index}")
    }

    fn icon_data(&mut self, raw: &str, color: &str, name: &str) -> IconData {
        let resolved = resolve_icon(raw, color);
        if !resolved.image.is_empty() {
            let class = if resolved.tile {
                self.color_class(&resolved.color)
            } else {
                String::new()
            };
            return IconData {
                image: resolved.image,
                text: String::new(),
                class,
            };
        }
        let text = if resolved.text.is_empty() {
            icon_initial(name)
        } else {
            resolved.text
        };
        let class = self.color_class(&resolved.color);
        IconData {
            image: String::new(),
            text,
            class,
        }
    }
}

struct HostVars {
    raw: String,
    host: String,
    port: String,
    parts: Vec<String>,
}

/// `POST /api/webservice/panels/preview` 处理器。
pub(crate) fn handle(request: &Request) -> Response {
    let mut req: PanelPreviewRequest = match super::parse_body(request) {
        Ok(value) => value,
        Err(response) => return response,
    };
    if let Err(error) = req.panel.validate() {
        return super::json_error(400, error);
    }
    let host = HostVars::from_request(request);
    let accept_language = request
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("accept-language"))
        .map(|(_, value)| value.as_str())
        .unwrap_or_default();
    let lang = gately_i18n::request_lang(accept_language);
    let html = render(&req.panel, req.lan, &host, lang);
    super::json_response(json!({"html": html}))
}

fn assets() -> &'static Assets {
    static DATA: OnceLock<Assets> = OnceLock::new();
    DATA.get_or_init(|| {
        serde_json::from_str(include_str!("panel_preview.json")).unwrap_or_else(|error| {
            panic!("内置面板预览样式数据无效: {error}");
        })
    })
}

fn themes() -> &'static ThemeData {
    static DATA: OnceLock<ThemeData> = OnceLock::new();
    DATA.get_or_init(|| {
        serde_json::from_str(include_str!("panel_preview_themes.json")).unwrap_or_else(|error| {
            panic!("内置面板皮肤数据无效: {error}");
        })
    })
}

fn esc(value: &str) -> String {
    html_escape(value)
}

fn texts(lang: Lang) -> HashMap<&'static str, String> {
    PANEL_TEXTS
        .iter()
        .map(|(key, source)| (*key, gately_i18n::tr(lang, source)))
        .collect()
}

fn render(panel: &Panel, lan: bool, host: &HostVars, lang: Lang) -> String {
    let t = texts(lang);
    let scene = build_scene(panel, lan, host, &t);
    let title = if panel.title.is_empty() {
        panel.name.clone()
    } else {
        panel.title.clone()
    };
    let description = panel.description.clone();
    let theme = if panel.theme == "light" || panel.theme == "dark" {
        panel.theme.as_str()
    } else {
        ""
    };
    let (layout_css, mut root_classes) = layout_css(panel);
    if !panel.background.is_empty() {
        root_classes.insert(0, "hasbg".to_owned());
    }
    let skin_css_value = skin_css(&panel.skin);
    let mut colors_css = String::new();
    for (index, color) in scene.colors.iter().enumerate() {
        colors_css.push_str(&format!(".c{index}{{--c:{color}}}"));
    }
    let dim = clamp(panel.bg_dim, 0, 90);
    let blur = clamp(panel.bg_blur, 0, 20);
    let bg_css = format!(
        ":root{{--bgdim:{:.2};--bgblur:{}px}}",
        dim as f64 / 100.0,
        blur
    );
    let assets = assets();

    let mut out = String::with_capacity(4096);
    out.push_str("<!DOCTYPE html>\n<html lang=\"");
    out.push_str(&esc(lang_code(lang)));
    out.push('"');
    if !theme.is_empty() {
        out.push_str(" data-theme=\"");
        out.push_str(&esc(theme));
        out.push('"');
    }
    if !root_classes.is_empty() {
        out.push_str(" class=\"");
        out.push_str(&esc(&root_classes.join(" ")));
        out.push('"');
    }
    out.push_str("><head><meta http-equiv=\"Content-Security-Policy\" content=\"");
    out.push_str(PREVIEW_CSP);
    out.push_str("\"><meta name=\"referrer\" content=\"");
    out.push_str(PREVIEW_REFERRER);
    out.push_str("\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"robots\" content=\"noindex,nofollow\">\n<title>");
    out.push_str(&esc(&title));
    out.push_str("</title>\n");
    if !description.is_empty() {
        out.push_str("<meta name=\"description\" content=\"");
        out.push_str(&esc(&description));
        out.push_str("\">\n");
    }
    out.push_str("<link rel=\"icon\" href=\"");
    out.push_str(&esc(&scene.favicon));
    out.push_str("\">\n<style nonce=\"preview\">");
    out.push_str(&skin_css_value);
    out.push_str(&assets.panel_css);
    out.push_str(&assets.ui_css);
    out.push_str(&assets.layout_css);
    out.push_str(&assets.skin_css);
    out.push_str(&colors_css);
    out.push_str(&bg_css);
    out.push_str(&layout_css);
    out.push_str("</style></head>\n<body><div class=\"bg");
    if !panel.background.is_empty() {
        out.push_str(" has");
    }
    out.push_str("\" aria-hidden=\"true\">");
    if !panel.background.is_empty() {
        out.push_str("<img src=\"");
        out.push_str(&esc(&panel.background));
        out.push_str("\" alt=\"\" decoding=\"async\" referrerpolicy=\"no-referrer\">");
    }
    out.push_str("</div>\n<div class=\"page\">\n<header class=\"top\">\n<div class=\"brand\">");
    render_head_icon(&mut out, &scene.head);
    out.push_str("<div><h1>");
    out.push_str(&esc(&title));
    out.push_str("</h1>");
    if !panel.subtitle.is_empty() {
        out.push_str("<p>");
        out.push_str(&esc(&panel.subtitle));
        out.push_str("</p>");
    }
    out.push_str("</div></div>");
    render_net_nav(&mut out, &t, lan, scene.switchable);
    out.push_str("\n</header>\n<main>\n");
    for group in &scene.groups {
        out.push_str("<section class=\"grp\">");
        if !group.name.is_empty() {
            out.push_str("<h2><button class=\"fold\" type=\"button\" data-g=\"");
            out.push_str(&esc(&group.name));
            out.push_str("\" aria-expanded=\"true\" title=\"");
            out.push_str(&esc(&t["foldHint"]));
            out.push_str("\">");
            out.push_str(CHEVRON_ICON);
            out.push_str(&esc(&group.name));
            out.push_str("</button>");
            if panel.group_count {
                out.push_str("<span class=\"n\">");
                out.push_str(&group.links.len().to_string());
                out.push_str("</span>");
            }
            out.push_str("</h2>");
        }
        out.push_str("<div class=\"grid\">\n");
        for link in &group.links {
            render_link(&mut out, link, &t);
        }
        out.push_str("\n</div></section>\n");
    }
    if scene.total == 0 {
        out.push_str("<p class=\"empty\">");
        out.push_str(&esc(&t["empty"]));
        out.push_str("</p>");
    } else {
        out.push_str("<p id=\"none\" class=\"empty\" hidden>");
        out.push_str(&esc(&t["noMatch"]));
        out.push_str("</p>");
    }
    out.push_str("\n</main>\n</div>\n");
    if !panel.hide_footer {
        out.push_str("<footer class=\"foot\">");
        if panel.footer.is_empty() {
            out.push_str(FOOTER_ICON);
            out.push_str("Gately");
        } else if panel.footer_url.is_empty() {
            out.push_str("<span>");
            out.push_str(&esc(&panel.footer));
            out.push_str("</span>");
        } else {
            out.push_str("<a href=\"");
            out.push_str(&esc(&panel.footer_url));
            out.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\">");
            out.push_str(&esc(&panel.footer));
            out.push_str("</a>");
        }
        out.push_str("</footer>");
    }
    out.push_str("\n</body></html>");
    out
}

fn lang_code(lang: Lang) -> &'static str {
    match lang {
        Lang::ZhCN => "zh-CN",
        Lang::ZhTW => "zh-TW",
        Lang::En => "en",
        Lang::Ja => "ja",
        Lang::Ko => "ko",
        Lang::Es => "es",
        Lang::Fr => "fr",
        Lang::De => "de",
        Lang::Ru => "ru",
        Lang::PtBR => "pt-BR",
    }
}

fn render_head_icon(out: &mut String, icon: &IconData) {
    if !icon.image.is_empty() {
        if !icon.class.is_empty() {
            out.push_str("<span class=\"logo tile ");
            out.push_str(&esc(&icon.class));
            out.push_str("\"><img src=\"");
            out.push_str(&esc(&icon.image));
            out.push_str("\" alt=\"\"></span>");
        } else {
            out.push_str("<span class=\"logo img\"><img src=\"");
            out.push_str(&esc(&icon.image));
            out.push_str("\" alt=\"\" referrerpolicy=\"no-referrer\"></span>");
        }
    } else if !icon.text.is_empty() {
        out.push_str("<span class=\"logo ");
        out.push_str(&esc(&icon.class));
        out.push_str("\">");
        out.push_str(&esc(&icon.text));
        out.push_str("</span>");
    }
}

fn render_net_nav(
    out: &mut String,
    t: &HashMap<&'static str, String>,
    lan: bool,
    switchable: bool,
) {
    if !switchable {
        return;
    }
    out.push_str("<nav class=\"net\" aria-label=\"");
    out.push_str(&esc(&t["netHint"]));
    out.push_str("\">");
    if lan {
        out.push_str("<span class=\"on\"><i class=\"dot\"></i>");
        out.push_str(&esc(&t["lan"]));
        out.push_str("</span><a href=\"?net=wan\" title=\"");
        out.push_str(&esc(&t["toWan"]));
        out.push_str("\">");
        out.push_str(&esc(&t["wan"]));
        out.push_str("</a>");
    } else {
        out.push_str("<a href=\"?net=lan\" title=\"");
        out.push_str(&esc(&t["toLan"]));
        out.push_str("\">");
        out.push_str(&esc(&t["lan"]));
        out.push_str("</a><span class=\"on\"><i class=\"dot\"></i>");
        out.push_str(&esc(&t["wan"]));
        out.push_str("</span>");
    }
    out.push_str("</nav>");
}

fn render_link(out: &mut String, link: &LinkData, t: &HashMap<&'static str, String>) {
    out.push_str("<div class=\"card");
    if link.small {
        out.push_str(" sm");
    }
    if link.wide {
        out.push_str(" wd");
    }
    if link.big {
        out.push_str(" xl");
    }
    if link.href.is_empty() {
        out.push_str(" off");
    } else {
        out.push_str(" link");
    }
    if !link.alts.is_empty() {
        out.push_str(" multi");
    }
    out.push_str("\" data-s=\"");
    out.push_str(&esc(&link.search));
    out.push_str("\" data-k=\"");
    out.push_str(&esc(&link.key));
    out.push('"');
    if link.href.is_empty() {
        out.push_str(" title=\"");
        out.push_str(&esc(&t["off"]));
        out.push('"');
    }
    out.push_str(">\n");
    if link.locked {
        let lock = LOCK_ICON.replace("登录后可见", &esc(&t["locked"]));
        out.push_str(&lock);
    }
    if !link.href.is_empty() {
        out.push_str("<a class=\"hit\" href=\"");
        out.push_str(&esc(&link.href));
        out.push('"');
        if link.new_tab {
            out.push_str(" target=\"_blank\" rel=\"noopener noreferrer\"");
        }
        out.push_str(" title=\"");
        out.push_str(&esc(&link.hit_title()));
        out.push_str("\" aria-label=\"");
        out.push_str(&esc(&link.name));
        out.push('"');
        if !link.alts.is_empty() {
            out.push_str(" aria-haspopup=\"dialog\"");
        }
        out.push_str("></a>");
    }
    out.push_str("<span class=\"icw\">");
    render_link_icon(out, &link.icon);
    if link.show_badge {
        out.push_str("<span class=\"mb\" title=\"");
        out.push_str(&esc(&link.addr_title));
        out.push_str("\">");
        out.push_str(&link.addr_count.to_string());
        out.push_str("</span>");
    }
    out.push_str("</span>");
    if link.small {
        if !link.hide_name {
            out.push_str("<span class=\"tx\"><span class=\"nm\">");
            out.push_str(&esc(&link.name));
            out.push_str("</span></span>");
        }
    } else {
        out.push_str("<span class=\"tx\">");
        if !link.hide_name {
            out.push_str("<span class=\"nm\">");
            out.push_str(&esc(&link.name));
            out.push_str("</span>");
        }
        if link.href.is_empty() {
            out.push_str("<span class=\"ds\">");
            out.push_str(&esc(&t["off"]));
            out.push_str("</span>");
        } else if !link.hide_desc && !link.description.is_empty() {
            out.push_str("<span class=\"ds\">");
            out.push_str(&esc(&link.description));
            out.push_str("</span>");
        } else if !link.hide_desc && !link.address.is_empty() {
            out.push_str("<span class=\"ds mono\">");
            out.push_str(&esc(&link.address));
            out.push_str("</span>");
        }
        out.push_str("</span>");
    }
    if !link.alts.is_empty() {
        out.push_str("<span class=\"alts\" hidden>");
        for alt in &link.alts {
            if alt.href.is_empty() {
                out.push_str("<span class=\"alt off\" title=\"");
                out.push_str(&esc(&t["off"]));
                out.push_str("\">");
                out.push_str(&esc(&alt.name));
                out.push_str("</span>");
            } else {
                out.push_str("<a class=\"alt\" href=\"");
                out.push_str(&esc(&alt.href));
                out.push_str("\" target=\"_blank\" rel=\"noopener noreferrer\" title=\"");
                out.push_str(&esc(&alt.title));
                out.push_str("\">");
                out.push_str(&esc(&alt.name));
                out.push_str("</a>");
            }
        }
        out.push_str("</span>");
    }
    out.push_str("</div>");
}

impl LinkData {
    fn hit_title(&self) -> String {
        self.name.clone()
    }
}

fn render_link_icon(out: &mut String, icon: &IconData) {
    if !icon.image.is_empty() {
        if !icon.class.is_empty() {
            out.push_str("<span class=\"ic tile ");
            out.push_str(&esc(&icon.class));
            out.push_str("\"><img src=\"");
            out.push_str(&esc(&icon.image));
            out.push_str("\" alt=\"\" loading=\"lazy\"></span>");
        } else {
            out.push_str("<span class=\"ic img\"><img src=\"");
            out.push_str(&esc(&icon.image));
            out.push_str("\" alt=\"\" loading=\"lazy\" referrerpolicy=\"no-referrer\"></span>");
        }
    } else {
        out.push_str("<span class=\"ic ");
        out.push_str(&esc(&icon.class));
        out.push_str("\">");
        out.push_str(&esc(&icon.text));
        out.push_str("</span>");
    }
}

fn build_scene(
    panel: &Panel,
    lan: bool,
    host: &HostVars,
    t: &HashMap<&'static str, String>,
) -> Scene {
    let mut scene = Scene::default();
    for link in &panel.links {
        if link.hide {
            continue;
        }
        if !link.lan_url.is_empty() {
            scene.switchable = true;
        }
        let raw = if lan && !link.lan_url.is_empty() {
            link.lan_url.as_str()
        } else {
            link.url.as_str()
        };
        let href = expand_panel_url(raw, host).unwrap_or_default();
        let address = href_address(&href).unwrap_or_default();
        let mut alts = Vec::new();
        for alt in &link.alts {
            let name = alt
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let raw_alt = alt
                .get("url")
                .or_else(|| alt.get("href"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let alt_href = expand_panel_url(raw_alt, host).unwrap_or_default();
            let title = href_address(&alt_href).unwrap_or_else(|| alt_href.clone());
            alts.push(AltData {
                name,
                href: alt_href,
                title,
            });
        }
        let icon = scene.icon_data(&link.icon, &link.color, &link.name);
        let small = link.size == "small" || (link.hide_name && link.hide_desc);
        let wide = link.size == "wide" && !small;
        let big = link.size == "big" && !small;
        let words = [
            link.name.clone(),
            link.description.clone(),
            address.clone(),
            link.group.clone(),
        ];
        let addr_count = alts.len() + 1;
        let addr_title = t["addrCount"].replace("{n}", &addr_count.to_string());
        let show_badge = panel.alt_badge && !alts.is_empty();
        let data = LinkData {
            name: link.name.clone(),
            description: link.description.clone(),
            address,
            href,
            new_tab: !link.same_tab,
            locked: link.auth_only && !panel.hide_lock,
            small,
            wide,
            big,
            hide_name: link.hide_name,
            hide_desc: link.hide_desc,
            addr_count,
            addr_title,
            show_badge,
            key: link_key(&link.group, &link.name),
            search: words.join(" ").to_lowercase(),
            icon,
            alts,
        };
        let group = if let Some(index) = scene
            .groups
            .iter()
            .position(|group| group.name == link.group)
        {
            index
        } else {
            scene.groups.push(GroupData {
                name: link.group.clone(),
                links: Vec::new(),
            });
            scene.groups.len() - 1
        };
        scene.groups[group].links.push(data);
        scene.total += 1;
    }
    let head = scene.icon_data(&panel.icon, "", &panel.name);
    scene.head = head;
    let favicon_src = if panel.favicon.is_empty() {
        panel.icon.as_str()
    } else {
        panel.favicon.as_str()
    };
    scene.favicon = panel_favicon(favicon_src, &panel.title);
    scene
}

impl HostVars {
    fn from_request(request: &Request) -> Self {
        let raw = request
            .header("host")
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(PREVIEW_HOST)
            .to_ascii_lowercase();
        let (name, port) = split_host_port(&raw);
        let port = port.unwrap_or("80").to_owned();
        let host = if name.contains(':') {
            format!("[{name}]")
        } else {
            name.to_owned()
        };
        let parts = name
            .split('.')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect();
        Self {
            raw,
            host,
            port,
            parts,
        }
    }
}

fn split_host_port(value: &str) -> (&str, Option<&str>) {
    if let Some(rest) = value.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let tail = &rest[end + 1..];
            let port = tail.strip_prefix(':').filter(|port| !port.is_empty());
            return (host, port);
        }
    }
    if let Some((host, port)) = value.rsplit_once(':') {
        if !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()) {
            return (host, Some(port));
        }
    }
    (value, None)
}

fn safe_host(value: &str) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    for byte in value.bytes() {
        let allowed =
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':' | b'[' | b']');
        if !allowed {
            return None;
        }
    }
    Some(value.to_owned())
}

fn part_index(name: &str, prefix: &str) -> Option<usize> {
    let rest = name.strip_prefix(prefix)?;
    if rest.is_empty() {
        return None;
    }
    let index = rest.parse::<usize>().ok()?;
    if index == 0 || index.to_string() != rest {
        return None;
    }
    Some(index)
}

fn nth_part(parts: &[String], index: usize) -> String {
    parts.get(index - 1).cloned().unwrap_or_default()
}

fn lookup_var(name: &str, host: &HostVars) -> Option<String> {
    match name {
        "host" => {
            if host.host.is_empty() {
                return None;
            }
            safe_host(&host.host)
        }
        "port" => Some(host.port.clone()),
        "hostAndPort" => safe_host(&host.raw),
        "1" => Some(String::new()),
        _ => {
            if let Some(index) = part_index(name, "domainPart") {
                return safe_host(&nth_part(&host.parts, index));
            }
            stun_placeholder(name).map(str::to_owned)
        }
    }
}

fn stun_placeholder(name: &str) -> Option<&'static str> {
    let rest = name.strip_prefix("STUN_")?;
    for (suffix, value) in [
        ("_PORT", STUN_PREVIEW_PORT),
        ("_IP", STUN_PREVIEW_IP),
        ("_ADDR", STUN_PREVIEW_ADDR),
    ] {
        if let Some(rule) = rest.strip_suffix(suffix) {
            if !rule.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn expand_panel_url(raw: &str, host: &HostVars) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0;
    let mut empty_wildcard = false;
    while let Some(offset) = raw[cursor..].find('{') {
        let start = cursor + offset;
        let Some(end_offset) = raw[start + 2..].find('}') else {
            out.push_str(&raw[start..]);
            cursor = raw.len();
            break;
        };
        let end = start + 2 + end_offset;
        out.push_str(&raw[cursor..start]);
        let name = &raw[start + 1..end];
        match lookup_var(name, host) {
            Some(value) => {
                if name == "1" && value.is_empty() {
                    empty_wildcard = true;
                }
                out.push_str(&value);
            }
            None => out.push_str(&raw[start..=end]),
        }
        cursor = end + 1;
    }
    if cursor < raw.len() {
        out.push_str(&raw[cursor..]);
    }
    if empty_wildcard {
        return None;
    }
    validate_panel_url(&out)?;
    Some(out)
}

fn validate_panel_url(raw: &str) -> Option<()> {
    if raw.len() > MAX_PANEL_URL_LEN
        || raw
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
    {
        return None;
    }
    parse_url(raw)?;
    Some(())
}

fn parse_url(raw: &str) -> Option<(String, String, String)> {
    let colon = raw.find(':')?;
    let scheme = &raw[..colon];
    if scheme.is_empty()
        || !scheme.bytes().enumerate().all(|(index, byte)| {
            byte.is_ascii_alphabetic()
                || index > 0 && (byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.'))
        })
    {
        return None;
    }
    let scheme = scheme.to_ascii_lowercase();
    let rest = &raw[colon + 1..];
    let allowed = matches!(
        scheme.as_str(),
        "http"
            | "https"
            | "ftp"
            | "ftps"
            | "sftp"
            | "ssh"
            | "smb"
            | "afp"
            | "nfs"
            | "vnc"
            | "rdp"
            | "mailto"
    );
    if !allowed {
        return None;
    }
    if scheme == "mailto" {
        if rest.is_empty() {
            return None;
        }
        return Some((scheme, String::new(), rest.to_owned()));
    }
    let after = rest.strip_prefix("//")?;
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let authority = &after[..end];
    if authority.contains('@') || !valid_panel_host(authority) {
        return None;
    }
    Some((scheme, authority.to_owned(), String::new()))
}

fn href_address(href: &str) -> Option<String> {
    let (scheme, authority, opaque) = parse_url(href)?;
    if scheme == "mailto" {
        Some(opaque)
    } else {
        Some(authority)
    }
}

fn valid_panel_port(port: &str) -> bool {
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    port.parse::<u16>().ok().is_some_and(|value| value > 0)
}

fn valid_panel_host(host: &str) -> bool {
    if let Some(rest) = host.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        if rest[..end].parse::<Ipv6Addr>().is_err() {
            return false;
        }
        let tail = &rest[end + 1..];
        return tail.is_empty() || tail.strip_prefix(':').is_some_and(valid_panel_port);
    }
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => {
            if !valid_panel_port(port) {
                return false;
            }
            (name, Some(port))
        }
        None => (host, None),
    };
    let _ = port;
    if name.is_empty() || name.contains(':') {
        return false;
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    name.split('.').all(|label| !label.is_empty())
}

fn clamp(value: i64, low: i64, high: i64) -> i64 {
    value.clamp(low, high)
}

fn layout_css(panel: &Panel) -> (String, Vec<String>) {
    let clamp_layout = |value: i64, low: i64, high: i64| {
        if value <= 0 {
            0
        } else {
            value.clamp(low, high)
        }
    };
    let icon = clamp_layout(panel.icon_size, 24, 128);
    let cols = clamp_layout(panel.columns, 1, 12);
    let mcols = clamp_layout(panel.mobile_columns, 1, 8);
    let gap = clamp_layout(panel.gap, 4, 48);
    let width = clamp_layout(panel.max_width, 640, 3840);
    let mut classes = Vec::new();
    if panel.card_style == "app" {
        classes.push("app".to_owned());
    }
    if panel.hide_app_name {
        classes.push("an".to_owned());
    }
    if panel.hide_brand {
        classes.push("nb".to_owned());
    }
    if panel.hide_go {
        classes.push("ng".to_owned());
    }
    if panel.fold_net {
        classes.push("nf".to_owned());
    }
    let mut vars = Vec::new();
    if icon > 0 {
        vars.push(format!("--is:{icon}px"));
    }
    if cols > 0 {
        vars.push(format!("--cols:{cols}"));
        classes.push("lc".to_owned());
    }
    if gap > 0 {
        vars.push(format!("--gap:{gap}px"));
    }
    if width > 0 {
        vars.push(format!("--maxw:{width}px"));
    }
    let mut css = String::new();
    if !vars.is_empty() {
        css.push_str(":root{");
        css.push_str(&vars.join(";"));
        css.push('}');
    }
    if cols == 1 {
        css.push_str("@media (min-width:641px){html.app.lc .grid .card.wd,html.app.lc .grid .card.xl,html.app.lc .grid .card.wd.link:hover,html.app.lc .grid .card.xl.link:hover{grid-column:span 1}}");
    }
    if mcols > 0 {
        classes.push("lm".to_owned());
        css.push_str(&format!(
            concat!(
                "@media (max-width:640px){{html.lm .grid{{grid-template-columns:repeat({},minmax(0,1fr))}}",
                "html.lm.app .grid{{grid-template-columns:repeat({},minmax(0,1fr))}}"
            ),
            mcols * 2,
            mcols
        ));
        if mcols == 1 {
            css.push_str("html.lm.app .grid .card.wd,html.lm.app .grid .card.xl,html.lm.app .grid .card.wd.link:hover,html.lm.app .grid .card.xl.link:hover{grid-column:span 1}");
        }
        css.push('}');
    }
    (css, classes)
}

fn default_family() -> &'static SkinFamily {
    let data = themes();
    data.families
        .iter()
        .find(|family| family.id == data.default)
        .or_else(|| data.families.first())
        .expect("面板皮肤数据至少包含一个色系")
}

fn resolve_palette(family: &SkinFamily, want_dark: bool) -> (&SkinPalette, bool) {
    let dark = (want_dark && family.dark.is_some()) || family.light.is_none();
    match (dark, &family.dark, &family.light) {
        (true, Some(palette), _) => (palette, true),
        (false, _, Some(palette)) => (palette, false),
        (_, Some(palette), _) => (palette, true),
        _ => {
            let fallback = default_family();
            resolve_palette(fallback, want_dark)
        }
    }
}

fn skin_css(skin: &str) -> String {
    let data = themes();
    let family = if skin.is_empty() {
        default_family()
    } else {
        data.families
            .iter()
            .find(|family| family.id == skin)
            .unwrap_or_else(default_family)
    };
    let (light, light_dark) = resolve_palette(family, false);
    let (dark, dark_dark) = resolve_palette(family, true);
    let light_vars = skin_vars(light, light_dark, family.radius);
    let dark_vars = skin_vars(dark, dark_dark, family.radius);
    format!(
        ":root{{{light_vars}color-scheme:{}}}@media (prefers-color-scheme:dark){{:root:not([data-theme=light]){{{dark_vars}color-scheme:{}}}}}:root[data-theme=light]{{{light_vars}color-scheme:{}}}:root[data-theme=dark]{{{dark_vars}color-scheme:{}}}",
        color_scheme(light_dark),
        color_scheme(dark_dark),
        color_scheme(light_dark),
        color_scheme(dark_dark),
    )
}

fn color_scheme(dark: bool) -> &'static str {
    if dark {
        "dark"
    } else {
        "light"
    }
}

fn skin_vars(palette: &SkinPalette, dark: bool, radius: i64) -> String {
    let (soft, hover, input, shadow) = if dark {
        (
            "0.14",
            "0.05",
            "0.035",
            "0 1px 2px rgba(0,0,0,.3),0 10px 30px -16px rgba(0,0,0,.7)",
        )
    } else {
        (
            "0.1",
            "0.03",
            "0.025",
            "0 1px 2px rgba(16,24,40,.04),0 8px 24px -14px rgba(16,24,40,.22)",
        )
    };
    format!(
        "--brand:{};--brand-2:{};--soft:{};--bg:{};--card:{};--hover:{};--text:{};--muted:{};--faint:{};--line:{};--input:{};--shadow:{};--r:{}px;--r-sm:{}px;",
        palette.primary,
        palette.logo[0],
        rgba(&palette.primary, soft),
        palette.page,
        palette.card,
        mix_hex(&palette.card, &palette.primary, hover),
        palette.text,
        palette.text_sub,
        mix_hex(&palette.text_sub, &palette.card, "0.35"),
        palette.border,
        mix_hex(&palette.card, &palette.text, input),
        shadow,
        radius + 4,
        (radius as f64 * 0.8).round() as i64 + 2,
    )
}

fn parse_hex(value: &str) -> [i64; 3] {
    let mut out = [0; 3];
    if value.len() != 7 || !value.starts_with('#') {
        return out;
    }
    for index in 0..3 {
        out[index] = i64::from_str_radix(&value[1 + index * 2..3 + index * 2], 16)
            .unwrap_or(0)
            .clamp(0, 255);
    }
    out
}

fn mix_hex(a: &str, b: &str, ratio: &str) -> String {
    let left = parse_hex(a);
    let right = parse_hex(b);
    let amount: f64 = ratio.parse().unwrap_or(0.0);
    let mut out = String::from("#");
    for index in 0..3 {
        let value =
            (left[index] as f64 * (1.0 - amount) + right[index] as f64 * amount).round() as i64;
        out.push_str(&format!("{value:02x}"));
    }
    out
}

fn rgba(hex: &str, alpha: &str) -> String {
    let channels = parse_hex(hex);
    format!(
        "rgba({},{},{},{alpha})",
        channels[0], channels[1], channels[2]
    )
}

struct RawIcon {
    image: String,
    text: String,
    color: String,
    tile: bool,
}

fn resolve_icon(raw: &str, color: &str) -> RawIcon {
    let color = color.to_ascii_lowercase();
    if let Some(id) = raw.strip_prefix(BUILTIN_PREFIX) {
        if let Some(icon) = builtin_icons().iter().find(|icon| icon.id == id) {
            let color = if color.is_empty() {
                icon.color.clone()
            } else {
                color
            };
            let dark = light_color(&color);
            return RawIcon {
                image: builtin_icon_url(icon, dark),
                text: String::new(),
                color,
                tile: true,
            };
        }
        return RawIcon {
            image: String::new(),
            text: String::new(),
            color,
            tile: false,
        };
    }
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("data:") || lower.starts_with("http://") || lower.starts_with("https://") {
        return RawIcon {
            image: raw.to_owned(),
            text: String::new(),
            color,
            tile: false,
        };
    }
    RawIcon {
        image: String::new(),
        text: raw.to_owned(),
        color,
        tile: false,
    }
}

fn builtin_icons() -> &'static Vec<super::BuiltinIcon> {
    static ICONS: OnceLock<Vec<super::BuiltinIcon>> = OnceLock::new();
    ICONS.get_or_init(|| serde_json::from_str(include_str!("panelicons.json")).unwrap_or_default())
}

fn builtin_icon_url(icon: &super::BuiltinIcon, dark: bool) -> String {
    let svg = super::builtin_icon_svg(icon, dark);
    format!(
        "data:image/svg+xml;base64,{}",
        super::standard_base64(svg.as_bytes())
    )
}

fn light_color(hex: &str) -> bool {
    if hex.len() != 7 || !hex.starts_with('#') {
        return false;
    }
    let channels = parse_hex(hex);
    0.2126 * channels[0] as f64 / 255.0
        + 0.7152 * channels[1] as f64 / 255.0
        + 0.0722 * channels[2] as f64 / 255.0
        > 0.66
}

fn icon_initial(name: &str) -> String {
    for character in name.trim().chars() {
        if character.is_alphanumeric() {
            return character
                .to_uppercase()
                .next()
                .unwrap_or(character)
                .to_string();
        }
    }
    name.trim()
        .chars()
        .next()
        .map(|character| character.to_string())
        .unwrap_or_else(|| "?".to_owned())
}

fn palette_color(name: &str) -> &'static str {
    let mut hash: u32 = 2166136261;
    for byte in name.bytes() {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(16777619);
    }
    PALETTE[(hash % PALETTE.len() as u32) as usize]
}

fn panel_favicon(raw: &str, name: &str) -> String {
    if raw.is_empty() {
        return DEFAULT_FAVICON.to_owned();
    }
    let icon = resolve_icon(raw, "");
    if !icon.image.is_empty() && !icon.tile {
        return icon.image;
    }
    let color = if icon.color.is_empty() {
        palette_color(name).to_owned()
    } else {
        normalize_color(&icon.color)
    };
    let inner = if !icon.image.is_empty() {
        format!(
            "<image href=\"{}\" x=\"6\" y=\"6\" width=\"20\" height=\"20\"/>",
            esc(&icon.image)
        )
    } else if !icon.text.is_empty() {
        format!(
            "<text x=\"16\" y=\"16\" font-size=\"17\" font-family=\"sans-serif\" font-weight=\"700\" fill=\"#fff\" text-anchor=\"middle\" dominant-baseline=\"central\">{}</text>",
            esc(&icon.text)
        )
    } else {
        return DEFAULT_FAVICON.to_owned();
    };
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 32 32\"><rect width=\"32\" height=\"32\" rx=\"8\" fill=\"{color}\"/>{inner}</svg>"
    );
    format!("data:image/svg+xml,{}", url_path_escape(&svg))
}

fn normalize_color(color: &str) -> String {
    if color.len() == 7 && color.starts_with('#') {
        color.to_ascii_lowercase()
    } else {
        palette_color(color).to_owned()
    }
}

fn url_path_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn link_key(group: &str, name: &str) -> String {
    let mut hash: u32 = 2166136261;
    for byte in format!("{group}\0{name}").bytes() {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(16777619);
    }
    format!("{hash:x}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn request(value: Value, host: &str, language: &str) -> Request {
        let mut request = Request::new("POST", "/api/webservice/panels/preview");
        request.body = serde_json::to_vec(&value).unwrap();
        if !host.is_empty() {
            request.headers.push(("host".to_owned(), host.to_owned()));
        }
        if !language.is_empty() {
            request
                .headers
                .push(("accept-language".to_owned(), language.to_owned()));
        }
        request
    }

    fn preview_with(panel: Value, lan: bool) -> String {
        let response = handle(&request(
            json!({"panel": panel, "lan": lan}),
            "admin.example.com:8443",
            "zh-CN",
        ));
        assert_eq!(response.status, 200);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        value["html"].as_str().unwrap().to_owned()
    }

    fn preview(panel: Value) -> String {
        preview_with(panel, false)
    }

    fn sample_panel() -> Value {
        json!({
            "name": "导航",
            "title": "我的服务",
            "subtitle": "常用入口",
            "description": "内部导航页面",
            "cardStyle": "app",
            "theme": "dark",
            "skin": "ocean",
            "background": "https://img.example.com/bg.png",
            "bgDim": 60,
            "bgBlur": 8,
            "groupCount": true,
            "altBadge": true,
            "links": [
                {
                    "name": "面板",
                    "url": "https://{host}/panel",
                    "lanUrl": "http://{host}/panel",
                    "group": "常用",
                    "description": "管理面板",
                    "icon": "builtin:gately",
                    "size": "big",
                    "alts": [{"name": "备用", "url": "https://{hostAndPort}/alt"}]
                },
                {
                    "name": "SSH",
                    "url": "ssh://{STUN_nas_IP}:22",
                    "group": "远程",
                    "icon": "终",
                    "color": "#2563eb",
                    "authOnly": true,
                    "size": "small"
                }
            ],
            "engines": [{"name": "仅登录可见", "url": "https://example.com/search?q={q}", "authOnly": true}]
        })
    }

    #[test]
    fn preview_is_scriptless_and_has_preview_csp() {
        let html = preview(sample_panel());
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains(PREVIEW_CSP));
        assert!(html.contains("name=\"referrer\""));
        assert!(html.contains("no-referrer"));
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert!(!html.contains("type=\"search\""));
        assert!(!html.contains("<input"));
        assert!(!html.contains("rel=\"manifest\""));
        assert!(!html.contains("apple-touch-icon"));
        assert!(html.contains("我的服务"));
        assert!(html.contains("常用入口"));
        assert!(html.contains("管理面板"));
        assert!(!html.contains("初始"));
    }

    #[test]
    fn lan_selects_lan_url_and_net_switch() {
        let wan = preview(sample_panel());
        assert!(wan.contains("?net=lan"));
        assert!(wan.contains("https://admin.example.com/panel"));
        assert!(!wan.contains("http://admin.example.com/panel"));

        let lan = preview_with(sample_panel(), true);
        assert!(lan.contains("?net=wan"));
        assert!(lan.contains("http://admin.example.com/panel"));
    }

    #[test]
    fn variables_expand_from_admin_host_and_stun_placeholder() {
        let html = preview(sample_panel());
        assert!(html.contains("https://admin.example.com/panel"));
        assert!(html.contains("https://admin.example.com:8443/alt"));
        assert!(html.contains("ssh://203.0.113.10:22"));
        assert!(!html.contains("admin%2Eexample%2Ecom"));
    }

    #[test]
    fn invalid_panel_returns_bad_request() {
        let response = handle(&request(
            json!({"panel": {"name": "   "}, "lan": false}),
            "admin.example.com",
            "",
        ));
        assert_eq!(response.status, 400);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        assert!(value["error"].as_str().is_some());
    }

    #[test]
    fn empty_and_auth_only_links_render_locks() {
        let response = handle(&request(
            json!({"panel": {"name": "空面板"}}),
            "admin.example.com",
            "zh-CN",
        ));
        assert_eq!(response.status, 200);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        let html = value["html"].as_str().unwrap();
        assert!(html.contains("还没有添加链接"));
        assert!(!html.contains("登录后可见"));

        let html = preview(sample_panel());
        assert!(html.contains("登录后可见"));
        assert!(html.contains("class=\"card sm"));
    }

    #[test]
    fn theme_background_and_layout_are_rendered() {
        let html = preview(sample_panel());
        assert!(html.contains("https://img.example.com/bg.png"));
        assert!(html.contains("--bgdim:0.60"));
        assert!(html.contains("--bgblur:8px"));
        assert!(html.contains("--brand:#0b73c9"));
        assert!(html.contains("class=\"hasbg app"));
        assert!(html.contains("data-theme=\"dark\""));
        assert!(html.contains(".c0{--c:"));
    }
}
