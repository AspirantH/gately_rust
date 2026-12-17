//! Sun-Panel 导出文件到导航面板链接的转换。
//!
//! 仅处理 1.x/2.x 的 JSON 导出；2.x 的 zip 导出需要解包与图片嗅探，受无第三方依赖约束暂不支持。
//! 转换只产生响应数据，不写入面板配置，与 Go 侧 `handlePanelSunPanel` 的行为一致。

use crate::config::PanelLink;
use gately_module::{Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::OnceLock;

const MAX_SUNPANEL_UPLOAD: usize = 16 << 20;
const MAX_SUNPANEL_JSON: usize = 4 << 20;
const MAX_PANEL_LINKS: usize = 500;
const MAX_PANEL_NAME_LEN: usize = 64;
const MAX_PANEL_TEXT_LEN: usize = 200;
const MAX_PANEL_URL_LEN: usize = 2048;
const MAX_PANEL_ICON_LEN: usize = 96 << 10;
const MAX_PANEL_ICONS_TOTAL: usize = 3 << 20;
const MAX_PANEL_TEXT_ICON_RUNES: usize = 8;
const MAX_PANEL_TEXT_ICON_BYTES: usize = 32;
const MAX_PANEL_ALTS: usize = 8;
const MAX_PANEL_ALT_NAME: usize = 20;
const SUNPANEL_ICONIFY_API: &str = "https://api.iconify.design/";
const PANEL_BUILTIN_PREFIX: &str = "builtin:";

const ICON_TEXT: i64 = 1;
const ICON_IMAGE: i64 = 2;
const ICON_ICONIFY: i64 = 3;

const NOTE_BAD_URL: &str = "badUrl";
const NOTE_NO_URL: &str = "noUrl";
const NOTE_BAD_LAN_URL: &str = "badLanUrl";
const NOTE_BAD_ALT: &str = "badAlt";
const NOTE_TOO_MANY_ALTS: &str = "tooManyAlts";
const NOTE_CREDENTIALS: &str = "credentials";
const NOTE_ICON_MISSING: &str = "iconMissing";
const NOTE_ICON_BAD: &str = "iconBad";
const NOTE_ICONS_TOTAL: &str = "iconsTotal";
const NOTE_TRUNCATED: &str = "truncated";
const NOTE_TOO_MANY_LINKS: &str = "tooManyLinks";
const NOTE_EMPTY_GROUP: &str = "emptyGroup";
const NOTE_NO_NAME: &str = "noName";
const NOTE_IFRAME: &str = "iframe";

const UNRECOGNIZED: &str = "无法识别的文件：请上传 Sun-Panel 导出的 .sun-panel.json 或 .zip 文件";
const BASE_ERROR: &str = "Sun-Panel 地址需为 http(s) 地址，例如 http://192.168.1.10:3002";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SunPanelImportResult {
    pub format: String,
    pub app_version: String,
    pub groups: usize,
    pub total: usize,
    pub links: Vec<PanelLink>,
    pub icons: SunPanelIconStats,
    pub notes: Vec<SunPanelNote>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SunPanelIconStats {
    pub inline: usize,
    pub remote: usize,
    pub builtin: usize,
    pub iconify: usize,
    pub text: usize,
    pub fallback: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SunPanelNote {
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub group: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub value: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct SunPanelV1 {
    version: Value,
    app_name: String,
    app_version: String,
    icons: Vec<V1Group>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct V1Group {
    title: String,
    sort: i64,
    children: Vec<V1Card>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct V1Card {
    title: String,
    sort: i64,
    icon: Option<V1Icon>,
    url: String,
    lan_url: String,
    description: String,
    open_method: i64,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct V1Icon {
    item_type: i64,
    src: String,
    text: String,
    background_color: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct SunPanelV2 {
    name: String,
    version: String,
    app_version: String,
    func_config: V2FuncConfig,
    icons: Vec<V2Group>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct V2FuncConfig {
    icon_images_path: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct V2Group {
    title: String,
    sort: i64,
    items: Vec<V2Item>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct V2Item {
    title: String,
    sort: i64,
    description: String,
    background: String,
    card_data: V2CardData,
    card_size: i64,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct V2CardData {
    icon: V2Icon,
    open_method: i64,
    url: String,
    lan_url: String,
    custom_urls: Vec<V2Alt>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct V2Icon {
    #[serde(rename = "type")]
    item_type: i64,
    src: String,
    text: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct V2Alt {
    name: String,
    url: String,
}

#[derive(Debug, Clone, Default)]
struct Group {
    title: String,
    sort: i64,
    cards: Vec<Card>,
}

#[derive(Debug, Clone, Default)]
struct Card {
    title: String,
    desc: String,
    icon_type: i64,
    icon_src: String,
    icon_text: String,
    bg: String,
    url: String,
    lan_url: String,
    alts: Vec<V2Alt>,
    open_method: i64,
    card_size: i64,
    sort: i64,
}

#[derive(Debug)]
struct Converter {
    res: SunPanelImportResult,
    base_url: Option<String>,
    link_seen: usize,
    inline_total: usize,
}

impl Converter {
    fn new(base_url: &str) -> Result<Self, String> {
        let base_url = if base_url.trim().is_empty() {
            None
        } else {
            Some(parse_sun_panel_base(base_url)?)
        };
        Ok(Self {
            res: SunPanelImportResult::default(),
            base_url,
            link_seen: 0,
            inline_total: 0,
        })
    }

    fn read(&mut self, data: &[u8]) -> Result<Vec<Group>, String> {
        if data.starts_with(b"PK\x03\x04") {
            return Err("当前仅支持 Sun-Panel JSON 导出，不支持 zip 文件".into());
        }
        if data.len() > MAX_SUNPANEL_JSON {
            return Err(format!("配置文件不能超过 {} MB", MAX_SUNPANEL_JSON >> 20));
        }
        let probe: Value = serde_json::from_slice(data).map_err(|_| UNRECOGNIZED.to_owned())?;
        let app_name = probe
            .get("appName")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let name = probe
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if name == "Sun-Panel-Config" && app_name.is_empty() {
            return self.read_v2(data);
        }
        if app_name != "Sun-Panel-Config" {
            return Err(UNRECOGNIZED.to_owned());
        }
        self.read_v1(data)
    }

    fn read_v1(&mut self, data: &[u8]) -> Result<Vec<Group>, String> {
        let v: SunPanelV1 =
            serde_json::from_slice(data).map_err(|error| format!("配置文件格式错误: {error}"))?;
        let version = match &v.version {
            Value::Number(number) => number.as_i64().unwrap_or_default(),
            Value::String(text) => text.trim_matches('"').parse::<i64>().unwrap_or_default(),
            _ => 0,
        };
        if version != 1 {
            return Err(format!(
                "不支持的 Sun-Panel 配置版本 {}",
                truncate_runes(&version_text(&v.version), 16)
            ));
        }
        self.res.format = "v1".into();
        self.res.app_version = truncate_runes(&v.app_version, 32);
        let mut groups = Vec::with_capacity(v.icons.len());
        for group in v.icons {
            let mut converted = Group {
                title: group.title,
                sort: group.sort,
                cards: Vec::with_capacity(group.children.len()),
            };
            for item in group.children {
                let icon = item.icon.unwrap_or_default();
                converted.cards.push(Card {
                    title: item.title,
                    desc: item.description,
                    icon_type: icon.item_type,
                    icon_src: icon.src,
                    icon_text: icon.text,
                    bg: icon.background_color,
                    url: item.url,
                    lan_url: item.lan_url,
                    alts: Vec::new(),
                    open_method: item.open_method,
                    card_size: 0,
                    sort: item.sort,
                });
            }
            groups.push(converted);
        }
        Ok(groups)
    }

    fn read_v2(&mut self, data: &[u8]) -> Result<Vec<Group>, String> {
        let v: SunPanelV2 =
            serde_json::from_slice(data).map_err(|error| format!("配置文件格式错误: {error}"))?;
        if v.name != "Sun-Panel-Config" {
            return Err(UNRECOGNIZED.to_owned());
        }
        if v.version.split('.').next().unwrap_or_default() != "2" {
            return Err(format!(
                "不支持的 Sun-Panel 配置版本 {}",
                truncate_runes(&v.version, 16)
            ));
        }
        self.res.format = "v2".into();
        self.res.app_version = truncate_runes(&v.app_version, 32);
        let mut groups = Vec::with_capacity(v.icons.len());
        for group in v.icons {
            let mut converted = Group {
                title: group.title,
                sort: group.sort,
                cards: Vec::with_capacity(group.items.len()),
            };
            for item in group.items {
                converted.cards.push(Card {
                    title: item.title,
                    desc: item.description,
                    bg: item.background,
                    icon_type: item.card_data.icon.item_type,
                    icon_src: item.card_data.icon.src,
                    icon_text: item.card_data.icon.text,
                    url: item.card_data.url,
                    lan_url: item.card_data.lan_url,
                    alts: item.card_data.custom_urls,
                    open_method: item.card_data.open_method,
                    card_size: item.card_size,
                    sort: item.sort,
                });
            }
            groups.push(converted);
        }
        Ok(groups)
    }

    fn convert(&mut self, mut groups: Vec<Group>) {
        groups.sort_by_key(|group| group.sort);
        for group in &groups {
            self.res.total += group.cards.len();
        }
        for group in &mut groups {
            group.cards.sort_by_key(|card| card.sort);
            let name = self.text(&group.title, MAX_PANEL_NAME_LEN, "", "");
            let mut added = 0;
            for card in &group.cards {
                if self.res.links.len() >= MAX_PANEL_LINKS {
                    self.note(
                        NOTE_TOO_MANY_LINKS,
                        "",
                        "",
                        &self.res.total.saturating_sub(self.link_seen).to_string(),
                    );
                    return;
                }
                self.link_seen += 1;
                if let Some(link) = self.card(&name, card) {
                    self.res.links.push(link);
                    added += 1;
                }
            }
            if added > 0 {
                self.res.groups += 1;
            } else {
                self.note(NOTE_EMPTY_GROUP, &name, "", "");
            }
        }
    }

    fn card(&mut self, group: &str, card: &Card) -> Option<PanelLink> {
        let mut link = PanelLink {
            group: group.to_owned(),
            ..Default::default()
        };
        link.name = self.text(&card.title, MAX_PANEL_NAME_LEN, group, &card.title);
        link.description = self.text(&card.desc, MAX_PANEL_TEXT_LEN, group, &link.name);
        let mut label = link.name.clone();
        let mut raw_url = card.url.trim().to_owned();
        let mut raw_lan = card.lan_url.trim().to_owned();
        if raw_url.is_empty() {
            raw_url = std::mem::take(&mut raw_lan);
        }
        if raw_url.is_empty() {
            self.note(NOTE_NO_URL, group, &label, "");
            return None;
        }
        let Some(url) = self.link(&raw_url, group, &label) else {
            self.note(NOTE_BAD_URL, group, &label, &truncate_runes(&raw_url, 200));
            return None;
        };
        link.url = url;
        if !raw_lan.is_empty() {
            if let Some(lan) = self.link(&raw_lan, group, &label) {
                link.lan_url = lan;
            } else {
                self.note(
                    NOTE_BAD_LAN_URL,
                    group,
                    &label,
                    &truncate_runes(&raw_lan, 200),
                );
            }
        }
        if link.name.is_empty() {
            let hostname = url_hostname(&link.url);
            link.name = truncate_runes(
                if hostname.is_empty() {
                    &link.url
                } else {
                    &hostname
                },
                MAX_PANEL_NAME_LEN,
            );
            label = link.name.clone();
            self.note(NOTE_NO_NAME, group, &label, "");
        }
        self.alts(&mut link, &card.alts, group, &label);
        link.same_tab = card.open_method == 1;
        if card.open_method == 3 {
            self.note(NOTE_IFRAME, group, &label, "");
        }
        link.size = match card.card_size {
            1 => "small".to_owned(),
            2 => "wide".to_owned(),
            4 => "big".to_owned(),
            _ => String::new(),
        };
        self.icon(&mut link, card, group, &label);
        Some(link)
    }

    fn alts(&mut self, link: &mut PanelLink, alts: &[V2Alt], group: &str, label: &str) {
        for alt in alts {
            let raw = alt.url.trim();
            if raw.is_empty() {
                continue;
            }
            if link.alts.len() >= MAX_PANEL_ALTS {
                self.note(
                    NOTE_TOO_MANY_ALTS,
                    group,
                    label,
                    &MAX_PANEL_ALTS.to_string(),
                );
                return;
            }
            let Some(url) = self.link(raw, group, label) else {
                self.note(NOTE_BAD_ALT, group, label, &truncate_runes(raw, 200));
                continue;
            };
            let mut name = self.text(&alt.name, MAX_PANEL_ALT_NAME, group, label);
            if name.is_empty() {
                let hostname = url_hostname(&url);
                name = if hostname.is_empty() {
                    (link.alts.len() + 1).to_string()
                } else {
                    truncate_runes(&hostname, MAX_PANEL_ALT_NAME)
                };
            }
            link.alts.push(json!({"name": name, "url": url}));
        }
    }

    fn link(&mut self, raw: &str, group: &str, label: &str) -> Option<String> {
        let mut raw = raw.to_owned();
        if !raw.contains("://")
            && !raw.to_ascii_lowercase().starts_with("mailto:")
            && host_only(&raw)
        {
            raw = format!("http://{raw}");
        }
        if let Some((without_user, _)) = strip_userinfo(&raw) {
            raw = without_user;
            self.note(NOTE_CREDENTIALS, group, label, "");
        }
        if validate_panel_template(&raw).is_err() {
            return None;
        }
        Some(raw)
    }

    fn text(&mut self, value: &str, limit: usize, group: &str, label: &str) -> String {
        let mut cleaned = String::with_capacity(value.len());
        for ch in value.chars() {
            if ch.is_control() {
                if ch.is_whitespace() {
                    cleaned.push(' ');
                }
                continue;
            }
            cleaned.push(ch);
        }
        let mut cleaned = cleaned.trim().to_owned();
        if cleaned.chars().count() > limit {
            cleaned = truncate_runes(&cleaned, limit).trim().to_owned();
            self.note(NOTE_TRUNCATED, group, label, "");
        }
        cleaned
    }

    fn icon(&mut self, link: &mut PanelLink, card: &Card, group: &str, label: &str) {
        match card.icon_type {
            ICON_TEXT => {
                link.icon = text_icon(&card.icon_text);
                link.color = sun_panel_color(&card.bg);
                self.res.icons.text += 1;
            }
            ICON_ICONIFY => {
                let name = card.icon_text.trim().to_ascii_lowercase();
                if let Some(id) = match_builtin_icon(&name) {
                    link.icon = format!("{PANEL_BUILTIN_PREFIX}{id}");
                    link.color = sun_panel_color(&card.bg);
                    self.res.icons.builtin += 1;
                    return;
                }
                if valid_iconify_name(&name) {
                    link.icon = format!("{SUNPANEL_ICONIFY_API}{name}.svg");
                    self.res.icons.iconify += 1;
                    return;
                }
                self.fallback(
                    link,
                    NOTE_ICON_BAD,
                    group,
                    label,
                    &truncate_runes(&card.icon_text, 100),
                );
            }
            ICON_IMAGE => {
                let src = card.icon_src.trim().to_owned();
                self.image_icon(link, &src, group, label);
            }
            _ => self.res.icons.fallback += 1,
        }
    }

    fn image_icon(&mut self, link: &mut PanelLink, src: &str, group: &str, label: &str) {
        if src.is_empty() {
            self.res.icons.fallback += 1;
            return;
        }
        if has_http_prefix(src) {
            if !validate_http_icon(src) {
                self.fallback(link, NOTE_ICON_BAD, group, label, &truncate_runes(src, 200));
                return;
            }
            link.icon = src.to_owned();
            self.res.icons.remote += 1;
            return;
        }
        if src.starts_with("data:") {
            match validate_data_icon(src) {
                Ok(len) if self.inline_total + len <= MAX_PANEL_ICONS_TOTAL => {
                    self.inline_total += len;
                    link.icon = src.to_owned();
                    self.res.icons.inline += 1;
                }
                Ok(_) => self.fallback(link, NOTE_ICONS_TOTAL, group, label, ""),
                Err(()) => self.fallback(link, NOTE_ICON_BAD, group, label, ""),
            }
            return;
        }
        if !src.starts_with('/') || src.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
            self.fallback(link, NOTE_ICON_BAD, group, label, &truncate_runes(src, 200));
            return;
        }
        if let Some(base) = self.base_url.clone() {
            let full = format!("{base}{}", path_clean(src));
            if validate_http_icon(&full) {
                link.icon = full;
                self.res.icons.remote += 1;
                return;
            }
        }
        self.fallback(
            link,
            NOTE_ICON_MISSING,
            group,
            label,
            &truncate_runes(src, 200),
        );
    }

    fn fallback(
        &mut self,
        link: &mut PanelLink,
        kind: &str,
        group: &str,
        label: &str,
        value: &str,
    ) {
        link.icon.clear();
        self.res.icons.fallback += 1;
        self.note(kind, group, label, value);
    }

    fn note(&mut self, kind: &str, group: &str, name: &str, value: &str) {
        if self.res.notes.len() >= 300 {
            return;
        }
        self.res.notes.push(SunPanelNote {
            kind: kind.to_owned(),
            group: group.to_owned(),
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
}

/// 转换 Sun-Panel 导出的 JSON。`base_url` 可为空。
pub fn convert_sun_panel(data: &[u8], base_url: &str) -> Result<SunPanelImportResult, String> {
    let mut converter = Converter::new(base_url)?;
    let groups = converter.read(data)?;
    converter.convert(groups);
    Ok(converter.res)
}

/// `POST /api/webservice/panels/sunpanel` 的处理器。
pub fn handle_panel_sunpanel(request: &Request) -> Response {
    if request.body.len() > MAX_SUNPANEL_UPLOAD + (64 << 10) {
        return json_error(
            413,
            format!("文件不能超过 {} MB", MAX_SUNPANEL_UPLOAD >> 20),
        );
    }
    let Some(boundary) = request_multipart_boundary(request) else {
        return json_error(400, "请上传 Sun-Panel 导出的文件");
    };
    let parts = match multipart_parts(&request.body, &boundary) {
        Ok(parts) => parts,
        Err(_) => return json_error(400, "请上传 Sun-Panel 导出的文件"),
    };
    let Some(file) = parts.iter().find(|part| part.name == "file") else {
        return json_error(400, "请上传 Sun-Panel 导出的文件");
    };
    if file.data.len() > MAX_SUNPANEL_UPLOAD {
        return json_error(
            413,
            format!("文件不能超过 {} MB", MAX_SUNPANEL_UPLOAD >> 20),
        );
    }
    let base_url = parts
        .iter()
        .find(|part| part.name == "baseUrl")
        .and_then(|part| String::from_utf8(part.data.clone()).ok())
        .unwrap_or_default();
    match convert_sun_panel(&file.data, &base_url) {
        Ok(result) => json_response(serde_json::to_value(result).unwrap_or(Value::Null)),
        Err(error) => json_error(400, error),
    }
}

fn json_response(value: Value) -> Response {
    Response::json(200, value.to_string())
}

fn json_error(status: u16, message: impl Into<String>) -> Response {
    Response::json(status, json!({"error": message.into()}).to_string())
}

fn version_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn truncate_runes(value: &str, limit: usize) -> String {
    value.chars().take(limit).collect()
}

fn text_icon(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|ch| !ch.is_control() && *ch != '<' && *ch != '>')
        .collect();
    let mut out = String::new();
    let mut bytes = 0;
    for ch in cleaned.trim().chars() {
        let len = ch.len_utf8();
        if out.chars().count() >= MAX_PANEL_TEXT_ICON_RUNES
            || bytes + len > MAX_PANEL_TEXT_ICON_BYTES
        {
            break;
        }
        out.push(ch);
        bytes += len;
    }
    out.trim().to_owned()
}

fn has_http_prefix(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn path_clean(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}

fn parse_sun_panel_base(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return Err(BASE_ERROR.to_owned());
    }
    let Some((scheme, rest)) = split_scheme(value) else {
        return Err(BASE_ERROR.to_owned());
    };
    let lower = scheme.to_ascii_lowercase();
    if lower != "http" && lower != "https" {
        return Err(BASE_ERROR.to_owned());
    }
    let Some(after) = rest.strip_prefix("//") else {
        return Err(BASE_ERROR.to_owned());
    };
    let authority_end = split_authority_end(after);
    let authority = &after[..authority_end];
    if authority.contains('@') {
        return Err("Sun-Panel 地址不能包含用户名或密码".to_owned());
    }
    if !valid_panel_host(authority) {
        return Err(BASE_ERROR.to_owned());
    }
    let suffix = &after[authority_end..];
    let path = suffix
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .trim_end_matches('/');
    Ok(format!("{scheme}://{authority}{path}"))
}

fn valid_scheme(scheme: &str) -> bool {
    let Some(first) = scheme.as_bytes().first() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'+' | b'-' | b'.'))
}

fn split_scheme(raw: &str) -> Option<(&str, &str)> {
    let colon = raw.find(':')?;
    let scheme = &raw[..colon];
    if !valid_scheme(scheme) {
        return None;
    }
    Some((scheme, &raw[colon + 1..]))
}

fn split_authority_end(after_slashes: &str) -> usize {
    after_slashes
        .find(['/', '?', '#'])
        .unwrap_or(after_slashes.len())
}

fn authority_without_user(authority: &str) -> &str {
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
}

fn strip_userinfo(raw: &str) -> Option<(String, bool)> {
    let (_, rest) = split_scheme(raw)?;
    let after = rest.strip_prefix("//")?;
    let end = split_authority_end(after);
    let authority = &after[..end];
    let (user, host) = authority.rsplit_once('@')?;
    if user.is_empty() || host.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let prefix_len = raw.len() - rest.len() - 1;
    out.push_str(&raw[..prefix_len + 2]);
    out.push_str(host);
    out.push_str(&after[end..]);
    Some((out, true))
}

fn valid_panel_port(port: &str) -> bool {
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|ch| ch.is_ascii_digit()) {
        return false;
    }
    port.parse::<u16>().is_ok_and(|value| value >= 1)
}

fn valid_panel_host(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[') {
        let Some(end) = inner.find(']') else {
            return false;
        };
        if inner[..end].parse::<IpAddr>().is_err() {
            return false;
        }
        let rest = &inner[end + 1..];
        if rest.is_empty() {
            return true;
        }
        return rest.strip_prefix(':').is_some_and(valid_panel_port);
    }
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    if port.is_some_and(|port| !valid_panel_port(port)) {
        return false;
    }
    if name.is_empty() || name.contains(':') {
        return false;
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.split('.').any(str::is_empty)
}

fn host_only(raw: &str) -> bool {
    let (authority, path) = match raw.find('/') {
        Some(index) => (&raw[..index], Some(&raw[index..])),
        None => (raw, None),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if let Some(port) = port {
        if port.is_empty() || port.len() > 5 || !port.bytes().all(|ch| ch.is_ascii_digit()) {
            return false;
        }
    }
    let bytes = host.as_bytes();
    if bytes.is_empty()
        || !bytes[0].is_ascii_alphanumeric()
        || bytes.last().is_some_and(|ch| !ch.is_ascii_alphanumeric())
    {
        return false;
    }
    if !bytes
        .iter()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'-'))
    {
        return false;
    }
    path.is_none_or(|path| path.starts_with('/') && !path.chars().any(char::is_whitespace))
}

fn url_hostname(raw: &str) -> String {
    let Some((scheme, rest)) = split_scheme(raw) else {
        return String::new();
    };
    if scheme.eq_ignore_ascii_case("mailto") {
        return String::new();
    }
    let Some(after) = rest.strip_prefix("//") else {
        return String::new();
    };
    let end = split_authority_end(after);
    let host = authority_without_user(&after[..end]);
    if let Some(inner) = host.strip_prefix('[') {
        return inner.split(']').next().unwrap_or_default().to_owned();
    }
    match host.rsplit_once(':') {
        Some((name, port)) if valid_panel_port(port) => name.to_owned(),
        _ => host.to_owned(),
    }
}

fn expand_vars(raw: &str) -> Result<String, String> {
    if !raw.contains('{') {
        return Ok(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    loop {
        let Some(start) = rest.find('{') else {
            out.push_str(rest);
            break;
        };
        let Some(relative_end) = rest[start..].find('}') else {
            out.push_str(rest);
            break;
        };
        let end = start + relative_end;
        if let Some(inner) = rest[start..end].rfind('{') {
            if inner > 0 {
                let split = start + inner;
                out.push_str(&rest[..split]);
                rest = &rest[split..];
                continue;
            }
        }
        out.push_str(&rest[..start]);
        let name = &rest[start + 1..end];
        match sample_var(name) {
            Some(value) => out.push_str(value),
            None => return Err(format!("链接地址不支持变量 {{{name}}}")),
        }
        rest = &rest[end + 1..];
    }
    Ok(out)
}

fn sample_var(name: &str) -> Option<&'static str> {
    match name {
        "host" => return Some("example.com"),
        "port" => return Some("443"),
        "hostAndPort" => return Some("example.com:443"),
        "1" => return Some("a"),
        _ => {}
    }
    if let Some(index) = name.strip_prefix("domainPart") {
        if !index.is_empty()
            && index.bytes().all(|ch| ch.is_ascii_digit())
            && index
                .parse::<usize>()
                .is_ok_and(|value| value >= 1 && value.to_string() == index)
        {
            return Some("a");
        }
    }
    if let Some(rule) = name.strip_prefix("STUN_") {
        for (suffix, value) in [
            ("_PORT", "40000"),
            ("_IP", "192.0.2.1"),
            ("_ADDR", "192.0.2.1:40000"),
        ] {
            if let Some(prefix) = rule.strip_suffix(suffix) {
                if !prefix.is_empty() {
                    return Some(value);
                }
            }
        }
    }
    None
}

fn validate_panel_template(raw: &str) -> Result<(), String> {
    let expanded = expand_vars(raw)?;
    validate_panel_url(&expanded)
}

fn validate_panel_url(raw: &str) -> Result<(), String> {
    if raw.len() > MAX_PANEL_URL_LEN {
        return Err(format!("地址不能超过 {MAX_PANEL_URL_LEN} 个字符"));
    }
    if raw.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err("地址不能包含空白或控制字符".to_owned());
    }
    let Some((scheme, rest)) = split_scheme(raw) else {
        return Err("地址需为完整 URL，例如 https://nas.example.com".to_owned());
    };
    let scheme = scheme.to_ascii_lowercase();
    let allowed = [
        "http", "https", "ftp", "ftps", "sftp", "ssh", "smb", "afp", "nfs", "vnc", "rdp", "mailto",
    ];
    if !allowed.contains(&scheme.as_str()) {
        return Err(format!("不支持 {scheme}: 协议的地址"));
    }
    if scheme != "mailto" {
        let Some(after) = rest.strip_prefix("//") else {
            return Err("地址需为完整 URL，例如 https://nas.example.com".to_owned());
        };
        let end = split_authority_end(after);
        let authority = &after[..end];
        if authority
            .rsplit_once('@')
            .is_some_and(|(user, _)| user.contains(':'))
        {
            return Err("地址不能包含密码".to_owned());
        }
        let host = authority_without_user(authority);
        if !valid_panel_host(host) {
            return Err("地址需为完整 URL，例如 https://nas.example.com".to_owned());
        }
    }
    Ok(())
}

fn validate_http_icon(icon: &str) -> bool {
    if icon.len() > MAX_PANEL_URL_LEN
        || icon.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        || !has_http_prefix(icon)
    {
        return false;
    }
    let Some((_, rest)) = split_scheme(icon) else {
        return false;
    };
    let Some(after) = rest.strip_prefix("//") else {
        return false;
    };
    let authority = &after[..split_authority_end(after)];
    !authority.is_empty() && !authority.contains('@')
}

fn validate_data_icon(icon: &str) -> Result<usize, ()> {
    if icon.len() > MAX_PANEL_ICON_LEN {
        return Err(());
    }
    const MIME: [&str; 7] = [
        "data:image/png;base64,",
        "data:image/jpeg;base64,",
        "data:image/gif;base64,",
        "data:image/webp;base64,",
        "data:image/svg+xml;base64,",
        "data:image/x-icon;base64,",
        "data:image/vnd.microsoft.icon;base64,",
    ];
    let Some(payload) = MIME.iter().find_map(|prefix| icon.strip_prefix(prefix)) else {
        return Err(());
    };
    if payload.is_empty() || payload.len() % 4 != 0 {
        return Err(());
    }
    let padding = payload.bytes().rev().take_while(|ch| *ch == b'=').count();
    if padding > 2 {
        return Err(());
    }
    let core = &payload[..payload.len() - padding];
    if core.is_empty()
        || !core
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'+' | b'/'))
    {
        return Err(());
    }
    let url_safe = core.replace('+', "-").replace('/', "_");
    if gately_core::crypto::base64url_decode(&url_safe).is_none() {
        return Err(());
    }
    Ok(icon.len())
}

fn builtin_icon_ids() -> &'static HashSet<String> {
    static IDS: OnceLock<HashSet<String>> = OnceLock::new();
    IDS.get_or_init(|| {
        let icons: Vec<Value> =
            serde_json::from_str(include_str!("panelicons.json")).unwrap_or_default();
        icons
            .iter()
            .filter_map(|icon| icon.get("id").and_then(Value::as_str))
            .map(str::to_owned)
            .collect()
    })
}

fn alias_icon(id: &str) -> Option<&'static str> {
    match id {
        "home" | "home-outline" => Some("house"),
        "nas" | "harddisk" => Some("hard-drive"),
        "film" => Some("film"),
        "movie" | "video" => Some("film"),
        "television" => Some("tv"),
        "email" => Some("mail"),
        "chat" => Some("message-circle"),
        "photo" | "photos" | "image-multiple" => Some("image"),
        "book" => Some("book-open"),
        "github-octocat" => Some("github"),
        "home-assistant" => Some("homeassistant"),
        "qbittorrent" => Some("qbittorrent"),
        "code-braces" => Some("code"),
        "web" | "earth" => Some("globe"),
        "lan" => Some("network"),
        "robot" | "openai" => Some("bot"),
        "cog" | "gear" => Some("settings"),
        "shield-check" => Some("shield"),
        "key" => Some("key-round"),
        "chart-line" | "monitor-dashboard" => Some("chart-line"),
        "gamepad" | "controller" => Some("gamepad-2"),
        "note" => Some("notebook-pen"),
        "file-document" => Some("file-text"),
        "cellphone" | "phone" => Some("smartphone"),
        _ => None,
    }
}

fn try_builtin_icon(id: &str) -> Option<String> {
    let resolved = alias_icon(id).unwrap_or(id);
    if builtin_icon_ids().contains(resolved) {
        return Some(resolved.to_owned());
    }
    let joined = resolved.replace('-', "");
    if joined != resolved && builtin_icon_ids().contains(&joined) {
        return Some(joined);
    }
    None
}

fn match_builtin_icon(name: &str) -> Option<String> {
    let (_, raw) = name.split_once(':')?;
    if raw.is_empty() {
        return None;
    }
    if let Some(id) = try_builtin_icon(raw) {
        return Some(id);
    }
    const SUFFIXES: [&str; 16] = [
        "-outline-rounded",
        "-outline-sharp",
        "-outline",
        "-rounded",
        "-sharp",
        "-filled",
        "-fill",
        "-solid",
        "-icon",
        "-logo",
        "-original",
        "-plain",
        "-color",
        "-circle",
        "-box",
        "-variant",
    ];
    let mut base = raw.to_owned();
    loop {
        let mut changed = false;
        for suffix in SUFFIXES {
            if let Some(prefix) = base.strip_suffix(suffix) {
                if !prefix.is_empty() {
                    base = prefix.to_owned();
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    if let Some(id) = try_builtin_icon(&base) {
        return Some(id);
    }
    base.split_once('-')
        .and_then(|(first, _)| try_builtin_icon(first))
}

fn valid_iconify_part(part: &str) -> bool {
    if part.is_empty() {
        return false;
    }
    part.split('-').all(|segment| {
        !segment.is_empty()
            && segment
                .bytes()
                .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
    })
}

fn valid_iconify_name(name: &str) -> bool {
    name.split_once(':')
        .is_some_and(|(prefix, value)| valid_iconify_part(prefix) && valid_iconify_part(value))
}

fn parse_decimal(value: &str) -> Option<f64> {
    if value.is_empty() || !value.bytes().any(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let mut dots = 0;
    for ch in value.bytes() {
        if ch == b'.' {
            dots += 1;
            if dots > 1 {
                return None;
            }
        } else if !ch.is_ascii_digit() {
            return None;
        }
    }
    value.parse::<f64>().ok()
}

fn sun_panel_color(value: &str) -> String {
    let value = value.trim();
    let (r, g, b, alpha) = if let Some(hex) = value.strip_prefix('#') {
        let valid_length =
            matches!(hex.len(), 3 | 4 | 6 | 8) && hex.bytes().all(|ch| ch.is_ascii_hexdigit());
        if !valid_length {
            return String::new();
        }
        let expanded = if hex.len() <= 4 {
            hex.chars().flat_map(|ch| [ch, ch]).collect::<String>()
        } else {
            hex.to_owned()
        };
        let number = u32::from_str_radix(&expanded[..6], 16).unwrap_or_default();
        let alpha = if expanded.len() == 8 {
            u8::from_str_radix(&expanded[6..], 16).unwrap_or_default() as f64 / 255.0
        } else {
            1.0
        };
        (
            (number >> 16) as u8,
            (number >> 8) as u8,
            number as u8,
            alpha,
        )
    } else {
        let lower = value.to_ascii_lowercase();
        let inner = lower
            .strip_prefix("rgba(")
            .or_else(|| lower.strip_prefix("rgb("))
            .and_then(|body| body.strip_suffix(')'));
        let Some(inner) = inner else {
            return String::new();
        };
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() != 3 && parts.len() != 4 {
            return String::new();
        }
        let mut rgb = [0u8; 3];
        for (index, part) in parts.iter().take(3).enumerate() {
            let Ok(number) = part.parse::<u16>() else {
                return String::new();
            };
            if number > 255 {
                return String::new();
            }
            rgb[index] = number as u8;
        }
        let alpha = if parts.len() == 4 {
            let raw = parts[3];
            let (number, percent) = raw
                .strip_suffix('%')
                .map_or((raw, false), |value| (value, true));
            let Some(parsed) = parse_decimal(number) else {
                return String::new();
            };
            if percent {
                parsed / 100.0
            } else {
                parsed
            }
        } else {
            1.0
        };
        (rgb[0], rgb[1], rgb[2], alpha)
    };
    if alpha.is_nan() || alpha < 0.5 {
        return String::new();
    }
    format!("#{r:02x}{g:02x}{b:02x}")
}

#[derive(Debug)]
struct MultipartPart {
    name: String,
    data: Vec<u8>,
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn request_multipart_boundary(request: &Request) -> Option<String> {
    let content_type = request
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .map(|(_, value)| value.as_str())?;
    if !content_type
        .to_ascii_lowercase()
        .contains("multipart/form-data")
    {
        return None;
    }
    for parameter in content_type.split(';').skip(1) {
        let (name, value) = parameter.trim().split_once('=')?;
        if name.eq_ignore_ascii_case("boundary") {
            let boundary = value.trim().trim_matches('"');
            if !boundary.is_empty() {
                return Some(boundary.to_owned());
            }
        }
    }
    None
}

fn disposition_param(disposition: &str, name: &str) -> Option<String> {
    for parameter in disposition.split(';').skip(1) {
        let (key, value) = parameter.trim().split_once('=')?;
        if key.eq_ignore_ascii_case(name) {
            return Some(value.trim().trim_matches('"').to_owned());
        }
    }
    None
}

fn multipart_parts(body: &[u8], boundary: &str) -> Result<Vec<MultipartPart>, String> {
    let delimiter = format!("--{boundary}").into_bytes();
    let mut cursor = 0;
    let mut parts = Vec::new();
    while let Some(found) = find_bytes(&body[cursor..], &delimiter) {
        let mut start = cursor + found + delimiter.len();
        if body.get(start..start + 2) == Some(b"--") {
            break;
        }
        if body.get(start..start + 2) == Some(b"\r\n") {
            start += 2;
        } else if body.get(start..start + 1) == Some(b"\n") {
            start += 1;
        }
        let next = find_bytes(&body[start..], &delimiter)
            .map(|offset| start + offset)
            .unwrap_or(body.len());
        let mut end = next;
        if end >= 2 && &body[end - 2..end] == b"\r\n" {
            end -= 2;
        } else if end >= 1 && &body[end - 1..end] == b"\n" {
            end -= 1;
        }
        let part = &body[start..end];
        let (header_end, separator_len) = find_bytes(part, b"\r\n\r\n")
            .map(|offset| (offset, 4))
            .or_else(|| find_bytes(part, b"\n\n").map(|offset| (offset, 2)))
            .ok_or_else(|| "multipart 片段格式错误".to_owned())?;
        let headers = String::from_utf8_lossy(&part[..header_end]);
        let disposition = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-disposition")
                    .then_some(value.trim())
            })
            .unwrap_or_default();
        if let Some(name) = disposition_param(disposition, "name") {
            parts.push(MultipartPart {
                name,
                data: part[header_end + separator_len..].to_vec(),
            });
        }
        cursor = next;
        if cursor >= body.len() {
            break;
        }
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = include_str!("../testdata/sunpanel/v13.sun-panel.json");

    fn find_note<'a>(
        result: &'a SunPanelImportResult,
        kind: &str,
        name: &str,
    ) -> Option<&'a SunPanelNote> {
        result
            .notes
            .iter()
            .find(|note| note.kind == kind && (name.is_empty() || note.name == name))
    }

    fn find_link<'a>(result: &'a SunPanelImportResult, name: &str) -> &'a PanelLink {
        result
            .links
            .iter()
            .find(|link| link.name == name)
            .unwrap_or_else(|| panic!("没有找到链接 {name}"))
    }

    fn multipart_body(fields: &[(&str, &str)], boundary: &str) -> Vec<u8> {
        let mut body = Vec::new();
        for (name, value) in fields {
            body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
            body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            );
            body.extend_from_slice(value.as_bytes());
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
        body
    }

    #[test]
    fn v13_real_export_matches_go_semantics() {
        let result = convert_sun_panel(FIXTURE.as_bytes(), "").unwrap();
        assert_eq!(result.format, "v1");
        assert_eq!(result.app_version, "1.3.0");
        assert_eq!(result.total, 7);
        assert_eq!(result.links.len(), 6);
        assert_eq!(result.groups, 2);
        assert_eq!(result.links[0].group, "APP");
        assert_eq!(result.links.last().unwrap().group, "媒体 <b>");
        let nas = find_link(&result, "群晖 NAS");
        assert_eq!(nas.url, "https://nas.example.com:5001");
        assert_eq!(nas.lan_url, "http://192.168.1.10:5000");
        assert_eq!(nas.description, "家里的存储");
        assert!(nas.same_tab);
        assert_eq!(nas.icon, "NAS");
        assert_eq!(nas.color, "");
        assert_eq!(nas.size, "");
        let portainer = find_link(&result, "Portainer");
        assert_eq!(portainer.icon, "builtin:docker");
        assert_eq!(portainer.color, "#0db7ed");
        assert!(!portainer.same_tab);
        assert_eq!(find_link(&result, "Jellyfin 内置").icon, "builtin:jellyfin");
        let jellyfin = find_link(&result, "Jellyfin");
        assert_eq!(jellyfin.icon, "");
        assert!(find_note(&result, NOTE_ICON_MISSING, "Jellyfin").is_some());
        assert!(!jellyfin.same_tab);
        assert!(find_note(&result, NOTE_IFRAME, "Jellyfin").is_some());
        assert_eq!(jellyfin.description, "影音 \"播放\" <script>");
        assert_eq!(
            find_link(&result, "GitHub").icon,
            "https://github.githubassets.com/favicons/favicon.png"
        );
        assert!(find_note(&result, NOTE_BAD_URL, "坏链接").is_some());
        assert!(result.links.iter().all(|link| link.name != "坏链接"));
        assert_eq!(result.icons.builtin, 2);
        assert_eq!(result.icons.text, 1);
        assert_eq!(result.icons.remote, 1);
        assert_eq!(result.icons.fallback, 2);
    }

    #[test]
    fn v13_base_url_builds_remote_icon() {
        let result =
            convert_sun_panel(FIXTURE.as_bytes(), " http://192.168.1.10:3002/sun/ ").unwrap();
        assert_eq!(
            find_link(&result, "Jellyfin").icon,
            "http://192.168.1.10:3002/sun/uploads/2026/11/17/97f07ff6d859726ede95996ea5c8fa98.png"
        );
        assert!(find_note(&result, NOTE_ICON_MISSING, "").is_none());
    }

    #[test]
    fn rejects_invalid_inputs() {
        assert!(convert_sun_panel(b"PK\x03\x04broken", "").is_err());
        assert!(convert_sun_panel(b"{}", "").is_err());
        assert!(convert_sun_panel(FIXTURE.as_bytes(), "ftp://example.com").is_err());
        assert!(convert_sun_panel(FIXTURE.as_bytes(), "http://user@example.com").is_err());
    }

    #[test]
    fn helper_semantics_match_reference() {
        assert!(host_only("nas.lan:5000/x"));
        assert!(!host_only("javascript:alert(1)"));
        assert!(valid_panel_host("[2001:db8::1]:9443"));
        assert!(!valid_panel_host(".nas.example.com"));
        assert_eq!(sun_panel_color("#2a2a2a6b"), "");
        assert_eq!(sun_panel_color("#fff"), "#ffffff");
        assert_eq!(sun_panel_color("rgba(255,136,0,0.5)"), "#ff8800");
        assert_eq!(text_icon(" <b>🎬</b> "), "b🎬/b");
        assert_eq!(
            match_builtin_icon("simple-icons:jellyfin").as_deref(),
            Some("jellyfin")
        );
        assert_eq!(
            match_builtin_icon("mdi:router-wireless-outline").as_deref(),
            Some("router")
        );
        assert_eq!(validate_panel_template("https://{host}:{port}/x"), Ok(()));
        assert!(validate_panel_template("https://{path}/x").is_err());
    }

    #[test]
    fn v2_json_maps_cards_and_alts() {
        let data = r##"{"name":"Sun-Panel-Config","version":"2.0.2","appVersion":"2.0.2","icons":[{"title":"APP","sort":0,"items":[{"title":"Portainer","sort":1,"description":"容器","background":"#0db7ed","cardSize":4,"cardData":{"icon":{"type":3,"text":"mdi:docker","src":""},"openMethod":2,"url":"portainer.example.com","customUrls":[{"name":"IPv6","url":"https://[2001:db8::5]:9443"}]}}]}]}"##;
        let result = convert_sun_panel(data.as_bytes(), "").unwrap();
        assert_eq!(result.format, "v2");
        assert_eq!(result.app_version, "2.0.2");
        assert_eq!(result.total, 1);
        assert_eq!(result.groups, 1);
        let link = find_link(&result, "Portainer");
        assert_eq!(link.url, "http://portainer.example.com");
        assert_eq!(link.icon, "builtin:docker");
        assert_eq!(link.color, "#0db7ed");
        assert_eq!(link.size, "big");
        assert!(!link.same_tab);
        assert_eq!(link.alts.len(), 1);
        assert_eq!(link.alts[0]["name"], "IPv6");
        assert_eq!(link.alts[0]["url"], "https://[2001:db8::5]:9443");
    }

    #[test]
    fn route_wires_multipart_upload() {
        let body = multipart_body(
            &[
                ("baseUrl", "http://192.168.1.10:3002/sun/"),
                ("file", FIXTURE),
            ],
            "gately-boundary",
        );
        let mut request = Request::new("POST", "/api/webservice/panels/sunpanel");
        request.headers.push((
            "content-type".to_owned(),
            "multipart/form-data; boundary=gately-boundary".to_owned(),
        ));
        request.body = body;
        let response = handle_panel_sunpanel(&request);
        assert_eq!(response.status, 200);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(value["format"], "v1");
        assert_eq!(value["links"].as_array().unwrap().len(), 6);
        assert!(response
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type")));
    }

    #[test]
    fn route_rejects_missing_file() {
        let body = multipart_body(&[("baseUrl", "http://example.com")], "missing-file");
        let mut request = Request::new("POST", "/api/webservice/panels/sunpanel");
        request.headers.push((
            "content-type".to_owned(),
            "multipart/form-data; boundary=missing-file".to_owned(),
        ));
        request.body = body;
        let response = handle_panel_sunpanel(&request);
        assert_eq!(response.status, 400);
        let value: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(value["error"], "请上传 Sun-Panel 导出的文件");
    }
}
