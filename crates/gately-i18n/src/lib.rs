use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock, RwLock};

const SOURCE_LANG: &str = "zh-CN";

pub const ALL_LANGS: &[Lang] = &[
    Lang::ZhCN,
    Lang::En,
    Lang::ZhTW,
    Lang::Ja,
    Lang::Ko,
    Lang::Es,
    Lang::Fr,
    Lang::De,
    Lang::Ru,
    Lang::PtBR,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    ZhCN,
    En,
    ZhTW,
    Ja,
    Ko,
    Es,
    Fr,
    De,
    Ru,
    PtBR,
}

impl Lang {
    /// 把任意语言标识规整为受支持的语言，行为对齐 Go 版 `Normalize`。
    pub fn parse(value: &str) -> Option<Self> {
        Self::normalize(value)
    }

    pub fn normalize(value: &str) -> Option<Self> {
        let mut tag = value.trim().to_ascii_lowercase();
        if let Some(i) = tag.find(['.', '@']) {
            tag.truncate(i);
        }
        tag = tag.replace('_', "-");
        if tag.is_empty() || tag == "c" || tag == "posix" {
            return None;
        }
        if tag.starts_with("zh-tw")
            || tag.starts_with("zh-hk")
            || tag.starts_with("zh-mo")
            || tag.starts_with("zh-hant")
        {
            return Some(Self::ZhTW);
        }
        if tag == "zh" || tag.starts_with("zh-") {
            return Some(Self::ZhCN);
        }
        if tag.starts_with("pt") {
            return Some(Self::PtBR);
        }
        let base = tag.split_once('-').map_or(tag.as_str(), |(base, _)| base);
        match base {
            "zh-cn" => Some(Self::ZhCN),
            "en" => Some(Self::En),
            "zh-tw" => Some(Self::ZhTW),
            "ja" => Some(Self::Ja),
            "ko" => Some(Self::Ko),
            "es" => Some(Self::Es),
            "fr" => Some(Self::Fr),
            "de" => Some(Self::De),
            "ru" => Some(Self::Ru),
            "pt-br" => Some(Self::PtBR),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZhCN => SOURCE_LANG,
            Self::En => "en",
            Self::ZhTW => "zh-TW",
            Self::Ja => "ja",
            Self::Ko => "ko",
            Self::Es => "es",
            Self::Fr => "fr",
            Self::De => "de",
            Self::Ru => "ru",
            Self::PtBR => "pt-BR",
        }
    }
}

/// 解析 Accept-Language，返回第一个受支持的语言。
pub fn from_accept_language(header: &str) -> Option<Lang> {
    header
        .split(',')
        .filter_map(|part| Lang::normalize(part.split(';').next().unwrap_or("").trim()))
        .next()
}

/// 按 GATELY_LANG、LC_ALL、LC_MESSAGES、LANG 的顺序读取系统语言。
pub fn from_env() -> Lang {
    env_lang().unwrap_or_else(fallback_lang)
}

fn env_lang() -> Option<Lang> {
    ["GATELY_LANG", "LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .filter_map(|key| std::env::var(key).ok())
        .find_map(|value| Lang::normalize(&value))
}

pub fn fallback_lang() -> Lang {
    Lang::En
}

static SERVER_LANG: RwLock<Option<Lang>> = RwLock::new(None);
static UI_LANG: RwLock<Option<Lang>> = RwLock::new(None);

pub fn set_server_lang(value: &str) {
    let lang = Lang::normalize(value);
    let mut guard = SERVER_LANG.write().unwrap_or_else(|e| e.into_inner());
    *guard = lang;
}

pub fn set_ui_lang(value: &str) {
    let lang = Lang::normalize(value);
    let mut guard = UI_LANG.write().unwrap_or_else(|e| e.into_inner());
    *guard = lang;
}

/// 服务端语言：设置值优先，其次是环境变量，再次是最近一次界面语言。
pub fn server_lang() -> Lang {
    if let Some(lang) = *SERVER_LANG.read().unwrap_or_else(|e| e.into_inner()) {
        return lang;
    }
    if let Some(lang) = env_lang() {
        return lang;
    }
    if let Some(lang) = *UI_LANG.read().unwrap_or_else(|e| e.into_inner()) {
        return lang;
    }
    fallback_lang()
}

pub fn request_lang(accept_language: &str) -> Lang {
    from_accept_language(accept_language).unwrap_or_else(server_lang)
}

static LOCALES: &[(Lang, &str)] = &[
    (Lang::En, include_str!("../../../contracts/locales/en.json")),
    (
        Lang::ZhTW,
        include_str!("../../../contracts/locales/zh-TW.json"),
    ),
    (Lang::Ja, include_str!("../../../contracts/locales/ja.json")),
    (Lang::Ko, include_str!("../../../contracts/locales/ko.json")),
    (Lang::Es, include_str!("../../../contracts/locales/es.json")),
    (Lang::Fr, include_str!("../../../contracts/locales/fr.json")),
    (Lang::De, include_str!("../../../contracts/locales/de.json")),
    (Lang::Ru, include_str!("../../../contracts/locales/ru.json")),
    (
        Lang::PtBR,
        include_str!("../../../contracts/locales/pt-BR.json"),
    ),
];

static ZH_CN_CATALOG: OnceLock<Catalog> = OnceLock::new();
static EN_CATALOG: OnceLock<Catalog> = OnceLock::new();
static ZH_TW_CATALOG: OnceLock<Catalog> = OnceLock::new();
static JA_CATALOG: OnceLock<Catalog> = OnceLock::new();
static KO_CATALOG: OnceLock<Catalog> = OnceLock::new();
static ES_CATALOG: OnceLock<Catalog> = OnceLock::new();
static FR_CATALOG: OnceLock<Catalog> = OnceLock::new();
static DE_CATALOG: OnceLock<Catalog> = OnceLock::new();
static RU_CATALOG: OnceLock<Catalog> = OnceLock::new();
static PT_BR_CATALOG: OnceLock<Catalog> = OnceLock::new();

fn catalog(lang: Lang) -> &'static Catalog {
    let (once, source) = match lang {
        Lang::ZhCN => return ZH_CN_CATALOG.get_or_init(Catalog::empty),
        Lang::En => (&EN_CATALOG, LOCALES[0].1),
        Lang::ZhTW => (&ZH_TW_CATALOG, LOCALES[1].1),
        Lang::Ja => (&JA_CATALOG, LOCALES[2].1),
        Lang::Ko => (&KO_CATALOG, LOCALES[3].1),
        Lang::Es => (&ES_CATALOG, LOCALES[4].1),
        Lang::Fr => (&FR_CATALOG, LOCALES[5].1),
        Lang::De => (&DE_CATALOG, LOCALES[6].1),
        Lang::Ru => (&RU_CATALOG, LOCALES[7].1),
        Lang::PtBR => (&PT_BR_CATALOG, LOCALES[8].1),
    };
    once.get_or_init(|| {
        let entries = parse_locale(source).unwrap_or_default();
        Catalog::build(&entries)
    })
}

/// 把中文原文翻译到目标语言；未知文案与源语言原样返回。
pub fn tr(lang: Lang, source: &str) -> String {
    if lang == Lang::ZhCN || source.is_empty() || !has_han(source) {
        return source.to_string();
    }
    translate(catalog(lang), source, 0)
}

/// 只按整句或源码格式串精确匹配，避免用户填写的名称被句中片段替换。
pub fn tr_exact(lang: Lang, source: &str) -> String {
    translate_exact(catalog(lang), source)
}

/// 逐行翻译，换行符原样保留。
pub fn tr_lines(lang: Lang, source: &str) -> String {
    if lang == Lang::ZhCN || !has_han(source) {
        return source.to_string();
    }
    let cat = catalog(lang);
    let mut out = String::with_capacity(source.len());
    for line in source.split_inclusive('\n') {
        let body = line.trim_end_matches(['\r', '\n']);
        out.push_str(&translate(cat, body, 0));
        out.push_str(&line[body.len()..]);
    }
    out
}

/// 翻译日志回显行方括号中的来源标签。
pub fn tr_log_source(lang: Lang, source: &str) -> String {
    if lang == Lang::ZhCN || !has_han(source) {
        return source.to_string();
    }
    let wrapped = format!("[{source}] ");
    let out = tr(lang, &wrapped);
    if out.starts_with('[') && out.ends_with("] ") {
        out[1..out.len() - 2].to_string()
    } else {
        source.to_string()
    }
}

/// 已知格式串与参数字节长度时，直接按译文模板翻译，避免从渲染后的文本反推格式串。
pub fn tr_format(lang: Lang, format: &str, msg: &str, arg_lens: &[usize]) -> String {
    tr_format_in(catalog(lang), format, msg, arg_lens, false)
}

/// 与 `tr_format` 相同，但无法按格式串翻译时逐行回退。
pub fn tr_format_lines(lang: Lang, format: &str, msg: &str, arg_lens: &[usize]) -> String {
    tr_format_in(catalog(lang), format, msg, arg_lens, true)
}

/// 最小 JSON 值表示，供输出边界递归翻译使用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn parse(input: &str) -> Option<Self> {
        let bytes = input.as_bytes();
        let mut i = 0;
        skip_ws(bytes, &mut i);
        let value = parse_json_value(input, &mut i)?;
        skip_ws(bytes, &mut i);
        (i == bytes.len()).then_some(value)
    }

    pub fn get(&self, key: &str) -> Option<&Self> {
        match self {
            Self::Object(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        write_json_value(self, &mut out);
        out
    }
}

/// 递归翻译 JSON 值中的全部字符串，用于完全由程序生成的数据。
pub fn tr_deep(lang: Lang, value: JsonValue) -> JsonValue {
    tr_deep_in(catalog(lang), value)
}

/// 递归翻译说明字段与 `keys` 指定的字段；用户填写的名称、备注、命令等保持原样。
pub fn tr_fields(lang: Lang, value: JsonValue, keys: &[&str]) -> JsonValue {
    let extra: HashSet<&str> = keys.iter().copied().collect();
    tr_fields_in(catalog(lang), value, &extra)
}

/// 完全由程序生成、需要翻译全部字符串的接口。
pub fn full_translate_path(path: &str) -> bool {
    path == "/api/status"
        || path == "/api/logs"
        || path == "/api/openapi.json"
        || path.ends_with("/logs")
        || path.ends_with("/logs/sources")
        || path.starts_with("/api/events")
        || path.starts_with("/api/nettools/tasks")
        || path.starts_with("/api/docker/tasks")
        || path == "/api/guard/presets"
        || path == "/api/notify/event-types"
        || path.starts_with("/api/tokens/scopes")
        || path.ends_with("/providers")
}

/// 内容来自用户文件或外部程序、不能整体翻译的接口。
pub fn skip_translate_path(path: &str) -> bool {
    if path.ends_with("/logs/export") {
        return true;
    }
    [
        "/files",
        "/content",
        "/download",
        "/backup",
        "/terminal",
        "/sftp",
        "/stats/",
        "/containers/",
    ]
    .iter()
    .any(|part| path.contains(part) && !path.ends_with("/logs"))
}

/// 判断是否缓存响应并在结束时翻译，规则与 Go 版 `transWriter.decide` 一致。
pub fn should_capture(
    status: u16,
    content_type: &str,
    path: &str,
    is_get: bool,
    skip: bool,
) -> bool {
    let is_json = content_type.contains("json");
    let is_text = content_type.starts_with("text/plain");
    if status >= 400 && (is_json || is_text) {
        return true;
    }
    status == 200 && is_json && is_get && !skip && !skip_translate_path(path)
}

/// 翻译缓存的响应体；返回 `None` 表示不需要改写或 JSON 无效。
pub fn translate_response_body(
    lang: Lang,
    path: &str,
    content_type: &str,
    status: u16,
    body: &str,
    is_get: bool,
    skip: bool,
) -> Option<String> {
    if lang == Lang::ZhCN
        || !path.starts_with("/api/")
        || !should_capture(status, content_type, path, is_get, skip)
    {
        return None;
    }
    if content_type.contains("json") {
        if !may_have_han_json(body) {
            return None;
        }
        let deep = status >= 400 || full_translate_path(path);
        rewrite_json(lang, body, deep)
    } else if has_han(body) {
        Some(format!("{}\n", tr(lang, body.trim_end_matches('\n'))))
    } else {
        None
    }
}

/// 逐字节改写 JSON 中的字符串值；未改动部分（字段顺序、数字写法、空白）保持原样。
pub fn rewrite_json(lang: Lang, source: &str, deep: bool) -> Option<String> {
    rewrite_json_in(catalog(lang), source, deep)
}

fn tr_format_in(
    cat: &Catalog,
    format: &str,
    msg: &str,
    arg_lens: &[usize],
    line_fallback: bool,
) -> String {
    if msg.is_empty() || !has_han(msg) {
        return msg.to_string();
    }
    if let Some(value) = cat.exact.get(msg) {
        return value.clone();
    }
    let Some(&index) = cat.by_key.get(format) else {
        return if line_fallback {
            tr_lines_in(cat, msg)
        } else {
            translate(cat, msg, 0)
        };
    };
    if arg_lens.is_empty() {
        return if line_fallback {
            tr_lines_in(cat, msg)
        } else {
            translate(cat, msg, 0)
        };
    }
    let template = &cat.templates[index];
    let Some(mut args) = cut(template, msg, arg_lens) else {
        return if line_fallback {
            tr_lines_in(cat, msg)
        } else {
            translate(cat, msg, 0)
        };
    };
    for arg in &mut args {
        if has_han(arg) {
            *arg = translate(cat, arg, 1);
        }
    }
    fill(template, &args)
}

fn tr_lines_in(cat: &Catalog, source: &str) -> String {
    if !has_han(source) {
        return source.to_string();
    }
    let mut out = String::with_capacity(source.len());
    for line in source.split_inclusive('\n') {
        let body = line.trim_end_matches(['\r', '\n']);
        out.push_str(&translate(cat, body, 0));
        out.push_str(&line[body.len()..]);
    }
    out
}

const MESSAGE_KEYS: &[&str] = &[
    "error",
    "errors",
    "lastError",
    "ipError",
    "errorDetail",
    "detail",
    "details",
    "message",
    "reason",
    "warnings",
    "mappingNote",
    "hint",
    "title",
    "label",
    "issues",
];

const STRING_MESSAGE_KEYS: &[&str] = &["mapping", "unsupported", "firewall"];

fn tr_deep_in(cat: &Catalog, value: JsonValue) -> JsonValue {
    match value {
        JsonValue::String(source) => JsonValue::String(translate(cat, &source, 0)),
        JsonValue::Array(values) => {
            JsonValue::Array(values.into_iter().map(|v| tr_deep_in(cat, v)).collect())
        }
        JsonValue::Object(entries) => JsonValue::Object(
            entries
                .into_iter()
                .map(|(key, value)| (key, tr_deep_in(cat, value)))
                .collect(),
        ),
        other => other,
    }
}

fn tr_fields_in(cat: &Catalog, value: JsonValue, extra: &HashSet<&str>) -> JsonValue {
    match value {
        JsonValue::Array(values) => JsonValue::Array(
            values
                .into_iter()
                .map(|v| tr_fields_in(cat, v, extra))
                .collect(),
        ),
        JsonValue::Object(entries) => JsonValue::Object(
            entries
                .into_iter()
                .map(|(key, value)| {
                    if MESSAGE_KEYS.contains(&key.as_str()) || extra.contains(key.as_str()) {
                        (key, tr_deep_in(cat, value))
                    } else if STRING_MESSAGE_KEYS.contains(&key.as_str()) {
                        match value {
                            JsonValue::String(source) => {
                                (key, JsonValue::String(translate(cat, &source, 0)))
                            }
                            other => (key, tr_fields_in(cat, other, extra)),
                        }
                    } else {
                        (key, tr_fields_in(cat, value, extra))
                    }
                })
                .collect(),
        ),
        other => other,
    }
}

fn translate_exact(cat: &Catalog, source: &str) -> String {
    if source.is_empty() || !has_han(source) {
        return source.to_string();
    }
    cat.exact
        .get(source)
        .cloned()
        .unwrap_or_else(|| source.to_string())
}

fn has_han(value: &str) -> bool {
    value
        .chars()
        .any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c))
}

const CACHE_ENTRIES: usize = 4096;
const CACHE_BYTES: usize = 1 << 20;
const CACHE_MAX_ENTRY: usize = 16 << 10;

#[derive(Default)]
struct GenCache {
    cur: HashMap<String, String>,
    old: HashMap<String, String>,
    cur_bytes: usize,
}

impl GenCache {
    fn get(&self, key: &str) -> Option<String> {
        self.cur.get(key).or_else(|| self.old.get(key)).cloned()
    }

    fn put(&mut self, key: &str, value: &str) {
        if key.len() + value.len() > CACHE_MAX_ENTRY {
            return;
        }
        if self.cur.len() >= CACHE_ENTRIES || self.cur_bytes >= CACHE_BYTES {
            self.old = std::mem::take(&mut self.cur);
            self.cur_bytes = 0;
        }
        if !self.cur.contains_key(key) {
            self.cur_bytes += key.len() + value.len();
        }
        self.cur.insert(key.to_string(), value.to_string());
    }
}

struct Catalog {
    exact: HashMap<String, String>,
    templates: Vec<Template>,
    by_key: HashMap<String, usize>,
    segs: Vec<String>,
    tmpl_idx: HashMap<char, Vec<u32>>,
    tmpl_any: Vec<u32>,
    seg_idx: HashMap<char, Vec<u32>>,
    cache: Mutex<GenCache>,
}

impl Catalog {
    fn empty() -> Self {
        Self {
            exact: HashMap::new(),
            templates: Vec::new(),
            by_key: HashMap::new(),
            segs: Vec::new(),
            tmpl_idx: HashMap::new(),
            tmpl_any: Vec::new(),
            seg_idx: HashMap::new(),
            cache: Mutex::new(GenCache::default()),
        }
    }

    fn build(entries: &HashMap<String, String>) -> Self {
        let mut exact = HashMap::new();
        let mut templates = Vec::new();
        let mut by_key = HashMap::new();
        for (key, value) in entries {
            if value.is_empty() {
                continue;
            }
            exact.insert(key.clone(), value.clone());
            let verbs: Vec<Token> = verb_tokens(key)
                .into_iter()
                .filter(|token| token.kind == TokenKind::Verb)
                .collect();
            if verbs.is_empty() {
                continue;
            }
            let template = build_template(key, value, &verbs);
            by_key.insert(key.clone(), templates.len());
            templates.push(template);
        }

        let mut segs: Vec<String> = exact
            .keys()
            .filter(|key| segment_ok(key) && verb_tokens(key).is_empty())
            .cloned()
            .collect();
        segs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        templates.sort_by(|a, b| b.nlit.cmp(&a.nlit).then_with(|| a.key.cmp(&b.key)));

        let mut cat = Self {
            exact,
            templates,
            by_key,
            segs,
            tmpl_idx: HashMap::new(),
            tmpl_any: Vec::new(),
            seg_idx: HashMap::new(),
            cache: Mutex::new(GenCache::default()),
        };
        cat.build_index();
        cat
    }

    fn build_index(&mut self) {
        let mut freq: HashMap<char, usize> = HashMap::new();
        let mut count = |text: &str| {
            let mut seen = HashSet::new();
            for ch in text.chars() {
                if seen.insert(ch) {
                    *freq.entry(ch).or_default() += 1;
                }
            }
        };
        for template in &self.templates {
            count(&template.must);
        }
        for seg in &self.segs {
            count(seg);
        }
        for (i, template) in self.templates.iter().enumerate() {
            if template.must.is_empty() {
                self.tmpl_any.push(i as u32);
            } else {
                let ch = rarest_char(&template.must, &freq);
                self.tmpl_idx.entry(ch).or_default().push(i as u32);
            }
        }
        for (i, seg) in self.segs.iter().enumerate() {
            let ch = rarest_char(seg, &freq);
            self.seg_idx.entry(ch).or_default().push(i as u32);
        }
    }
}

fn rarest_char(text: &str, freq: &HashMap<char, usize>) -> char {
    let mut best = None;
    let mut best_freq = 0;
    for ch in text.chars() {
        let n = freq.get(&ch).copied().unwrap_or(0);
        if best.is_none() || n < best_freq {
            best = Some(ch);
            best_freq = n;
        }
    }
    best.unwrap_or('\0')
}

fn candidates(
    idx: &HashMap<char, Vec<u32>>,
    always: &[u32],
    source: &str,
    from: usize,
) -> Vec<usize> {
    let mut out: Vec<usize> = always
        .iter()
        .copied()
        .filter(|&i| i as usize >= from)
        .map(|i| i as usize)
        .collect();
    let mut seen = HashSet::new();
    for ch in source.chars() {
        if !seen.insert(ch) {
            continue;
        }
        if let Some(list) = idx.get(&ch) {
            out.extend(
                list.iter()
                    .copied()
                    .filter(|&i| i as usize >= from)
                    .map(|i| i as usize),
            );
        }
    }
    out.sort_unstable();
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    LiteralPercent,
    Verb,
}

#[derive(Debug, Clone, Copy)]
struct Token {
    start: usize,
    end: usize,
    kind: TokenKind,
}

fn byte_at(bytes: &[u8], i: usize) -> Option<u8> {
    bytes.get(i).copied()
}

/// 与 Go 版 `verbRe` 一致：`%%|%(\[\d+\])?[-+# 0]*\d*(\.\d+)?[a-zA-Z]`。
fn verb_tokens(value: &str) -> Vec<Token> {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        if byte_at(bytes, i + 1) == Some(b'%') {
            out.push(Token {
                start: i,
                end: i + 2,
                kind: TokenKind::LiteralPercent,
            });
            i += 2;
            continue;
        }
        let mut p = i + 1;
        if byte_at(bytes, p) == Some(b'[') {
            p += 1;
            while byte_at(bytes, p).is_some_and(|b| b.is_ascii_digit()) {
                p += 1;
            }
            if byte_at(bytes, p) == Some(b']') {
                p += 1;
            } else {
                i += 1;
                continue;
            }
        }
        while byte_at(bytes, p).is_some_and(|b| matches!(b, b'-' | b'+' | b'#' | b' ' | b'0')) {
            p += 1;
        }
        while byte_at(bytes, p).is_some_and(|b| b.is_ascii_digit()) {
            p += 1;
        }
        if byte_at(bytes, p) == Some(b'.') {
            p += 1;
            let digits = p;
            while byte_at(bytes, p).is_some_and(|b| b.is_ascii_digit()) {
                p += 1;
            }
            if p == digits {
                i += 1;
                continue;
            }
        }
        if byte_at(bytes, p).is_some_and(|b| b.is_ascii_alphabetic()) {
            out.push(Token {
                start: i,
                end: p + 1,
                kind: TokenKind::Verb,
            });
            i = p + 1;
        } else {
            i += 1;
        }
    }
    out
}

fn replace_percent_escapes(value: &str) -> String {
    value.replace("%%", "%")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CapKind {
    Digit,
    AnyLazy,
    AnyGreedy,
}

#[derive(Debug, Clone)]
struct FillPart {
    lit: String,
    arg: isize,
}

struct Template {
    key: String,
    lits: Vec<String>,
    caps: Vec<CapKind>,
    nlit: usize,
    must: String,
    lead: bool,
    parts: Vec<FillPart>,
}

fn build_template(key: &str, value: &str, verbs: &[Token]) -> Template {
    let mut lits = Vec::with_capacity(verbs.len() + 1);
    let mut caps = Vec::with_capacity(verbs.len());
    let mut nlit = 0;
    let mut must = String::new();
    let mut prev = 0;
    for token in verbs {
        let lit = replace_percent_escapes(&key[prev..token.start]);
        nlit += lit.chars().count();
        if lit.len() > must.len() {
            must = lit.clone();
        }
        lits.push(lit);
        let verb = key.as_bytes()[token.end - 1];
        caps.push(if verb == b'd' {
            CapKind::Digit
        } else if token.end == key.len() {
            CapKind::AnyGreedy
        } else {
            CapKind::AnyLazy
        });
        prev = token.end;
    }
    let tail = replace_percent_escapes(&key[prev..]);
    nlit += tail.chars().count();
    if tail.len() > must.len() {
        must = tail.clone();
    }
    lits.push(tail);
    Template {
        key: key.to_string(),
        parts: parse_fill(value),
        lits,
        caps,
        nlit,
        must,
        lead: verbs[0].start == 0,
    }
}

fn parse_fill(out: &str) -> Vec<FillPart> {
    let mut parts = Vec::new();
    let mut next: isize = 0;
    let mut prev = 0;
    for token in verb_tokens(out) {
        let mut lit = out[prev..token.start].to_string();
        prev = token.end;
        let spec = &out[token.start..token.end];
        if token.kind == TokenKind::LiteralPercent {
            lit.push('%');
            parts.push(FillPart { lit, arg: -1 });
            continue;
        }
        let idx = if let Some(rest) = spec.strip_prefix("%[") {
            match rest
                .split_once(']')
                .and_then(|(n, _)| n.parse::<isize>().ok())
            {
                Some(n) => n - 1,
                None => next,
            }
        } else {
            let idx = next;
            next += 1;
            idx
        };
        parts.push(FillPart { lit, arg: idx });
    }
    parts.push(FillPart {
        lit: out[prev..].to_string(),
        arg: -1,
    });
    parts
}

fn fill(template: &Template, args: &[String]) -> String {
    let mut size = 0;
    for part in &template.parts {
        size += part.lit.len();
        if part.arg >= 0 {
            if let Some(arg) = args.get(part.arg as usize) {
                size += arg.len();
            }
        }
    }
    let mut out = String::with_capacity(size);
    for part in &template.parts {
        out.push_str(&part.lit);
        if part.arg >= 0 {
            if let Some(arg) = args.get(part.arg as usize) {
                out.push_str(arg);
            }
        }
    }
    out
}

fn cut(template: &Template, msg: &str, arg_lens: &[usize]) -> Option<Vec<String>> {
    if arg_lens.len() + 1 != template.lits.len() {
        return None;
    }
    let mut rest = msg;
    let mut args = Vec::with_capacity(arg_lens.len());
    for (i, &len) in arg_lens.iter().enumerate() {
        let lit = &template.lits[i];
        if rest.len() < lit.len() + len || !rest.starts_with(lit) {
            return None;
        }
        args.push(rest[lit.len()..lit.len() + len].to_string());
        rest = &rest[lit.len() + len..];
    }
    if rest != template.lits[arg_lens.len()] {
        return None;
    }
    Some(args)
}

fn segment_ok(key: &str) -> bool {
    if key.chars().count() >= 4 {
        return true;
    }
    let trimmed = key.trim_end_matches(' ');
    trimmed.ends_with(':') || trimmed.ends_with('：')
}

struct Match {
    start: usize,
    end: usize,
    caps: Vec<(usize, usize)>,
}

fn char_ends_after(source: &str, pos: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut p = pos;
    while p < source.len() {
        let ch = source[p..].chars().next().unwrap();
        p += ch.len_utf8();
        out.push(p);
    }
    out
}

fn capture_ends(source: &str, kind: CapKind, pos: usize) -> Vec<usize> {
    match kind {
        CapKind::Digit => {
            let bytes = source.as_bytes();
            let mut p = pos;
            if byte_at(bytes, p) == Some(b'-') {
                p += 1;
            }
            let first_digit = p;
            while byte_at(bytes, p).is_some_and(|b| b.is_ascii_digit()) {
                p += 1;
            }
            if p == first_digit {
                return Vec::new();
            }
            (first_digit + 1..=p).rev().collect()
        }
        CapKind::AnyGreedy => {
            let mut ends = char_ends_after(source, pos);
            ends.reverse();
            ends
        }
        CapKind::AnyLazy => char_ends_after(source, pos),
    }
}

fn match_from(
    template: &Template,
    source: &str,
    lit_index: usize,
    pos: usize,
    caps: &mut Vec<(usize, usize)>,
) -> Option<usize> {
    let lit = &template.lits[lit_index];
    if !source.get(pos..).is_some_and(|rest| rest.starts_with(lit)) {
        return None;
    }
    let pos = pos + lit.len();
    if lit_index == template.caps.len() {
        return Some(pos);
    }
    for end in capture_ends(source, template.caps[lit_index], pos) {
        caps.push((pos, end));
        if let Some(found) = match_from(template, source, lit_index + 1, end, caps) {
            return Some(found);
        }
        caps.pop();
    }
    None
}

fn match_at(template: &Template, source: &str, start: usize) -> Option<Match> {
    let mut caps = Vec::with_capacity(template.caps.len());
    let end = match_from(template, source, 0, start, &mut caps)?;
    Some(Match { start, end, caps })
}

fn find_full(template: &Template, source: &str) -> Option<Match> {
    let found = match_at(template, source, 0)?;
    (found.end == source.len()).then_some(found)
}

fn find_any(template: &Template, source: &str) -> bool {
    source
        .char_indices()
        .any(|(start, _)| match_at(template, source, start).is_some())
}

fn find_all(template: &Template, source: &str) -> Vec<Match> {
    let mut out = Vec::new();
    let mut scan = 0;
    while scan < source.len() {
        let mut found = None;
        for (offset, _) in source[scan..].char_indices() {
            let start = scan + offset;
            if let Some(found_match) = match_at(template, source, start) {
                found = Some(found_match);
                break;
            }
        }
        match found {
            Some(found_match) => {
                scan = found_match.end;
                out.push(found_match);
            }
            None => break,
        }
    }
    out
}

fn translate(cat: &Catalog, source: &str, depth: usize) -> String {
    if let Some(value) = cat.exact.get(source) {
        return value.clone();
    }
    if depth > 1 {
        return translate_slow(cat, source, depth);
    }
    if let Some(value) = cat
        .cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(source)
    {
        return value;
    }
    let out = translate_slow(cat, source, depth);
    cat.cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .put(source, &out);
    out
}

fn translate_slow(cat: &Catalog, source: &str, depth: usize) -> String {
    if let Some(value) = cat.exact.get(source) {
        return value.clone();
    }
    if depth > 4 {
        return source.to_string();
    }

    let mut cands = candidates(&cat.tmpl_idx, &cat.tmpl_any, source, 0);
    for ci in 0..cands.len() {
        let template = &cat.templates[cands[ci]];
        if !template.must.is_empty() && !source.contains(&template.must) {
            continue;
        }
        let Some(matched) = find_full(template, source) else {
            continue;
        };
        if template.lead && longer_inside(cat, source, &cands[..ci], template.nlit) {
            break;
        }
        let args = capture(cat, source, &matched.caps, depth);
        return fill(template, &args);
    }

    let mut out = source.to_string();
    let mut ci = 0;
    while ci < cands.len() {
        if !has_han(&out) {
            break;
        }
        let template = &cat.templates[cands[ci]];
        if !template.must.is_empty() && !out.contains(&template.must) {
            ci += 1;
            continue;
        }
        let cur = out.clone();
        let matches = find_all(template, &cur);
        if !matches.is_empty() {
            let mut next = String::with_capacity(cur.len());
            let mut last = 0;
            for matched in matches {
                next.push_str(&cur[last..matched.start]);
                let args = capture(cat, &cur, &matched.caps, depth);
                next.push_str(&fill(template, &args));
                last = matched.end;
            }
            next.push_str(&cur[last..]);
            out = next;
        }
        if out != cur {
            let from = cands[ci] + 1;
            cands = candidates(&cat.tmpl_idx, &cat.tmpl_any, &out, from);
            ci = 0;
        } else {
            ci += 1;
        }
    }

    let mut segs = candidates(&cat.seg_idx, &[], &out, 0);
    let mut si = 0;
    while si < segs.len() {
        if !has_han(&out) {
            break;
        }
        let key = &cat.segs[segs[si]];
        if let Some(value) = cat.exact.get(key) {
            if out.contains(key) {
                out = out.replace(key, value);
                let from = segs[si] + 1;
                segs = candidates(&cat.seg_idx, &[], &out, from);
                si = 0;
                continue;
            }
        }
        si += 1;
    }
    out
}

fn longer_inside(cat: &Catalog, source: &str, before: &[usize], nlit: usize) -> bool {
    for &index in before {
        let template = &cat.templates[index];
        if template.nlit <= nlit {
            break;
        }
        if !template.must.is_empty() && !source.contains(&template.must) {
            continue;
        }
        if find_any(template, source) {
            return true;
        }
    }
    false
}

fn capture(cat: &Catalog, source: &str, ranges: &[(usize, usize)], depth: usize) -> Vec<String> {
    ranges
        .iter()
        .map(|&(start, end)| translate(cat, &source[start..end], depth + 1))
        .collect()
}

fn parse_locale(data: &str) -> Option<HashMap<String, String>> {
    let bytes = data.as_bytes();
    let mut i = 0;
    let mut out = HashMap::new();
    skip_ws(bytes, &mut i);
    if byte_at(bytes, i) != Some(b'{') {
        return None;
    }
    i += 1;
    loop {
        skip_ws(bytes, &mut i);
        match byte_at(bytes, i) {
            Some(b'}') => return Some(out),
            Some(b',') => {
                i += 1;
                continue;
            }
            _ => {}
        }
        let key = parse_json_string(data, &mut i)?;
        skip_ws(bytes, &mut i);
        if byte_at(bytes, i) != Some(b':') {
            return None;
        }
        i += 1;
        skip_ws(bytes, &mut i);
        let value = parse_json_string(data, &mut i)?;
        out.insert(key, value);
    }
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while byte_at(bytes, *i).is_some_and(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t')) {
        *i += 1;
    }
}

fn parse_json_string(data: &str, i: &mut usize) -> Option<String> {
    let bytes = data.as_bytes();
    if byte_at(bytes, *i) != Some(b'"') {
        return None;
    }
    *i += 1;
    let mut out = String::new();
    loop {
        let b = byte_at(bytes, *i)?;
        if b < 0x20 {
            return None;
        }
        match b {
            b'"' => {
                *i += 1;
                return Some(out);
            }
            b'\\' => {
                *i += 1;
                match byte_at(bytes, *i)? {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let first = parse_hex4(bytes, i)?;
                        let code = if (0xd800..=0xdbff).contains(&first) {
                            if byte_at(bytes, *i + 1) != Some(b'\\')
                                || byte_at(bytes, *i + 2) != Some(b'u')
                            {
                                return None;
                            }
                            *i += 2;
                            let second = parse_hex4(bytes, i)?;
                            if (0xdc00..=0xdfff).contains(&second) {
                                0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
                            } else {
                                0xfffd
                            }
                        } else if (0xdc00..=0xdfff).contains(&first) {
                            0xfffd
                        } else {
                            first
                        };
                        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                    }
                    _ => return None,
                }
                *i += 1;
            }
            _ => {
                let ch = data[*i..].chars().next()?;
                out.push(ch);
                *i += ch.len_utf8();
            }
        }
    }
}

fn parse_hex4(bytes: &[u8], i: &mut usize) -> Option<u32> {
    let mut value = 0u32;
    for _ in 0..4 {
        let digit = (byte_at(bytes, *i + 1)? as char).to_digit(16)?;
        value = value * 16 + digit;
        *i += 1;
    }
    Some(value)
}

fn scan_number(bytes: &[u8], mut pos: usize) -> Option<usize> {
    if byte_at(bytes, pos) == Some(b'-') {
        pos += 1;
    }
    match byte_at(bytes, pos)? {
        b'0' => pos += 1,
        b'1'..=b'9' => {
            pos += 1;
            while byte_at(bytes, pos).is_some_and(|b| b.is_ascii_digit()) {
                pos += 1;
            }
        }
        _ => return None,
    }
    if byte_at(bytes, pos) == Some(b'.') {
        pos += 1;
        if !byte_at(bytes, pos).is_some_and(|b| b.is_ascii_digit()) {
            return None;
        }
        while byte_at(bytes, pos).is_some_and(|b| b.is_ascii_digit()) {
            pos += 1;
        }
    }
    if byte_at(bytes, pos).is_some_and(|b| matches!(b, b'e' | b'E')) {
        pos += 1;
        if byte_at(bytes, pos).is_some_and(|b| matches!(b, b'+' | b'-')) {
            pos += 1;
        }
        if !byte_at(bytes, pos).is_some_and(|b| b.is_ascii_digit()) {
            return None;
        }
        while byte_at(bytes, pos).is_some_and(|b| b.is_ascii_digit()) {
            pos += 1;
        }
    }
    Some(pos)
}

fn parse_json_value(data: &str, i: &mut usize) -> Option<JsonValue> {
    let bytes = data.as_bytes();
    match byte_at(bytes, *i)? {
        b'n' if data[*i..].starts_with("null") => {
            *i += 4;
            Some(JsonValue::Null)
        }
        b't' if data[*i..].starts_with("true") => {
            *i += 4;
            Some(JsonValue::Bool(true))
        }
        b'f' if data[*i..].starts_with("false") => {
            *i += 5;
            Some(JsonValue::Bool(false))
        }
        b'"' => parse_json_string(data, i).map(JsonValue::String),
        b'[' => {
            *i += 1;
            let mut values = Vec::new();
            skip_ws(bytes, i);
            if byte_at(bytes, *i) == Some(b']') {
                *i += 1;
                return Some(JsonValue::Array(values));
            }
            loop {
                skip_ws(bytes, i);
                values.push(parse_json_value(data, i)?);
                skip_ws(bytes, i);
                match byte_at(bytes, *i)? {
                    b',' => *i += 1,
                    b']' => {
                        *i += 1;
                        return Some(JsonValue::Array(values));
                    }
                    _ => return None,
                }
            }
        }
        b'{' => {
            *i += 1;
            let mut entries = Vec::new();
            skip_ws(bytes, i);
            if byte_at(bytes, *i) == Some(b'}') {
                *i += 1;
                return Some(JsonValue::Object(entries));
            }
            loop {
                skip_ws(bytes, i);
                let key = parse_json_string(data, i)?;
                skip_ws(bytes, i);
                if byte_at(bytes, *i) != Some(b':') {
                    return None;
                }
                *i += 1;
                skip_ws(bytes, i);
                let value = parse_json_value(data, i)?;
                entries.push((key, value));
                skip_ws(bytes, i);
                match byte_at(bytes, *i)? {
                    b',' => *i += 1,
                    b'}' => {
                        *i += 1;
                        return Some(JsonValue::Object(entries));
                    }
                    _ => return None,
                }
            }
        }
        b'-' | b'0'..=b'9' => {
            let start = *i;
            *i = scan_number(bytes, start)?;
            Some(JsonValue::Number(data[start..*i].to_string()))
        }
        _ => None,
    }
}

fn write_json_value(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Number(number) => out.push_str(number),
        JsonValue::String(value) => write_json_string(value, out),
        JsonValue::Array(values) => {
            out.push('[');
            for (i, value) in values.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_value(value, out);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            out.push('{');
            for (i, (key, value)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_string(key, out);
                out.push(':');
                write_json_value(value, out);
            }
            out.push('}');
        }
    }
}

fn write_json_string(value: &str, out: &mut String) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '<' | '>' | '&' => {
                out.push_str("\\u");
                out.push_str(&format!("{:04x}", ch as u32));
            }
            '\u{2028}' | '\u{2029}' => {
                out.push_str("\\u");
                out.push_str(&format!("{:04x}", ch as u32));
            }
            c if (c as u32) < 0x20 => {
                out.push_str("\\u");
                out.push_str(&format!("{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn may_have_han_json(source: &str) -> bool {
    if has_han(source) {
        return true;
    }
    let bytes = source.as_bytes();
    for i in 0..bytes.len().saturating_sub(2) {
        if bytes[i] == b'\\' && bytes[i + 1] == b'u' && (b'4'..=b'9').contains(&bytes[i + 2]) {
            return true;
        }
    }
    false
}

const JSON_MAX_DEPTH: usize = 1000;

fn rewrite_json_in(cat: &Catalog, source: &str, deep: bool) -> Option<String> {
    let mut rewriter = JsonRewriter {
        cat,
        source,
        bytes: source.as_bytes(),
        pos: 0,
        out: None,
        copied: 0,
    };
    if !rewriter.value(deep, false, 0) {
        return None;
    }
    rewriter.space();
    if rewriter.pos != rewriter.bytes.len() {
        return None;
    }
    let mut out = rewriter.out?;
    out.push_str(&source[rewriter.copied..]);
    Some(out)
}

struct JsonRewriter<'a> {
    cat: &'a Catalog,
    source: &'a str,
    bytes: &'a [u8],
    pos: usize,
    out: Option<String>,
    copied: usize,
}

impl JsonRewriter<'_> {
    fn space(&mut self) {
        while self
            .bytes
            .get(self.pos)
            .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            self.pos += 1;
        }
    }

    fn string(&mut self) -> Option<(String, usize)> {
        let start = self.pos;
        let mut end = start;
        let value = parse_json_string(self.source, &mut end)?;
        Some((value, end))
    }

    fn value(&mut self, deep: bool, text: bool, depth: usize) -> bool {
        self.space();
        if self.pos >= self.bytes.len() || depth > JSON_MAX_DEPTH {
            return false;
        }
        match self.bytes[self.pos] {
            b'{' => self.object(deep, depth),
            b'[' => self.array(deep, depth),
            b'"' => {
                let start = self.pos;
                let Some((value, end)) = self.string() else {
                    return false;
                };
                if (deep || text) && has_han(&value) && !self.translate(start, end, &value) {
                    return false;
                }
                self.pos = end;
                true
            }
            b't' => self.literal("true"),
            b'f' => self.literal("false"),
            b'n' => self.literal("null"),
            b'-' | b'0'..=b'9' => match scan_number(self.bytes, self.pos) {
                Some(end) => {
                    self.pos = end;
                    true
                }
                None => false,
            },
            _ => false,
        }
    }

    fn literal(&mut self, word: &str) -> bool {
        if !self.source[self.pos..].starts_with(word) {
            return false;
        }
        self.pos += word.len();
        true
    }

    fn translate(&mut self, start: usize, end: usize, source: &str) -> bool {
        let translated = translate(self.cat, source, 0);
        if translated == source {
            return true;
        }
        let mut encoded = String::new();
        write_json_string(&translated, &mut encoded);
        let out = self
            .out
            .get_or_insert_with(|| String::with_capacity(self.bytes.len() + 64));
        out.push_str(&self.source[self.copied..start]);
        out.push_str(&encoded);
        self.copied = end;
        true
    }

    fn object(&mut self, deep: bool, depth: usize) -> bool {
        self.pos += 1;
        self.space();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            return true;
        }
        loop {
            self.space();
            if self.bytes.get(self.pos) != Some(&b'"') {
                return false;
            }
            let Some((key, end)) = self.string() else {
                return false;
            };
            self.pos = end;
            let child_deep = deep || MESSAGE_KEYS.contains(&key.as_str());
            let child_text = !deep && !child_deep && STRING_MESSAGE_KEYS.contains(&key.as_str());
            self.space();
            if self.bytes.get(self.pos) != Some(&b':') {
                return false;
            }
            self.pos += 1;
            if !self.value(child_deep, child_text, depth + 1) {
                return false;
            }
            self.space();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return true;
                }
                _ => return false,
            }
        }
    }

    fn array(&mut self, deep: bool, depth: usize) -> bool {
        self.pos += 1;
        self.space();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            return true;
        }
        loop {
            if !self.value(deep, false, depth + 1) {
                return false;
            }
            self.space();
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return true;
                }
                _ => return false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_catalog(entries: &[(&str, &str)]) -> Catalog {
        let map: HashMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        Catalog::build(&map)
    }

    #[test]
    fn parses_language_codes() {
        assert_eq!(Lang::parse("pt-BR"), Some(Lang::PtBR));
        assert_eq!(Lang::parse("pt"), Some(Lang::PtBR));
        assert_eq!(Lang::parse("pt-PT"), Some(Lang::PtBR));
        assert_eq!(Lang::parse("zh_TW"), Some(Lang::ZhTW));
        assert_eq!(Lang::parse("zh-Hant-TW"), Some(Lang::ZhTW));
        assert_eq!(Lang::parse("zh-HK"), Some(Lang::ZhTW));
        assert_eq!(Lang::parse("zh_CN.UTF-8"), Some(Lang::ZhCN));
        assert_eq!(Lang::parse("ja_JP.UTF-8"), Some(Lang::Ja));
        assert_eq!(Lang::parse("C"), None);
        assert_eq!(Lang::parse("unknown"), None);
    }

    #[test]
    fn parses_accept_language() {
        assert_eq!(
            from_accept_language("fr-CH, fr;q=0.9, en;q=0.8"),
            Some(Lang::Fr)
        );
        assert_eq!(from_accept_language("de-DE"), Some(Lang::De));
        assert_eq!(from_accept_language("xx, yy"), None);
    }

    #[test]
    fn locale_contracts_are_complete() {
        assert_eq!(LOCALES.len(), 9);
        let mut seen = HashSet::new();
        for &(lang, source) in LOCALES {
            assert!(seen.insert(lang));
            let entries = parse_locale(source).expect("locale JSON 必须可解析");
            assert!(entries.len() > 1000, "{} 译文过少", lang.as_str());
        }
        for lang in ALL_LANGS {
            assert!(!catalog(*lang).exact.is_empty() || *lang == Lang::ZhCN);
        }
    }

    #[test]
    fn translates_from_contracts() {
        assert_eq!(tr(Lang::En, "测试"), "Test");
        assert_eq!(tr(Lang::En, "配置备份"), "Configuration backup");
        assert_eq!(tr(Lang::En, "请求体为空"), "Request body is empty");
        assert_eq!(tr(Lang::ZhCN, "测试"), "测试");
        assert_eq!(tr(Lang::En, "English only"), "English only");
        assert_eq!(
            tr(Lang::En, "完全不存在的火星文案九七三"),
            "完全不存在的火星文案九七三"
        );
        assert_eq!(
            tr_lines(Lang::En, "测试\n请求体为空\n"),
            "Test\nRequest body is empty\n"
        );
    }

    #[test]
    fn exact_template_and_wrap() {
        let cat = test_catalog(&[
            ("创建目录失败: ", "failed to create directory: "),
            ("端口 %d 已被占用", "port %d is in use"),
            ("加载 %s 失败: %w", "failed to load %[1]s: %[2]s"),
            ("模块启动失败: ", "module failed to start: "),
            ("丢包率 %.0f%%", "packet loss %.0f%%"),
            ("测试", "test"),
        ]);
        let cases = [
            ("端口 8080 已被占用", "port 8080 is in use"),
            (
                "模块启动失败: 端口 80 已被占用",
                "module failed to start: port 80 is in use",
            ),
            (
                "加载 配置 失败: 创建目录失败: permission",
                "failed to load 配置: failed to create directory: permission",
            ),
            ("丢包率 12%", "packet loss 12%"),
            ("测试", "test"),
            ("English only", "English only"),
        ];
        for (input, want) in cases {
            assert_eq!(translate(&cat, input, 0), want, "输入 {input}");
        }
        assert_eq!(translate_exact(&cat, "配置备份"), "配置备份");
        assert_eq!(translate_exact(&cat, "测试"), "test");
    }

    #[test]
    fn specific_template_inside_prefixed_line() {
        let cat = test_catalog(&[
            ("%s失败: %v", "%s failed: %v"),
            ("来自 %s 的登录失败: %v", "Sign-in from %s failed: %v"),
            ("用户名或密码错误", "Incorrect username or password"),
            ("加载 %s 失败: %w", "failed to load %[1]s: %[2]s"),
        ]);
        let cases = [
            (
                "[warn] [auth] 来自 1.2.3.4 的登录失败: 用户名或密码错误",
                "[warn] [auth] Sign-in from 1.2.3.4 failed: Incorrect username or password",
            ),
            (
                "来自 1.2.3.4 的登录失败: 用户名或密码错误",
                "Sign-in from 1.2.3.4 failed: Incorrect username or password",
            ),
            (
                "加载 配置 失败: 来自 1.2.3.4 的登录失败: 用户名或密码错误",
                "failed to load 配置: Sign-in from 1.2.3.4 failed: Incorrect username or password",
            ),
            ("同步失败: 超时", "同步 failed: 超时"),
        ];
        for (input, want) in cases {
            assert_eq!(translate(&cat, input, 0), want, "输入 {input}");
        }
    }

    #[test]
    fn literal_lead_template_keeps_whole_match() {
        let cat = test_catalog(&[
            (
                "解析配置 %s 失败: %w",
                "Failed to parse configuration %s: %w",
            ),
            (
                "配置 %s 已回滚到历史版本 %s，正在重启",
                "Configuration %s rolled back to history version %s, restarting",
            ),
        ]);
        assert_eq!(
            translate(
                &cat,
                "解析配置 abc 失败: 配置 abc 已回滚到历史版本 v1，正在重启",
                0
            ),
            "Failed to parse configuration abc: Configuration abc rolled back to history version v1, restarting"
        );
    }

    #[test]
    fn translates_by_format_key() {
        let cat = test_catalog(&[
            ("来自 %s 的登录失败: %v", "Sign-in from %s failed: %v"),
            ("用户名或密码错误", "Incorrect username or password"),
        ]);
        let msg = "来自 1.2.3.4 的登录失败: 用户名或密码错误";
        let lens = [7, "用户名或密码错误".len()];
        assert_eq!(
            tr_format_in(&cat, "来自 %s 的登录失败: %v", msg, &lens, false),
            "Sign-in from 1.2.3.4 failed: Incorrect username or password"
        );
        assert_eq!(
            tr_format_in(&cat, "不存在的格式串 %s", msg, &lens, true),
            "Sign-in from 1.2.3.4 failed: Incorrect username or password"
        );
    }

    #[test]
    fn translates_log_source() {
        assert_eq!(tr_log_source(Lang::En, "Web 服务"), "Web service");
        assert_eq!(tr_log_source(Lang::En, "家里的NAS"), "家里的NAS");
    }

    #[test]
    fn json_value_round_trips() {
        let source = r#"{"a":"<中文>\n","b":[1,true,null,-2.5e3],"c":{"d":"x"}}"#;
        let value = JsonValue::parse(source).expect("JSON 必须可解析");
        let encoded = value.to_json_string();
        assert_eq!(JsonValue::parse(&encoded), Some(value));
    }

    #[test]
    fn tr_deep_translates_program_generated_data() {
        let cat = test_catalog(&[
            ("端口转发", "Port forwarding"),
            ("监听失败", "listen failed"),
            ("未找到程序", "program not found"),
        ]);
        let body = r#"{"remark":"由端口转发 SNI 分流送达","name":"端口转发","error":"监听失败","sites":[{"remark":"端口转发","details":["监听失败"]}],"frpc":{"error":"未找到程序","path":"端口转发"}}"#;
        let value = JsonValue::parse(body).expect("JSON 必须可解析");
        assert_eq!(
            tr_deep_in(&cat, value).to_json_string(),
            r#"{"remark":"由Port forwarding SNI 分流送达","name":"Port forwarding","error":"listen failed","sites":[{"remark":"Port forwarding","details":["listen failed"]}],"frpc":{"error":"program not found","path":"Port forwarding"}}"#
        );
    }

    #[test]
    fn tr_fields_keeps_user_content() {
        let cat = test_catalog(&[
            ("端口转发", "Port forwarding"),
            ("监听失败", "listen failed"),
            ("未找到程序", "program not found"),
        ]);
        let body = r#"{"remark":"由端口转发 SNI 分流送达","name":"端口转发","group":"端口转发","text":"端口转发","error":"监听失败","sites":[{"remark":"端口转发","details":["监听失败"],"state":{"lastError":"监听失败","value":"端口转发"}}],"frpc":{"error":"未找到程序","path":"端口转发"}}"#;
        let value = JsonValue::parse(body).expect("JSON 必须可解析");
        assert_eq!(
            tr_fields_in(&cat, value, &HashSet::new()).to_json_string(),
            r#"{"remark":"由端口转发 SNI 分流送达","name":"端口转发","group":"端口转发","text":"端口转发","error":"listen failed","sites":[{"remark":"端口转发","details":["listen failed"],"state":{"lastError":"listen failed","value":"端口转发"}}],"frpc":{"error":"program not found","path":"端口转发"}}"#
        );
    }

    #[test]
    fn tr_fields_translates_string_message_keys() {
        let cat = test_catalog(&[
            ("端口转发", "Port forwarding"),
            ("失败", "failed"),
            ("映射失败", "mapping failed"),
        ]);
        let body = r#"{"state":{"mapping":"UPnP 映射失败"},"unsupported":"失败","cert":{"mapping":{"dir":"端口转发","script":"echo 失败"}}}"#;
        let value = JsonValue::parse(body).expect("JSON 必须可解析");
        assert_eq!(
            tr_fields_in(&cat, value, &HashSet::new()).to_json_string(),
            r#"{"state":{"mapping":"UPnP mapping failed"},"unsupported":"failed","cert":{"mapping":{"dir":"端口转发","script":"echo 失败"}}}"#
        );
    }

    #[test]
    fn tr_fields_translates_extra_keys() {
        let cat = test_catalog(&[
            ("端口转发", "Port forwarding"),
            (
                "该监听已有默认站点",
                "the listener already has a default site",
            ),
        ]);
        let body = r#"{"name":"端口转发","remark":"端口转发","skipped":"该监听已有默认站点","warnings":["端口转发"]}"#;
        let extra: HashSet<&str> = ["skipped"].into_iter().collect();
        let value = JsonValue::parse(body).expect("JSON 必须可解析");
        assert_eq!(
            tr_fields_in(&cat, value, &extra).to_json_string(),
            r#"{"name":"端口转发","remark":"端口转发","skipped":"the listener already has a default site","warnings":["Port forwarding"]}"#
        );
    }

    #[test]
    fn public_json_translation_uses_contracts() {
        assert_eq!(
            tr_deep(Lang::En, JsonValue::String("测试".to_string())),
            JsonValue::String("Test".to_string())
        );
    }

    #[test]
    fn response_path_rules_match_go() {
        assert!(full_translate_path("/api/status"));
        assert!(full_translate_path("/api/ddns/providers"));
        assert!(full_translate_path("/api/docker/tasks/t1/logs"));
        assert!(!full_translate_path("/api/webservice/listeners"));

        assert!(skip_translate_path("/api/logs/export"));
        assert!(skip_translate_path("/api/storage/files/abc/content"));
        assert!(!skip_translate_path("/api/modules/docker/logs"));

        let json = "application/json; charset=utf-8";
        assert!(should_capture(200, json, "/api/x", true, false));
        assert!(!should_capture(200, json, "/api/x", false, false));
        assert!(should_capture(
            400,
            "text/plain; charset=utf-8",
            "/api/x",
            false,
            false
        ));
        assert!(!should_capture(
            200,
            json,
            "/api/storage/files/x/content",
            true,
            false
        ));
        assert!(!should_capture(200, json, "/api/x", true, true));
    }

    #[test]
    fn rewrite_preserves_bytes_without_han() {
        let cat = test_catalog(&[("监听失败", "listen failed")]);
        let body = r#"{"zeta":1,"alpha":{"b":2,"a":1},"id":9007199254740993,"big":18446744073709551615,"f":1.50,"e":1e3,"s":"<a&b>","u":"caf\u00e9"}"#;
        assert!(!may_have_han_json(body));
        assert_eq!(rewrite_json_in(&cat, body, false), None);
    }

    #[test]
    fn rewrite_translates_only_message_fields() {
        let cat = test_catalog(&[
            ("端口转发", "Port forwarding"),
            ("监听失败", "listen failed"),
            ("映射失败", "mapping failed"),
        ]);
        let body = r#"{"zeta":"端口转发","id":9007199254740993,"error":"监听失败","sites":[{"name":"端口转发","details":["监听失败"]}],"mapping":"UPnP 映射失败","title":"a\u7aef\u53e3\u8f6c\u53d1","bad":1.0}"#;
        assert_eq!(
            rewrite_json_in(&cat, body, false).as_deref(),
            Some(
                r#"{"zeta":"端口转发","id":9007199254740993,"error":"listen failed","sites":[{"name":"端口转发","details":["listen failed"]}],"mapping":"UPnP mapping failed","title":"aPort forwarding","bad":1.0}"#
            )
        );
        assert_eq!(
            rewrite_json_in(&cat, body, true).as_deref(),
            Some(
                r#"{"zeta":"Port forwarding","id":9007199254740993,"error":"listen failed","sites":[{"name":"Port forwarding","details":["listen failed"]}],"mapping":"UPnP mapping failed","title":"aPort forwarding","bad":1.0}"#
            )
        );
    }

    #[test]
    fn rewrite_leaves_invalid_json_alone() {
        let cat = test_catalog(&[("监听失败", "listen failed")]);
        let deep = format!("{}\"监听失败\"{}", "[".repeat(20000), "]".repeat(20000));
        for body in [
            r#"{"error":"监听失败""#,
            r#"{"error":"监听失败"} trailing"#,
            r#"{"error":"监听失败","bad":"\x"}"#,
            r#"{"error":"监听失败","bad":tru}"#,
            r#"{"error":"监听失败","n":01}"#,
            r#"{"error":"监听失败","n":1.}"#,
            deep.as_str(),
        ] {
            assert_eq!(rewrite_json_in(&cat, body, true), None, "输入 {body:.80}");
        }
    }

    #[test]
    fn translates_response_body_by_path_and_status() {
        let json = "application/json; charset=utf-8";
        assert!(should_capture(200, json, "/api/status", true, false));
        assert!(may_have_han_json(r#"{"title":"测试"}"#));
        assert_eq!(
            rewrite_json(Lang::En, r#"{"title":"测试"}"#, true).as_deref(),
            Some(r#"{"title":"Test"}"#)
        );
        assert_eq!(
            translate_response_body(
                Lang::En,
                "/api/status",
                json,
                200,
                r#"{"title":"测试"}"#,
                true,
                false
            )
            .as_deref(),
            Some(r#"{"title":"Test"}"#)
        );
        assert_eq!(
            translate_response_body(
                Lang::En,
                "/api/webservice/listeners",
                json,
                400,
                r#"{"error":"请求体为空"}"#,
                false,
                false
            )
            .as_deref(),
            Some(r#"{"error":"Request body is empty"}"#)
        );
        assert_eq!(
            translate_response_body(
                Lang::ZhCN,
                "/api/status",
                json,
                200,
                r#"{"title":"测试"}"#,
                true,
                false
            ),
            None
        );
        assert_eq!(
            translate_response_body(
                Lang::En,
                "/api/storage/files/x/content",
                json,
                200,
                r#"{"title":"测试"}"#,
                true,
                false
            ),
            None
        );
    }
}
