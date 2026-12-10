//! Go 版 `internal/geoip` 的可独立验证边界：本地区分、界面语言到数据库语言的映射、
//! 名称回退与国家/省市组装。mmdb 文件的下载、解包与解析在后续阶段接入。

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

/// 数据库中按语言索引的名称，键按字典序保存以保证回退结果稳定。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names(BTreeMap<String, String>);

impl Names {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, lang: impl Into<String>, name: impl Into<String>) {
        self.0.insert(lang.into(), name.into());
    }

    pub fn from_pairs(pairs: &[(&str, &str)]) -> Self {
        let mut names = Self::new();
        for (lang, name) in pairs {
            names.insert(*lang, *name);
        }
        names
    }

    /// 先取指定语言，再取英文，最后按键序取第一个非空名称。
    pub fn pick(&self, lang: &str) -> String {
        if let Some(name) = self.0.get(lang).filter(|name| !name.is_empty()) {
            return name.clone();
        }
        if let Some(name) = self.0.get("en").filter(|name| !name.is_empty()) {
            return name.clone();
        }
        let mut best: Option<(&str, &str)> = None;
        for (key, name) in &self.0 {
            if name.is_empty() {
                continue;
            }
            if best.is_none_or(|(best_key, _)| key.as_str() < best_key) {
                best = Some((key, name));
            }
        }
        best.map_or_else(String::new, |(_, name)| name.to_string())
    }
}

/// 把界面语言映射为 GeoIP 数据库中的名称语言。
pub fn db_lang(lang: &str) -> &'static str {
    match lang {
        "zh-CN" | "zh-TW" | "zh" => "zh-CN",
        "pt-BR" | "pt" => "pt-BR",
        "de" => "de",
        "es" => "es",
        "fr" => "fr",
        "ja" => "ja",
        "ru" => "ru",
        _ => "en",
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Location {
    pub country: String,
    pub region: String,
    pub city: String,
}

/// 国家代码缺失时回退到注册国家，并统一转为大写。
pub fn country_code(country: &str, registered: &str) -> String {
    let code = if country.is_empty() {
        registered
    } else {
        country
    };
    code.to_uppercase()
}

const CITY_SHI: char = '市';

fn trim_city_suffix(value: &str) -> &str {
    value.strip_suffix(CITY_SHI).unwrap_or(value)
}

/// 按 Go `DB.Lookup` 的规则组装归属地：省市同名时只保留 Region。
pub fn location(
    country: &str,
    registered: &str,
    subdivisions: &[Names],
    city: &Names,
    lang: &str,
) -> Location {
    let lang = db_lang(lang);
    let mut out = Location {
        country: country_code(country, registered),
        region: String::new(),
        city: city.pick(lang),
    };
    if let Some(region) = subdivisions.first() {
        out.region = region.pick(lang);
    }
    if trim_city_suffix(&out.city) == trim_city_suffix(&out.region) {
        out.city.clear();
    }
    out
}

/// 判断地址是否为本机、内网或运营商级 NAT 地址。
pub fn is_local(addr: IpAddr) -> bool {
    let addr = match addr {
        IpAddr::V6(addr) => addr.to_ipv4_mapped().map_or(IpAddr::V6(addr), IpAddr::V4),
        addr => addr,
    };
    match addr {
        IpAddr::V4(addr) => {
            let octets = addr.octets();
            octets[0] == 127
                || octets[0] == 10
                || (octets[0] == 172 && (16..=31).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 168)
                || (octets[0] == 169 && octets[1] == 254)
                || addr.is_unspecified()
                || (octets[0] == 100 && octets[1] & 0xc0 == 64)
        }
        IpAddr::V6(addr) => {
            let octets = addr.octets();
            addr == Ipv6Addr::LOCALHOST
                || addr.is_unspecified()
                || octets[0] & 0xfe == 0xfc
                || (octets[0] == 0xfe && octets[1] & 0xc0 == 0x80)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn is_local_boundaries() {
        for (value, want) in [
            ("127.0.0.1", true),
            ("192.168.1.1", true),
            ("fd00::1", true),
            ("8.8.8.8", false),
            ("::ffff:10.0.0.1", true),
            ("100.64.0.1", true),
            ("100.101.2.3", true),
            ("::ffff:100.127.255.254", true),
            ("100.63.255.255", false),
            ("100.128.0.1", false),
            ("169.254.1.1", true),
            ("fe80::1", true),
            ("fec0::1", false),
            ("::1", true),
            ("::", true),
            ("0.0.0.0", true),
        ] {
            assert_eq!(is_local(addr(value)), want, "IsLocal({value})");
        }
    }

    #[test]
    fn language_mapping() {
        for (lang, want) in [
            ("zh-CN", "zh-CN"),
            ("zh-TW", "zh-CN"),
            ("zh", "zh-CN"),
            ("pt-BR", "pt-BR"),
            ("pt", "pt-BR"),
            ("de", "de"),
            ("es", "es"),
            ("fr", "fr"),
            ("ja", "ja"),
            ("ru", "ru"),
            ("ko", "en"),
            ("", "en"),
        ] {
            assert_eq!(db_lang(lang), want, "dbLang({lang})");
        }
    }

    #[test]
    fn names_pick_fallback() {
        let names = Names::from_pairs(&[("en", "Guangdong"), ("zh-CN", "广东")]);
        assert_eq!(names.pick("zh-CN"), "广东");
        assert_eq!(names.pick("zh-TW"), "Guangdong");
        assert_eq!(names.pick("en"), "Guangdong");
        assert_eq!(names.pick("ko"), "Guangdong");
        let only_de = Names::from_pairs(&[("de", "Deutschland"), ("fr", "")]);
        assert_eq!(only_de.pick("zh-CN"), "Deutschland");
        assert_eq!(Names::new().pick("en"), "");
    }

    #[test]
    fn location_names_and_same_name_merge() {
        let region = Names::from_pairs(&[("en", "Guangdong"), ("zh-CN", "广东")]);
        let city = Names::from_pairs(&[("en", "Guangzhou"), ("zh-CN", "广州")]);
        assert_eq!(
            location("cn", "", std::slice::from_ref(&region), &city, "zh-CN"),
            Location {
                country: "CN".into(),
                region: "广东".into(),
                city: "广州".into(),
            }
        );
        assert_eq!(
            location("cn", "", std::slice::from_ref(&region), &city, "zh-TW").city,
            "广州"
        );
        assert_eq!(
            location("cn", "", std::slice::from_ref(&region), &city, "ko"),
            Location {
                country: "CN".into(),
                region: "Guangdong".into(),
                city: "Guangzhou".into(),
            }
        );

        let region = Names::from_pairs(&[("en", "Beijing"), ("zh-CN", "北京市")]);
        let city = Names::from_pairs(&[("en", "Beijing"), ("zh-CN", "北京")]);
        assert_eq!(
            location("cn", "", std::slice::from_ref(&region), &city, "zh-CN"),
            Location {
                country: "CN".into(),
                region: "北京市".into(),
                city: String::new(),
            }
        );
        assert_eq!(
            location("cn", "", &[region], &city, "en").city,
            String::new()
        );
    }

    #[test]
    fn registered_country_and_empty_record() {
        let region = Names::from_pairs(&[("en", "England")]);
        let city = Names::from_pairs(&[("en", "London")]);
        assert_eq!(
            location("", "jp", std::slice::from_ref(&region), &city, "zh-CN"),
            Location {
                country: "JP".into(),
                region: "England".into(),
                city: "London".into(),
            }
        );
        assert_eq!(
            location("", "", &[], &Names::new(), "zh-CN"),
            Location::default()
        );
    }
}
