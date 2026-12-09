#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().replace('_', "-").as_str() {
            "zh-cn" | "zh" => Some(Self::ZhCN),
            "en" => Some(Self::En),
            "zh-tw" => Some(Self::ZhTW),
            "ja" => Some(Self::Ja),
            "ko" => Some(Self::Ko),
            "es" => Some(Self::Es),
            "fr" => Some(Self::Fr),
            "de" => Some(Self::De),
            "ru" => Some(Self::Ru),
            "pt-br" | "pt" => Some(Self::PtBR),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZhCN => "zh-CN",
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

/// 当前骨架阶段直接返回中文原文；后续按 locales/*.json 实现输出边界翻译。
pub fn tr(_lang: Lang, source: &str) -> String {
    source.to_string()
}

#[cfg(test)]
mod tests {
    use super::Lang;

    #[test]
    fn parses_language_codes() {
        assert_eq!(Lang::parse("pt-BR"), Some(Lang::PtBR));
        assert_eq!(Lang::parse("zh_TW"), Some(Lang::ZhTW));
        assert_eq!(Lang::parse("unknown"), None);
    }
}
