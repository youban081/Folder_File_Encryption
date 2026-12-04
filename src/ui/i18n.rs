//! Lightweight multi-language helper for Korean, English, and Japanese UI strings.

pub use crate::config::Language;

/// Selects the localized string literal for `lang`.
#[inline]
pub const fn tr(
    lang: Language,
    ko: &'static str,
    en: &'static str,
    ja: &'static str,
) -> &'static str {
    match lang {
        Language::Korean => ko,
        Language::English => en,
        Language::Japanese => ja,
    }
}

/// Returns the localized OS window title for `lang`.
#[inline]
pub const fn app_window_title(lang: Language) -> &'static str {
    tr(
        lang,
        "ffen — 파일/폴더 중첩 암호화",
        "ffen — Nested File/Folder Encryption",
        "ffen — ファイル/フォルダ多重暗号化",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tr_selects_string_for_each_language() {
        assert_eq!(tr(Language::Korean, "한글", "EN", "日本語"), "한글");
        assert_eq!(tr(Language::English, "한글", "EN", "日本語"), "EN");
        assert_eq!(tr(Language::Japanese, "한글", "EN", "日本語"), "日本語");
    }

    #[test]
    fn app_window_title_is_localized_and_distinct() {
        let ko = app_window_title(Language::Korean);
        let en = app_window_title(Language::English);
        let ja = app_window_title(Language::Japanese);
        assert!(ko.starts_with("ffen"));
        assert!(en.starts_with("ffen"));
        assert!(ja.starts_with("ffen"));
        assert_ne!(ko, en);
        assert_ne!(en, ja);
        assert_ne!(ko, ja);
    }
}
