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
