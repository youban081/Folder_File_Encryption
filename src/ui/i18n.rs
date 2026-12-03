//! Lightweight multi-language helper for Korean, English, and Japanese UI strings.

pub use crate::config::Language;

/// Selects the localized string literal for `lang`.
#[inline]
pub const fn tr(lang: Language, ko: &'static str, en: &'static str, ja: &'static str) -> &'static str {
    match lang {
        Language::Korean => ko,
        Language::English => en,
        Language::Japanese => ja,
    }
}
