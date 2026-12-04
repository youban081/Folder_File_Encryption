//! Cross-platform CJK font loading (Windows / Linux / macOS) and dark theme configuration for `egui`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use egui::{Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke, Visuals};

use crate::config::{Language, ThemeMode};

const KOREAN_FONT_NAME: &str = "korean_primary";
const JAPANESE_FONT_NAME: &str = "japanese_primary";

#[cfg(target_os = "windows")]
const SYSTEM_KOREAN_FONT_CANDIDATES: &[&str] = &[
    r"C:\Windows\Fonts\malgun.ttf",
    r"C:\Windows\Fonts\malgunbd.ttf",
    r"C:\Windows\Fonts\gulim.ttc",
];

#[cfg(target_os = "windows")]
const SYSTEM_JAPANESE_FONT_CANDIDATES: &[&str] = &[
    r"C:\Windows\Fonts\meiryo.ttc",
    r"C:\Windows\Fonts\YuGothM.ttc",
    r"C:\Windows\Fonts\YuGothR.ttc",
    r"C:\Windows\Fonts\msgothic.ttc",
];

#[cfg(target_os = "macos")]
const SYSTEM_KOREAN_FONT_CANDIDATES: &[&str] = &[
    "/System/Library/Fonts/AppleSDGothicNeo.ttc",
    "/Library/Fonts/NanumGothic.ttf",
];

#[cfg(target_os = "macos")]
const SYSTEM_JAPANESE_FONT_CANDIDATES: &[&str] = &[
    "/System/Library/Fonts/ヒラギノ角ゴシック W3.ttc",
    "/System/Library/Fonts/Hiragino Sans GB.ttc",
    "/Library/Fonts/NotoSansJP-Regular.otf",
];

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const SYSTEM_KOREAN_FONT_CANDIDATES: &[&str] = &[
    "/usr/share/fonts/opentype/noto/NotoSansKR-Regular.otf",
    "/usr/share/fonts/truetype/noto/NotoSansKR-Regular.ttf",
    "/usr/share/fonts/google-noto-cjk/NotoSansKR-Regular.otf",
    "/usr/share/fonts/noto-cjk/NotoSansKR-Regular.otf",
    "/usr/share/fonts/truetype/nanum/NanumGothic.ttf",
    "/usr/share/fonts/nanum/NanumGothic.ttf",
    "/usr/share/fonts/truetype/unfonts-core/UnDotum.ttf",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/local/share/fonts/NotoSansKR-Regular.otf",
    "/usr/local/share/fonts/NanumGothic.ttf",
    "/usr/local/share/fonts/NotoSansCJK-Regular.ttc",
];

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const SYSTEM_JAPANESE_FONT_CANDIDATES: &[&str] = &[
    "/usr/share/fonts/opentype/noto/NotoSansJP-Regular.otf",
    "/usr/share/fonts/truetype/noto/NotoSansJP-Regular.ttf",
    "/usr/share/fonts/google-noto-cjk/NotoSansJP-Regular.otf",
    "/usr/share/fonts/noto-cjk/NotoSansJP-Regular.otf",
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/opentype/ipafont-gothic/ipagp.ttf",
    "/usr/share/fonts/opentype/ipafont-gothic/ipag.ttf",
    "/usr/share/fonts/truetype/takao-gothic/TakaoPGothic.ttf",
    "/usr/share/fonts/truetype/vlgothic/VL-PGothic-Regular.ttf",
    "/usr/share/fonts/truetype/fonts-japanese-gothic.ttf",
    "/usr/local/share/fonts/NotoSansJP-Regular.otf",
    "/usr/local/share/fonts/NotoSansCJK-Regular.ttc",
];

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const USER_KOREAN_FONT_FILENAMES: &[&str] = &[
    "NotoSansKR-Regular.otf",
    "NotoSansKR-Regular.ttf",
    "NanumGothic.ttf",
    "NotoSansCJK-Regular.ttc",
];

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
const USER_JAPANESE_FONT_FILENAMES: &[&str] = &[
    "NotoSansJP-Regular.otf",
    "NotoSansJP-Regular.ttf",
    "NotoSansCJK-Regular.ttc",
    "ipagp.ttf",
    "TakaoPGothic.ttf",
];

struct CachedCjkFonts {
    korean: Option<(String, Arc<FontData>)>,
    japanese: Option<(String, Arc<FontData>)>,
}

fn candidate_paths(
    system_candidates: &[&str],
    user_filenames: &[&str],
    user_font_dirs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = system_candidates.iter().map(PathBuf::from).collect();
    for dir in user_font_dirs {
        for name in user_filenames {
            paths.push(dir.join(name));
        }
    }
    paths
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn platform_user_font_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(xdg_data) = std::env::var("XDG_DATA_HOME") {
        if !xdg_data.trim().is_empty() {
            dirs.push(PathBuf::from(xdg_data).join("fonts"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            let home_path = PathBuf::from(home);
            dirs.push(home_path.join(".local/share/fonts"));
            dirs.push(home_path.join(".fonts"));
        }
    }
    dirs
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn platform_user_font_dirs() -> Vec<PathBuf> {
    Vec::new()
}

fn load_first_readable_font(candidates: &[PathBuf]) -> Option<(String, Arc<FontData>)> {
    candidates.iter().find_map(|candidate| {
        fs::read(candidate).ok().and_then(|bytes| {
            if bytes.is_empty() {
                return None;
            }
            Some((
                candidate.to_string_lossy().into_owned(),
                Arc::new(FontData::from_owned(bytes)),
            ))
        })
    })
}

fn load_cjk_fonts_from_candidates(
    korean_candidates: &[PathBuf],
    japanese_candidates: &[PathBuf],
) -> CachedCjkFonts {
    let korean = load_first_readable_font(korean_candidates);
    let japanese = match (&korean, load_first_readable_font(japanese_candidates)) {
        (Some((ko_path, ko_data)), Some((ja_path, _)))
            if Path::new(ko_path) == Path::new(&ja_path) =>
        {
            Some((ja_path, Arc::clone(ko_data)))
        }
        (_, other) => other,
    };
    CachedCjkFonts { korean, japanese }
}

fn load_cached_cjk_fonts() -> &'static CachedCjkFonts {
    static CACHE: OnceLock<CachedCjkFonts> = OnceLock::new();
    CACHE.get_or_init(|| {
        let user_dirs = platform_user_font_dirs();
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        let (ko_user, ja_user) = (USER_KOREAN_FONT_FILENAMES, USER_JAPANESE_FONT_FILENAMES);
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        let (ko_user, ja_user): (&[&str], &[&str]) = (&[], &[]);

        let ko_candidates = candidate_paths(SYSTEM_KOREAN_FONT_CANDIDATES, ko_user, &user_dirs);
        let ja_candidates = candidate_paths(SYSTEM_JAPANESE_FONT_CANDIDATES, ja_user, &user_dirs);
        load_cjk_fonts_from_candidates(&ko_candidates, &ja_candidates)
    })
}

fn build_font_definitions(
    cached: &CachedCjkFonts,
    lang: Language,
) -> Option<(FontDefinitions, String)> {
    if cached.korean.is_none() && cached.japanese.is_none() {
        return None;
    }

    let mut fonts = FontDefinitions::default();
    if let Some((_, data)) = &cached.korean {
        fonts
            .font_data
            .insert(KOREAN_FONT_NAME.to_owned(), Arc::clone(data));
    }
    if let Some((_, data)) = &cached.japanese {
        fonts
            .font_data
            .insert(JAPANESE_FONT_NAME.to_owned(), Arc::clone(data));
    }

    // Order fonts so the active language's native font comes first (uniform baseline).
    let ordered: [(&str, bool); 2] = match lang {
        Language::Japanese => [
            (JAPANESE_FONT_NAME, cached.japanese.is_some()),
            (KOREAN_FONT_NAME, cached.korean.is_some()),
        ],
        Language::Korean | Language::English => [
            (KOREAN_FONT_NAME, cached.korean.is_some()),
            (JAPANESE_FONT_NAME, cached.japanese.is_some()),
        ],
    };

    {
        let prop = fonts.families.entry(FontFamily::Proportional).or_default();
        let mut insert_idx = 0usize;
        for (name, present) in ordered {
            if present {
                prop.insert(insert_idx, name.to_owned());
                insert_idx += 1;
            }
        }
    }
    {
        let mono = fonts.families.entry(FontFamily::Monospace).or_default();
        for (name, present) in ordered {
            if present {
                mono.push(name.to_owned());
            }
        }
    }

    let primary_path = match lang {
        Language::Japanese => cached
            .japanese
            .as_ref()
            .or(cached.korean.as_ref())
            .map(|(p, _)| p.clone()),
        Language::Korean | Language::English => cached
            .korean
            .as_ref()
            .or(cached.japanese.as_ref())
            .map(|(p, _)| p.clone()),
    }?;

    Some((fonts, primary_path))
}

/// Loads platform CJK system fonts with Korean prioritized first (default).
pub fn configure_korean_fonts(ctx: &egui::Context) -> Option<String> {
    configure_fonts_for_language(ctx, Language::Korean)
}

/// Configures CJK system fonts ordered for `lang` so all glyphs in the active language
/// share a single consistent font baseline (preventing mixed-font vertical jitter in Japanese).
///
/// Returns the loaded primary font path if successful, or `None` if no candidate font could be read.
pub fn configure_fonts_for_language(ctx: &egui::Context, lang: Language) -> Option<String> {
    let cached = load_cached_cjk_fonts();
    let (fonts, primary_path) = build_font_definitions(cached, lang)?;
    ctx.set_fonts(fonts);
    Some(primary_path)
}

/// Applies the default dark theme tuned for `ffen` at 100% font scale.
pub fn configure_theme(ctx: &egui::Context) {
    configure_theme_with_options(ctx, ThemeMode::Dark, 1.0);
}

/// Semantic color palette that adapts cleanly to both Dark and Light themes.
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub dark: bool,
    pub card_bg: Color32,
    pub card_stroke: Color32,
    pub inset_bg: Color32,
    pub header_bg: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub text_muted: Color32,
    pub accent: Color32,
    pub accent_fg: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
    pub danger_bg: Color32,
    pub warn_bg: Color32,
    pub warn_fg: Color32,
}

impl ThemePalette {
    pub fn for_ctx(ctx: &egui::Context) -> Self {
        if ctx.style_of(ctx.theme()).visuals.dark_mode {
            Self {
                dark: true,
                card_bg: Color32::from_rgb(22, 27, 37),
                card_stroke: Color32::from_rgb(44, 52, 68),
                inset_bg: Color32::from_rgb(14, 18, 26),
                header_bg: Color32::from_rgb(19, 23, 32),
                text_primary: Color32::from_rgb(241, 245, 249),
                text_secondary: Color32::from_rgb(203, 213, 225),
                text_muted: Color32::from_rgb(148, 163, 184),
                accent: Color32::from_rgb(45, 212, 191),
                accent_fg: Color32::from_rgb(10, 20, 24),
                success: Color32::from_rgb(52, 211, 153),
                warning: Color32::from_rgb(251, 191, 36),
                danger: Color32::from_rgb(248, 113, 113),
                danger_bg: Color32::from_rgb(66, 20, 26),
                warn_bg: Color32::from_rgb(66, 44, 16),
                warn_fg: Color32::from_rgb(254, 243, 199),
            }
        } else {
            Self {
                dark: false,
                card_bg: Color32::from_rgb(255, 255, 255),
                card_stroke: Color32::from_rgb(203, 213, 225),
                inset_bg: Color32::from_rgb(241, 245, 249),
                header_bg: Color32::from_rgb(255, 255, 255),
                text_primary: Color32::from_rgb(15, 23, 42),
                text_secondary: Color32::from_rgb(51, 65, 85),
                text_muted: Color32::from_rgb(100, 116, 139),
                accent: Color32::from_rgb(13, 148, 136),
                accent_fg: Color32::from_rgb(255, 255, 255),
                success: Color32::from_rgb(5, 150, 105),
                warning: Color32::from_rgb(217, 119, 6),
                danger: Color32::from_rgb(220, 38, 38),
                danger_bg: Color32::from_rgb(254, 226, 226),
                warn_bg: Color32::from_rgb(254, 243, 199),
                warn_fg: Color32::from_rgb(120, 53, 15),
            }
        }
    }
}

/// Applies the selected light or dark theme and accessibility font scale (`0.85..=1.40`).
pub fn configure_theme_with_options(ctx: &egui::Context, theme: ThemeMode, font_scale: f32) {
    let scale = font_scale.clamp(0.85, 1.40);
    let mut visuals = match theme {
        ThemeMode::Dark => {
            let mut v = Visuals::dark();
            v.panel_fill = Color32::from_rgb(17, 20, 27);
            v.window_fill = Color32::from_rgb(22, 26, 35);
            v.extreme_bg_color = Color32::from_rgb(12, 15, 21);
            v.faint_bg_color = Color32::from_rgb(24, 29, 40);

            let accent = Color32::from_rgb(45, 212, 191);
            let accent_dim = Color32::from_rgb(20, 90, 95);
            v.selection.bg_fill = accent_dim;
            v.selection.stroke = Stroke::new(1.0_f32, accent);
            v.hyperlink_color = accent;

            v.widgets.noninteractive.bg_fill = Color32::from_rgb(24, 29, 39);
            v.widgets.noninteractive.bg_stroke =
                Stroke::new(1.0_f32, Color32::from_rgb(42, 49, 64));

            v.widgets.inactive.bg_fill = Color32::from_rgb(31, 38, 52);
            v.widgets.inactive.weak_bg_fill = Color32::from_rgb(31, 38, 52);
            v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(52, 62, 82));

            v.widgets.hovered.bg_fill = Color32::from_rgb(40, 50, 68);
            v.widgets.hovered.weak_bg_fill = Color32::from_rgb(40, 50, 68);
            v.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, accent);

            v.widgets.active.bg_fill = Color32::from_rgb(25, 115, 112);
            v.widgets.active.weak_bg_fill = Color32::from_rgb(25, 115, 112);
            v.widgets.active.bg_stroke = Stroke::new(1.0_f32, accent);
            v
        }
        ThemeMode::Light => {
            let mut v = Visuals::light();
            let accent = Color32::from_rgb(13, 148, 136);
            v.panel_fill = Color32::from_rgb(244, 246, 250);
            v.window_fill = Color32::from_rgb(255, 255, 255);
            v.extreme_bg_color = Color32::from_rgb(235, 240, 247);
            v.faint_bg_color = Color32::from_rgb(241, 245, 249);
            v.selection.bg_fill = Color32::from_rgb(204, 251, 241);
            v.selection.stroke = Stroke::new(1.0_f32, accent);
            v.hyperlink_color = accent;
            v
        }
    };

    let rounding = CornerRadius::same(6);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.widgets.noninteractive.corner_radius = rounding;
    visuals.widgets.inactive.corner_radius = rounding;
    visuals.widgets.hovered.corner_radius = rounding;
    visuals.widgets.active.corner_radius = rounding;
    visuals.widgets.open.corner_radius = rounding;

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style_of(ctx.theme())).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.window_margin = egui::Margin::same(14);
    ctx.set_style_of(ctx.theme(), style);
    // Apply linear, reversible UI/font scaling via `set_zoom_factor` alone (never mutate
    // `text_styles` cumulatively on top of zoom_factor).
    ctx.set_zoom_factor(scale);
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn candidate_paths_appends_user_dirs_after_system_paths() {
        let paths = candidate_paths(
            &["/usr/share/fonts/sys.ttf"],
            &["NotoSansKR-Regular.otf", "NanumGothic.ttf"],
            &[PathBuf::from("/home/user/.local/share/fonts")],
        );
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/usr/share/fonts/sys.ttf"),
                PathBuf::from("/home/user/.local/share/fonts/NotoSansKR-Regular.otf"),
                PathBuf::from("/home/user/.local/share/fonts/NanumGothic.ttf"),
            ]
        );
    }

    #[test]
    fn load_cjk_fonts_skips_empty_and_shares_arc_for_same_ttc() {
        let dir = std::env::temp_dir().join(format!("ffen_fonts_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let empty_font = dir.join("empty.ttf");
        fs::write(&empty_font, b"").unwrap();
        let shared_ttc = dir.join("NotoSansCJK-Regular.ttc");
        fs::write(&shared_ttc, b"dummy-ttc-bytes").unwrap();

        let missing = dir.join("does_not_exist.ttf");
        let cached = load_cjk_fonts_from_candidates(
            &[missing.clone(), empty_font.clone(), shared_ttc.clone()],
            &[missing, shared_ttc.clone()],
        );

        let (ko_path, ko_data) = cached.korean.as_ref().expect("korean font should load");
        let (ja_path, ja_data) = cached.japanese.as_ref().expect("japanese font should load");
        assert_eq!(Path::new(ko_path), shared_ttc.as_path());
        assert_eq!(Path::new(ja_path), shared_ttc.as_path());
        assert!(Arc::ptr_eq(ko_data, ja_data));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_font_definitions_orders_by_active_language_and_handles_missing() {
        let empty = CachedCjkFonts {
            korean: None,
            japanese: None,
        };
        assert!(build_font_definitions(&empty, Language::Korean).is_none());

        let ko_data = Arc::new(FontData::from_owned(b"ko".to_vec()));
        let ja_data = Arc::new(FontData::from_owned(b"ja".to_vec()));
        let both = CachedCjkFonts {
            korean: Some(("/fonts/ko.ttf".to_string(), Arc::clone(&ko_data))),
            japanese: Some(("/fonts/ja.ttf".to_string(), Arc::clone(&ja_data))),
        };

        let (ko_defs, ko_primary) =
            build_font_definitions(&both, Language::Korean).expect("korean defs");
        assert_eq!(ko_primary, "/fonts/ko.ttf");
        assert_eq!(
            &ko_defs.families[&FontFamily::Proportional][..2],
            &[KOREAN_FONT_NAME, JAPANESE_FONT_NAME]
        );

        let (en_defs, en_primary) =
            build_font_definitions(&both, Language::English).expect("english defs");
        assert_eq!(en_primary, "/fonts/ko.ttf");
        assert_eq!(
            &en_defs.families[&FontFamily::Proportional][..2],
            &[KOREAN_FONT_NAME, JAPANESE_FONT_NAME]
        );

        let (ja_defs, ja_primary) =
            build_font_definitions(&both, Language::Japanese).expect("japanese defs");
        assert_eq!(ja_primary, "/fonts/ja.ttf");
        assert_eq!(
            &ja_defs.families[&FontFamily::Proportional][..2],
            &[JAPANESE_FONT_NAME, KOREAN_FONT_NAME]
        );

        let only_ko = CachedCjkFonts {
            korean: Some(("/fonts/ko.ttf".to_string(), ko_data)),
            japanese: None,
        };
        let (fallback_defs, fallback_primary) =
            build_font_definitions(&only_ko, Language::Japanese).expect("fallback to korean");
        assert_eq!(fallback_primary, "/fonts/ko.ttf");
        assert_eq!(
            fallback_defs.families[&FontFamily::Proportional][0],
            KOREAN_FONT_NAME
        );
    }

    #[test]
    fn configure_theme_applies_dark_visuals_and_spacing() {
        let ctx = egui::Context::default();
        configure_theme(&ctx);
        let style = ctx.style_of(ctx.theme());
        assert!(style.visuals.dark_mode);
        assert_eq!(style.spacing.item_spacing, egui::vec2(8.0, 8.0));
        assert_eq!(style.spacing.button_padding, egui::vec2(12.0, 6.0));
    }
}
