//! Korean font loading and dark theme configuration for `egui`.

use std::fs;
use std::sync::{Arc, OnceLock};

use egui::{Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke, Visuals};

use crate::config::Language;

const KOREAN_FONT_NAME: &str = "korean_primary";
const JAPANESE_FONT_NAME: &str = "japanese_primary";

const WINDOWS_FONT_CANDIDATES: &[&str] = &[
    r"C:\Windows\Fonts\malgun.ttf",
    r"C:\Windows\Fonts\malgunbd.ttf",
    r"C:\Windows\Fonts\gulim.ttc",
];

const WINDOWS_JAPANESE_FONT_CANDIDATES: &[&str] = &[
    r"C:\Windows\Fonts\meiryo.ttc",
    r"C:\Windows\Fonts\YuGothM.ttc",
    r"C:\Windows\Fonts\YuGothR.ttc",
    r"C:\Windows\Fonts\msgothic.ttc",
];

struct CachedCjkFonts {
    korean: Option<(String, Arc<FontData>)>,
    japanese: Option<(String, Arc<FontData>)>,
}

fn load_cached_cjk_fonts() -> &'static CachedCjkFonts {
    static CACHE: OnceLock<CachedCjkFonts> = OnceLock::new();
    CACHE.get_or_init(|| {
        let korean = WINDOWS_FONT_CANDIDATES.iter().find_map(|candidate| {
            fs::read(candidate).ok().map(|bytes| {
                (
                    (*candidate).to_string(),
                    Arc::new(FontData::from_owned(bytes)),
                )
            })
        });
        let japanese = WINDOWS_JAPANESE_FONT_CANDIDATES
            .iter()
            .find_map(|candidate| {
                fs::read(candidate).ok().map(|bytes| {
                    (
                        (*candidate).to_string(),
                        Arc::new(FontData::from_owned(bytes)),
                    )
                })
            });
        CachedCjkFonts { korean, japanese }
    })
}

/// Loads Windows CJK system fonts with Korean prioritized first (default).
pub fn configure_korean_fonts(ctx: &egui::Context) -> Option<String> {
    configure_fonts_for_language(ctx, Language::Korean)
}

/// Configures CJK system fonts ordered for `lang` so all glyphs in the active language
/// share a single consistent font baseline (preventing mixed-font vertical jitter in Japanese).
///
/// Returns the loaded primary font path if successful, or `None` if no candidate font could be read.
pub fn configure_fonts_for_language(ctx: &egui::Context, lang: Language) -> Option<String> {
    let cached = load_cached_cjk_fonts();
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

    ctx.set_fonts(fonts);

    match lang {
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
    }
}

/// Applies a clean, modern dark theme tuned for `ffen`.
pub fn configure_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();

    // Deep slate palette
    visuals.panel_fill = Color32::from_rgb(17, 20, 27);
    visuals.window_fill = Color32::from_rgb(22, 26, 35);
    visuals.extreme_bg_color = Color32::from_rgb(12, 15, 21);
    visuals.faint_bg_color = Color32::from_rgb(24, 29, 40);

    // Accent & selection colors (teal / cyan)
    let accent = Color32::from_rgb(45, 212, 191);
    let accent_dim = Color32::from_rgb(20, 90, 95);
    visuals.selection.bg_fill = accent_dim;
    visuals.selection.stroke = Stroke::new(1.0_f32, accent);
    visuals.hyperlink_color = accent;

    // Widget styling
    let rounding = CornerRadius::same(6);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.widgets.noninteractive.corner_radius = rounding;
    visuals.widgets.inactive.corner_radius = rounding;
    visuals.widgets.hovered.corner_radius = rounding;
    visuals.widgets.active.corner_radius = rounding;
    visuals.widgets.open.corner_radius = rounding;

    visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(24, 29, 39);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(42, 49, 64));

    visuals.widgets.inactive.bg_fill = Color32::from_rgb(31, 38, 52);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(31, 38, 52);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(52, 62, 82));

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(40, 50, 68);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(40, 50, 68);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, accent);

    visuals.widgets.active.bg_fill = Color32::from_rgb(25, 115, 112);
    visuals.widgets.active.weak_bg_fill = Color32::from_rgb(25, 115, 112);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, accent);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.window_margin = egui::Margin::same(14);
    ctx.set_style(style);
}
