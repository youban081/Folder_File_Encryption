//! Korean font loading and dark theme configuration for `egui`.

use std::fs;
use std::sync::Arc;

use egui::{Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Stroke, Visuals};

const KOREAN_FONT_NAME: &str = "korean_primary";
const JAPANESE_FONT_NAME: &str = "japanese_fallback";

const WINDOWS_FONT_CANDIDATES: &[&str] = &[
    r"C:\Windows\Fonts\malgun.ttf",
    r"C:\Windows\Fonts\malgunbd.ttf",
    r"C:\Windows\Fonts\gulim.ttc",
];

const WINDOWS_JAPANESE_FONT_CANDIDATES: &[&str] = &[
    r"C:\Windows\Fonts\YuGothR.ttc",
    r"C:\Windows\Fonts\YuGothM.ttc",
    r"C:\Windows\Fonts\meiryo.ttc",
    r"C:\Windows\Fonts\msgothic.ttc",
];

/// Loads Windows CJK system fonts (`malgun.ttf` for Korean + `YuGothR.ttc`/`meiryo.ttc`
/// fallback for Japanese) and registers them for Proportional and Monospace families.
///
/// Returns the loaded primary font path if successful, or `None` if no candidate font could be read.
pub fn configure_korean_fonts(ctx: &egui::Context) -> Option<String> {
    let mut loaded_ko: Option<(String, Vec<u8>)> = None;
    for candidate in WINDOWS_FONT_CANDIDATES {
        if let Ok(bytes) = fs::read(candidate) {
            loaded_ko = Some(((*candidate).to_string(), bytes));
            break;
        }
    }

    let mut loaded_ja: Option<(String, Vec<u8>)> = None;
    for candidate in WINDOWS_JAPANESE_FONT_CANDIDATES {
        if let Ok(bytes) = fs::read(candidate) {
            loaded_ja = Some(((*candidate).to_string(), bytes));
            break;
        }
    }

    if loaded_ko.is_none() && loaded_ja.is_none() {
        return None;
    }

    let mut fonts = FontDefinitions::default();
    let mut primary_path = None;

    if let Some((font_path, font_bytes)) = loaded_ko {
        fonts.font_data.insert(
            KOREAN_FONT_NAME.to_owned(),
            Arc::new(FontData::from_owned(font_bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, KOREAN_FONT_NAME.to_owned());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push(KOREAN_FONT_NAME.to_owned());
        primary_path = Some(font_path);
    }

    if let Some((font_path, font_bytes)) = loaded_ja {
        fonts.font_data.insert(
            JAPANESE_FONT_NAME.to_owned(),
            Arc::new(FontData::from_owned(font_bytes)),
        );
        let prop = fonts.families.entry(FontFamily::Proportional).or_default();
        let insert_idx = usize::from(primary_path.is_some());
        prop.insert(insert_idx, JAPANESE_FONT_NAME.to_owned());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .push(JAPANESE_FONT_NAME.to_owned());
        if primary_path.is_none() {
            primary_path = Some(font_path);
        }
    }

    ctx.set_fonts(fonts);
    primary_path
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
