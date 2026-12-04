//! `egui`/`eframe` GUI components, drag-and-drop area, modals, progress view, and tray integration.

pub mod app;
pub mod auth;
pub mod fonts;
pub mod i18n;
pub mod manual;
pub mod tray;

pub use app::{AutoLockTimeout, FfenApp};
pub use fonts::{
    configure_fonts_for_language, configure_korean_fonts, configure_theme,
    configure_theme_with_options,
};
