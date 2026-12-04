#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;

use ffen::config::AppConfig;
use ffen::ui::i18n::app_window_title;
use ffen::ui::tray::build_app_icon_rgba;
use ffen::ui::{configure_fonts_for_language, configure_theme_with_options, FfenApp};
use ffen::worker::WorkerHandle;

fn main() -> eframe::Result {
    let initial_cfg = AppConfig::load(&AppConfig::default_path());
    let initial_lang = initial_cfg.language;
    let initial_theme = initial_cfg.theme;
    let initial_scale = initial_cfg.effective_font_scale();
    let (icon_rgba, icon_w, icon_h) = build_app_icon_rgba();
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(app_window_title(initial_lang))
            .with_icon(Arc::new(egui::IconData {
                rgba: icon_rgba,
                width: icon_w,
                height: icon_h,
            }))
            .with_inner_size([960.0, 720.0])
            .with_min_inner_size([760.0, 560.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };

    eframe::run_native(
        "ffen",
        native_options,
        Box::new(move |cc| {
            let loaded_font = configure_fonts_for_language(&cc.egui_ctx, initial_lang);
            configure_theme_with_options(&cc.egui_ctx, initial_theme, initial_scale);

            let repaint_ctx = cc.egui_ctx.clone();
            let repaint_cb: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                repaint_ctx.request_repaint();
            });
            let worker = WorkerHandle::spawn(Some(Arc::clone(&repaint_cb)));

            Ok(Box::new(FfenApp::new(
                worker,
                loaded_font,
                Some(repaint_cb),
            )))
        }),
    )
}
