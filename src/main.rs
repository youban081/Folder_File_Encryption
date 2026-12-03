#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;

use ffen::config::AppConfig;
use ffen::ui::i18n::app_window_title;
use ffen::ui::{configure_fonts_for_language, configure_theme, FfenApp};
use ffen::worker::WorkerHandle;

fn main() -> eframe::Result {
    let initial_lang = AppConfig::load(&AppConfig::default_path()).language;
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(app_window_title(initial_lang))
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
            configure_theme(&cc.egui_ctx);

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
