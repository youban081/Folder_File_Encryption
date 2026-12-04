#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::sync::Arc;

use ffen::config::AppConfig;
use ffen::ui::i18n::app_window_title;
use ffen::ui::tray::build_app_icon_rgba;
use ffen::ui::{configure_fonts_for_language, configure_theme_with_options, FfenApp};
use ffen::worker::WorkerHandle;

fn main() -> eframe::Result {
    let smoke = std::env::args().any(|arg| arg == "--smoke-test");
    let smoke_root =
        smoke.then(|| std::env::temp_dir().join(format!("ffen_smoke_{}", uuid::Uuid::new_v4())));
    let config_path = smoke_root
        .as_ref()
        .map(|p| p.join("config.json"))
        .unwrap_or_else(AppConfig::default_path);
    let keystore_path = smoke_root
        .as_ref()
        .map(|p| p.join("keys.db"))
        .unwrap_or_else(ffen::keystore::Keystore::default_path);
    let initial_cfg = AppConfig::load(&config_path);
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

    let result = eframe::run_native(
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

            let app = FfenApp::new_with_storage(
                worker,
                loaded_font,
                Some(repaint_cb),
                config_path,
                keystore_path,
            );
            if smoke {
                Ok(Box::new(SmokeApp { app, frames: 0 }))
            } else {
                Ok(Box::new(app))
            }
        }),
    );
    if let Some(root) = smoke_root {
        let _ = std::fs::remove_dir_all(root);
    }
    result
}

struct SmokeApp {
    app: FfenApp,
    frames: u8,
}
impl eframe::App for SmokeApp {
    fn logic(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        self.app.logic(ctx, frame);
    }
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame) {
        self.app.ui(ui, frame);
        self.frames += 1;
        if self.frames >= 3 {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            ui.ctx().request_repaint();
        }
    }
    fn on_exit(&mut self, gl: Option<&eframe::glow::Context>) {
        self.app.on_exit(gl);
    }
}
