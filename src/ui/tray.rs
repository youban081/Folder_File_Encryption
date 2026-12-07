//! System tray integration using `tray-icon` with an in-memory procedural icon.

use std::sync::Arc;

use crossbeam_channel::{unbounded, Receiver};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::ui::i18n::{app_window_title, tr, Language};

/// Actions triggered by user interaction with the system tray icon or menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Show,
    QuickLock,
    Quit,
}

/// Wrapper around `tray_icon::TrayIcon` and its event channel.
pub struct SystemTray {
    tray_icon: TrayIcon,
    show_item: MenuItem,
    lock_item: MenuItem,
    quit_item: MenuItem,
    rx: Receiver<TrayAction>,
}

impl Drop for SystemTray {
    fn drop(&mut self) {
        MenuEvent::set_event_handler(None);
        TrayIconEvent::set_event_handler(None::<fn(TrayIconEvent)>);
    }
}

impl SystemTray {
    /// Initializes the system tray icon and context menu without a wake-up callback.
    ///
    /// Returns an `Err(String)` if the OS tray cannot be initialized so the GUI can
    /// log a warning and continue running without panicking.
    pub fn new() -> Result<Self, String> {
        Self::new_with_callback(None)
    }

    /// Initializes the system tray icon and context menu, invoking `on_event` whenever
    /// a tray click or menu selection occurs (e.g. to trigger `egui::Context::request_repaint()`).
    pub fn new_with_callback(
        on_event: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<Self, String> {
        Self::new_with_callback_and_lang(on_event, Language::Korean)
    }

    /// Initializes a localized system tray icon and context menu for `lang`.
    pub fn new_with_callback_and_lang(
        on_event: Option<Arc<dyn Fn() + Send + Sync>>,
        lang: Language,
    ) -> Result<Self, String> {
        let menu = Menu::new();

        let show_item = MenuItem::new(
            tr(lang, "창 열기", "Show Window", "ウィンドウを表示"),
            true,
            None,
        );
        let lock_item = MenuItem::new(
            tr(lang, "빠른 잠금", "Quick Lock", "クイックロック"),
            true,
            None,
        );
        let separator = PredefinedMenuItem::separator();
        let quit_item = MenuItem::new(tr(lang, "종료", "Quit", "終了"), true, None);

        let show_id = show_item.id().clone();
        let lock_id = lock_item.id().clone();
        let quit_id = quit_item.id().clone();

        menu.append(&show_item)
            .map_err(|e| format!("Failed to add Show menu item: {e}"))?;
        menu.append(&lock_item)
            .map_err(|e| format!("Failed to add Quick Lock menu item: {e}"))?;
        menu.append(&separator)
            .map_err(|e| format!("Failed to add menu separator: {e}"))?;
        menu.append(&quit_item)
            .map_err(|e| format!("Failed to add Quit menu item: {e}"))?;

        let icon = build_procedural_icon()?;

        let tray_icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(app_window_title(lang))
            .with_icon(icon)
            .build()
            .map_err(|e| format!("Failed to build system tray icon: {e}"))?;

        let (tx, rx) = unbounded::<TrayAction>();

        let menu_tx = tx.clone();
        let menu_cb = on_event.clone();
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            let action = if event.id == show_id {
                Some(TrayAction::Show)
            } else if event.id == lock_id {
                Some(TrayAction::QuickLock)
            } else if event.id == quit_id {
                Some(TrayAction::Quit)
            } else {
                None
            };
            if let Some(action) = action {
                let _ = menu_tx.send(action);
                if let Some(cb) = &menu_cb {
                    cb();
                }
            }
        })));

        let icon_tx = tx;
        let icon_cb = on_event;
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let _ = icon_tx.send(TrayAction::Show);
                if let Some(cb) = &icon_cb {
                    cb();
                }
            }
        }));

        Ok(Self {
            tray_icon,
            show_item,
            lock_item,
            quit_item,
            rx,
        })
    }

    /// Updates tray menu item labels and icon tooltip when the user switches UI language.
    pub fn set_language(&self, lang: Language) {
        self.show_item
            .set_text(tr(lang, "창 열기", "Show Window", "ウィンドウを表示"));
        self.lock_item
            .set_text(tr(lang, "빠른 잠금", "Quick Lock", "クイックロック"));
        self.quit_item.set_text(tr(lang, "종료", "Quit", "終了"));
        let _ = self.tray_icon.set_tooltip(Some(app_window_title(lang)));
    }

    /// Drains pending tray menu and tray icon events without blocking.
    pub fn poll_events(&self) -> Vec<TrayAction> {
        self.rx.try_iter().collect()
    }
}

/// Generates a 32x32 RGBA padlock-on-shield icon buffer procedurally in memory
/// so both the OS window titlebar/taskbar and system tray share one consistent icon.
pub fn build_app_icon_rgba() -> (Vec<u8>, u32, u32) {
    const SIZE: usize = 32;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];

    let set_px = |buf: &mut [u8], x: usize, y: usize, color: [u8; 4]| {
        if x < SIZE && y < SIZE {
            let idx = (y * SIZE + x) * 4;
            buf[idx..idx + 4].copy_from_slice(&color);
        }
    };

    let bg = [18, 28, 42, 255];
    let border = [45, 212, 191, 255];
    let lock_body = [45, 212, 191, 255];
    let shackle = [204, 251, 241, 255];
    let keyhole = [15, 23, 36, 255];

    // Draw rounded square badge background + 2px teal border.
    for y in 0..SIZE {
        for x in 0..SIZE {
            let dx = if x < 6 {
                6 - x
            } else if x >= SIZE - 6 {
                x - (SIZE - 7)
            } else {
                0
            };
            let dy = if y < 6 {
                6 - y
            } else if y >= SIZE - 6 {
                y - (SIZE - 7)
            } else {
                0
            };
            let dist_sq = dx * dx + dy * dy;
            if dist_sq <= 36 {
                let is_border = x <= 1
                    || x >= SIZE - 2
                    || y <= 1
                    || y >= SIZE - 2
                    || (20..=36).contains(&dist_sq);
                set_px(&mut rgba, x, y, if is_border { border } else { bg });
            }
        }
    }

    // Draw padlock shackle (arch from y=7..15, x=11..21).
    for y in 7..15 {
        for x in 11..21 {
            let cx = x as isize - 16;
            let cy = y as isize - 12;
            let r_sq = cx * cx + cy * cy;
            if y < 12 {
                if (12..=28).contains(&r_sq) {
                    set_px(&mut rgba, x, y, shackle);
                }
            } else if x == 11 || x == 12 || x == 19 || x == 20 {
                set_px(&mut rgba, x, y, shackle);
            }
        }
    }

    // Draw padlock body (x=9..23, y=14..25).
    for y in 14..25 {
        for x in 9..23 {
            let corner = (x == 9 || x == 22) && (y == 14 || y == 24);
            if !corner {
                set_px(&mut rgba, x, y, lock_body);
            }
        }
    }

    // Draw keyhole in center of padlock body.
    for y in 17..23 {
        for x in 14..18 {
            if (y == 17 || y == 18 || y == 19) || (x == 15 || x == 16) {
                set_px(&mut rgba, x, y, keyhole);
            }
        }
    }

    (rgba, SIZE as u32, SIZE as u32)
}

fn build_procedural_icon() -> Result<Icon, String> {
    let (rgba, width, height) = build_app_icon_rgba();
    Icon::from_rgba(rgba, width, height)
        .map_err(|e| format!("Failed to construct procedural tray icon: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn procedural_icon_builds_cleanly() {
        let icon = build_procedural_icon();
        assert!(icon.is_ok(), "procedural 32x32 icon should build cleanly");
    }
}
