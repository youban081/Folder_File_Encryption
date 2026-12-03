//! Authentication screens (initial setup, unlock, recovery) and Recovery Key modal.

use std::path::{Path, PathBuf};

use egui::{Align, Color32, Frame, Layout, RichText, Stroke, TextEdit};
use zeroize::Zeroize;

/// Minimum recommended password length for initial setup and recovery reset.
const MIN_PASSWORD_LEN: usize = 8;

/// Actions emitted by the authentication UI back to `FfenApp`.
#[derive(Debug)]
pub enum AuthAction {
    Initialize {
        master_password: String,
    },
    Unlock {
        master_password: String,
    },
    Recover {
        recovery_key: String,
        new_master_password: String,
    },
    ImportBackup {
        src_path: PathBuf,
    },
}

/// Holds transient authentication form inputs and recovery-key modal state.
///
/// All secret buffers are zeroized immediately after submission and on [`Drop`].
#[derive(Default)]
pub struct AuthState {
    password_input: String,
    confirm_input: String,
    recovery_key_input: String,
    show_password: bool,
    recovery_mode: bool,
    validation_error: Option<String>,

    // One-time Recovery Key modal shown after KeystoreInitialized.
    modal_recovery_key: Option<String>,
    modal_confirmed: bool,
    modal_clipboard_status: Option<(bool, String)>,
}

impl Drop for AuthState {
    fn drop(&mut self) {
        self.clear_secret_inputs();
        self.clear_modal_recovery_key();
    }
}

impl AuthState {
    /// Zeroizes all password and recovery-key input buffers immediately.
    pub fn clear_secret_inputs(&mut self) {
        self.password_input.zeroize();
        self.password_input.clear();
        self.confirm_input.zeroize();
        self.confirm_input.clear();
        self.recovery_key_input.zeroize();
        self.recovery_key_input.clear();
    }

    /// Zeroizes and clears the one-time recovery key modal state.
    pub fn clear_modal_recovery_key(&mut self) {
        if let Some(mut key) = self.modal_recovery_key.take() {
            key.zeroize();
        }
        self.modal_confirmed = false;
        self.modal_clipboard_status = None;
    }

    /// Opens the one-time Recovery Key modal after keystore initialization.
    pub fn open_recovery_key_modal(&mut self, recovery_key: String) {
        self.clear_modal_recovery_key();
        self.modal_recovery_key = Some(recovery_key);
        self.modal_confirmed = false;
        self.modal_clipboard_status = None;
    }

    /// Returns `true` if the one-time Recovery Key modal is currently displayed.
    pub fn is_recovery_modal_open(&self) -> bool {
        self.modal_recovery_key.is_some()
    }

    /// Sets an inline authentication error message (e.g. from `WorkerEvent::Error`).
    pub fn set_error(&mut self, message: String) {
        self.validation_error = Some(message);
    }

    /// Clears any inline authentication error message.
    pub fn clear_error(&mut self) {
        self.validation_error = None;
    }

    /// Resets transient form state when transitioning to locked state.
    pub fn on_locked(&mut self) {
        self.clear_secret_inputs();
        self.recovery_mode = false;
        self.validation_error = None;
    }

    /// Renders the locked / first-run authentication screen centered in the window.
    pub fn show_auth_screen(
        &mut self,
        ctx: &egui::Context,
        keystore_exists: bool,
        keystore_path: &Path,
        busy: bool,
        busy_label: &str,
    ) -> Option<AuthAction> {
        let mut action = None;

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(48.0);

                ui.label(
                    RichText::new("ffen")
                        .size(34.0)
                        .strong()
                        .color(Color32::from_rgb(45, 212, 191)),
                );
                ui.label(
                    RichText::new("다중 중첩 파일/폴더 암호화 & 자동 키 관리(KMS)")
                        .size(13.5)
                        .color(Color32::from_rgb(156, 163, 175)),
                );

                ui.add_space(24.0);

                Frame::new()
                    .fill(Color32::from_rgb(22, 27, 37))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(46, 56, 74)))
                    .corner_radius(egui::CornerRadius::same(12))
                    .inner_margin(egui::Margin::same(24))
                    .show(ui, |ui| {
                        ui.set_width(440.0);

                        if !keystore_exists {
                            action = self.render_setup_form(ui, busy);
                        } else if self.recovery_mode {
                            action = self.render_recovery_form(ui, busy);
                        } else {
                            action = self.render_unlock_form(ui, busy);
                        }

                        if let Some(err) = &self.validation_error {
                            ui.add_space(10.0);
                            Frame::new()
                                .fill(Color32::from_rgb(65, 24, 30))
                                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(220, 76, 86)))
                                .corner_radius(egui::CornerRadius::same(6))
                                .inner_margin(egui::Margin::same(8))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(
                                        RichText::new(err)
                                            .size(12.5)
                                            .color(Color32::from_rgb(254, 202, 202)),
                                    );
                                });
                        }

                        if busy {
                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                ui.spinner();
                                let text = if busy_label.is_empty() {
                                    "처리 중..."
                                } else {
                                    busy_label
                                };
                                ui.label(
                                    RichText::new(text)
                                        .color(Color32::from_rgb(148, 163, 184)),
                                );
                            });
                        }

                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(6.0);
                        ui.with_layout(Layout::top_down(Align::Center), |ui| {
                            if ui
                                .add_enabled(
                                    !busy,
                                    egui::Button::new(
                                        RichText::new("백업 Keystore 가져오기")
                                            .size(12.5)
                                            .color(Color32::from_rgb(148, 163, 184)),
                                    ),
                                )
                                .on_hover_text(
                                    "기존에 백업해 둔 keystore.ffen.db 파일을 불러옵니다.",
                                )
                                .clicked()
                            {
                                if let Some(src_path) = rfd::FileDialog::new()
                                    .add_filter("ffen Keystore", &["db"])
                                    .pick_file()
                                {
                                    self.clear_secret_inputs();
                                    self.validation_error = None;
                                    self.recovery_mode = false;
                                    action = Some(AuthAction::ImportBackup { src_path });
                                }
                            }
                        });
                    });

                ui.add_space(16.0);
                ui.label(
                    RichText::new(format!("키 저장소 경로: {}", keystore_path.display()))
                        .size(11.5)
                        .color(Color32::from_rgb(107, 114, 128)),
                );
            });
        });

        action
    }

    fn render_setup_form(&mut self, ui: &mut egui::Ui, busy: bool) -> Option<AuthAction> {
        let mut action = None;

        ui.label(
            RichText::new("마스터 비밀번호 초기 설정")
                .size(18.0)
                .strong()
                .color(Color32::WHITE),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "최초 실행입니다. 모든 파일/폴더 암호화 키를 안전하게 보호할 마스터 비밀번호를 설정하세요. (최소 8자 이상)",
            )
            .size(12.5)
            .color(Color32::from_rgb(156, 163, 175)),
        );
        ui.add_space(14.0);

        ui.label("마스터 비밀번호");
        ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.password_input)
                .password(!self.show_password)
                .hint_text("8자 이상의 강력한 비밀번호")
                .desired_width(f32::INFINITY),
        );

        ui.add_space(8.0);
        ui.label("마스터 비밀번호 확인");
        let confirm_resp = ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.confirm_input)
                .password(!self.show_password)
                .hint_text("비밀번호를 다시 입력하세요")
                .desired_width(f32::INFINITY),
        );

        ui.add_space(6.0);
        ui.checkbox(&mut self.show_password, "비밀번호 표시");

        ui.add_space(12.0);
        let enter_pressed =
            confirm_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        let submit_clicked = ui
            .add_enabled(
                !busy,
                egui::Button::new(
                    RichText::new("키 저장소 생성 및 시작")
                        .strong()
                        .color(Color32::from_rgb(10, 20, 24)),
                )
                .fill(Color32::from_rgb(45, 212, 191))
                .min_size(egui::vec2(ui.available_width(), 36.0)),
            )
            .clicked();

        if (submit_clicked || enter_pressed) && !busy {
            if self.password_input.chars().count() < MIN_PASSWORD_LEN {
                self.validation_error = Some(format!(
                    "마스터 비밀번호는 최소 {MIN_PASSWORD_LEN}자 이상이어야 합니다."
                ));
            } else if self.password_input != self.confirm_input {
                self.validation_error = Some("비밀번호와 비밀번호 확인이 일치하지 않습니다.".into());
            } else {
                self.validation_error = None;
                let pw = std::mem::take(&mut self.password_input);
                self.clear_secret_inputs();
                action = Some(AuthAction::Initialize {
                    master_password: pw,
                });
            }
        }

        action
    }

    fn render_unlock_form(&mut self, ui: &mut egui::Ui, busy: bool) -> Option<AuthAction> {
        let mut action = None;

        ui.label(
            RichText::new("볼트 잠금 해제")
                .size(18.0)
                .strong()
                .color(Color32::WHITE),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new("암호화된 키 저장소를 잠금 해제하려면 마스터 비밀번호를 입력하세요.")
                .size(12.5)
                .color(Color32::from_rgb(156, 163, 175)),
        );
        ui.add_space(14.0);

        ui.label("마스터 비밀번호");
        let pw_resp = ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.password_input)
                .password(!self.show_password)
                .hint_text("마스터 비밀번호 입력 후 Enter")
                .desired_width(f32::INFINITY),
        );

        ui.add_space(6.0);
        ui.checkbox(&mut self.show_password, "비밀번호 표시");

        ui.add_space(12.0);
        let enter_pressed =
            pw_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        let submit_clicked = ui
            .add_enabled(
                !busy,
                egui::Button::new(
                    RichText::new("잠금 해제")
                        .strong()
                        .color(Color32::from_rgb(10, 20, 24)),
                )
                .fill(Color32::from_rgb(45, 212, 191))
                .min_size(egui::vec2(ui.available_width(), 36.0)),
            )
            .clicked();

        if (submit_clicked || enter_pressed) && !busy {
            if self.password_input.is_empty() {
                self.validation_error = Some("마스터 비밀번호를 입력하세요.".into());
            } else {
                self.validation_error = None;
                let pw = std::mem::take(&mut self.password_input);
                self.clear_secret_inputs();
                action = Some(AuthAction::Unlock {
                    master_password: pw,
                });
            }
        }

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(4.0);
        ui.with_layout(Layout::top_down(Align::Center), |ui| {
            if ui
                .add_enabled(
                    !busy,
                    egui::Button::new(
                        RichText::new("복구 키로 비밀번호 재설정")
                            .size(12.5)
                            .color(Color32::from_rgb(45, 212, 191)),
                    )
                    .frame(false),
                )
                .clicked()
            {
                self.clear_secret_inputs();
                self.validation_error = None;
                self.recovery_mode = true;
            }
        });

        action
    }

    fn render_recovery_form(&mut self, ui: &mut egui::Ui, busy: bool) -> Option<AuthAction> {
        let mut action = None;

        ui.label(
            RichText::new("복구 키로 비밀번호 재설정")
                .size(18.0)
                .strong()
                .color(Color32::WHITE),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(
                "최초 설정 시 백업한 256비트 복구 키를 입력하고 새 마스터 비밀번호를 지정하세요.",
            )
            .size(12.5)
            .color(Color32::from_rgb(156, 163, 175)),
        );
        ui.add_space(12.0);

        ui.label("복구 키 (Recovery Key)");
        ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.recovery_key_input)
                .font(egui::TextStyle::Monospace)
                .hint_text("XXXXXXXX-XXXXXXXX-...")
                .desired_width(f32::INFINITY),
        );

        ui.add_space(8.0);
        ui.label("새 마스터 비밀번호");
        ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.password_input)
                .password(!self.show_password)
                .hint_text("8자 이상의 새 비밀번호")
                .desired_width(f32::INFINITY),
        );

        ui.add_space(8.0);
        ui.label("새 마스터 비밀번호 확인");
        let confirm_resp = ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.confirm_input)
                .password(!self.show_password)
                .hint_text("새 비밀번호를 다시 입력하세요")
                .desired_width(f32::INFINITY),
        );

        ui.add_space(6.0);
        ui.checkbox(&mut self.show_password, "비밀번호 표시");

        ui.add_space(12.0);
        let enter_pressed =
            confirm_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        let submit_clicked = ui
            .add_enabled(
                !busy,
                egui::Button::new(
                    RichText::new("복구 및 비밀번호 재설정")
                        .strong()
                        .color(Color32::from_rgb(10, 20, 24)),
                )
                .fill(Color32::from_rgb(245, 158, 11))
                .min_size(egui::vec2(ui.available_width(), 36.0)),
            )
            .clicked();

        if (submit_clicked || enter_pressed) && !busy {
            if self.recovery_key_input.trim().is_empty() {
                self.validation_error = Some("복구 키를 입력하세요.".into());
            } else if self.password_input.chars().count() < MIN_PASSWORD_LEN {
                self.validation_error = Some(format!(
                    "새 마스터 비밀번호는 최소 {MIN_PASSWORD_LEN}자 이상이어야 합니다."
                ));
            } else if self.password_input != self.confirm_input {
                self.validation_error = Some("새 비밀번호와 확인 입력이 일치하지 않습니다.".into());
            } else {
                self.validation_error = None;
                let rk = std::mem::take(&mut self.recovery_key_input);
                let pw = std::mem::take(&mut self.password_input);
                self.clear_secret_inputs();
                action = Some(AuthAction::Recover {
                    recovery_key: rk,
                    new_master_password: pw,
                });
            }
        }

        ui.add_space(10.0);
        ui.separator();
        ui.add_space(4.0);
        ui.with_layout(Layout::top_down(Align::Center), |ui| {
            if ui
                .add_enabled(
                    !busy,
                    egui::Button::new(
                        RichText::new("비밀번호 잠금 해제로 돌아가기")
                            .size(12.5)
                            .color(Color32::from_rgb(148, 163, 184)),
                    )
                    .frame(false),
                )
                .clicked()
            {
                self.clear_secret_inputs();
                self.validation_error = None;
                self.recovery_mode = false;
            }
        });

        action
    }

    /// Renders the mandatory one-time Recovery Key backup modal when open.
    pub fn show_recovery_key_modal(&mut self, ctx: &egui::Context) {
        let Some(recovery_key) = self.modal_recovery_key.clone() else {
            return;
        };

        let mut should_close = false;

        egui::Window::new("복구 키(Recovery Key) 백업 필수")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .fixed_size(egui::vec2(560.0, 290.0))
            .show(ctx, |ui| {
                Frame::new()
                    .fill(Color32::from_rgb(66, 44, 16))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(245, 158, 11)))
                    .corner_radius(egui::CornerRadius::same(6))
                    .inner_margin(egui::Margin::same(10))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new(
                                "주의: 이 복구 키는 지금 단 한 번만 표시됩니다. 마스터 비밀번호를 분실했을 때 키 저장소를 복구할 수 있는 유일한 수단이므로 안전한 곳에 보관하세요.",
                            )
                            .size(12.5)
                            .color(Color32::from_rgb(254, 243, 199)),
                        );
                    });

                ui.add_space(12.0);

                Frame::new()
                    .fill(Color32::from_rgb(12, 15, 21))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(45, 212, 191)))
                    .corner_radius(egui::CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        let mut display_key = recovery_key.clone();
                        ui.add(
                            TextEdit::multiline(&mut display_key)
                                .font(egui::TextStyle::Monospace)
                                .desired_rows(2)
                                .desired_width(f32::INFINITY)
                                .interactive(true),
                        );
                        display_key.zeroize();
                    });

                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("클립보드에 복사")
                                    .strong()
                                    .color(Color32::from_rgb(10, 20, 24)),
                            )
                            .fill(Color32::from_rgb(45, 212, 191)),
                        )
                        .clicked()
                    {
                        match arboard::Clipboard::new()
                            .and_then(|mut cb| cb.set_text(recovery_key.clone()))
                        {
                            Ok(()) => {
                                self.modal_clipboard_status =
                                    Some((true, "복구 키가 클립보드에 복사되었습니다.".into()));
                            }
                            Err(e) => {
                                self.modal_clipboard_status =
                                    Some((false, format!("클립보드 복사 실패: {e}")));
                            }
                        }
                    }

                    if let Some((ok, msg)) = &self.modal_clipboard_status {
                        let color = if *ok {
                            Color32::from_rgb(52, 211, 153)
                        } else {
                            Color32::from_rgb(248, 113, 113)
                        };
                        ui.label(RichText::new(msg).size(12.5).color(color));
                    }
                });

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);

                ui.checkbox(
                    &mut self.modal_confirmed,
                    "복구 키를 안전한 곳에 백업했음을 확인합니다.",
                );

                ui.add_space(10.0);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            self.modal_confirmed,
                            egui::Button::new(RichText::new("확인 및 닫기").strong())
                                .min_size(egui::vec2(120.0, 32.0)),
                        )
                        .clicked()
                    {
                        should_close = true;
                    }
                });
            });

        if should_close {
            self.clear_modal_recovery_key();
        }
    }
}
