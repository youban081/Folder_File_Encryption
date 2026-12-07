//! Authentication screens (initial setup, unlock, recovery) and Recovery Key modal.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use egui::{Align, Color32, Frame, Layout, RichText, Stroke, TextEdit};
use zeroize::{Zeroize, Zeroizing};

use crate::ui::fonts::ThemePalette;
use crate::ui::i18n::{tr, Language};

/// Minimum recommended password length for initial setup and recovery reset.
pub(crate) const MIN_PASSWORD_LEN: usize = 8;

/// Duration before a copied recovery key is automatically cleared from the OS clipboard.
const RECOVERY_CLIPBOARD_TTL: Duration = Duration::from_secs(30);

/// Monotonic generation counter so repeated copies reset the 30-second clipboard clear timer.
static CLIPBOARD_CLEAR_GEN: AtomicU64 = AtomicU64::new(0);

/// Tracks the last copied recovery key so lock/exit can clear it from the clipboard immediately.
static LAST_COPIED_RECOVERY_KEY: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

/// Actions emitted by the authentication UI back to `FfenApp`.
pub enum AuthAction {
    Initialize {
        master_password: Zeroizing<String>,
    },
    Unlock {
        master_password: Zeroizing<String>,
    },
    Recover {
        recovery_key: Zeroizing<String>,
        new_master_password: Zeroizing<String>,
    },
    ImportAuthenticatedBackup {
        src_path: PathBuf,
        master_password: Zeroizing<String>,
    },
}

impl std::fmt::Debug for AuthAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Initialize { .. } => f
                .debug_struct("Initialize")
                .field("master_password", &"[REDACTED]")
                .finish(),
            Self::Unlock { .. } => f
                .debug_struct("Unlock")
                .field("master_password", &"[REDACTED]")
                .finish(),
            Self::Recover { .. } => f
                .debug_struct("Recover")
                .field("recovery_key", &"[REDACTED]")
                .field("new_master_password", &"[REDACTED]")
                .finish(),
            Self::ImportAuthenticatedBackup { src_path, .. } => f
                .debug_struct("ImportAuthenticatedBackup")
                .field("src_path", src_path)
                .field("master_password", &"[REDACTED]")
                .finish(),
        }
    }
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

    // One-time Recovery Key modal shown after KeystoreInitialized or RecoveryKeyRotated.
    modal_recovery_key: Option<String>,
    modal_confirmed: bool,
    modal_clipboard_status: Option<(bool, String)>,
    modal_clipboard_copied_at: Option<Instant>,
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
        self.modal_clipboard_copied_at = None;
    }

    /// Opens the one-time Recovery Key modal after keystore initialization or rotation.
    pub fn open_recovery_key_modal(&mut self, recovery_key: String) {
        self.clear_modal_recovery_key();
        self.modal_recovery_key = Some(recovery_key);
        self.modal_confirmed = false;
        self.modal_clipboard_status = None;
        self.modal_clipboard_copied_at = None;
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

    /// Resets transient form state when transitioning to locked state, zeroizing secrets,
    /// closing the recovery key modal so it never leaks over the lock screen, and clearing
    /// any copied recovery key from the clipboard.
    pub fn on_locked(&mut self) {
        self.clear_secret_inputs();
        self.clear_modal_recovery_key();
        self.show_password = false;
        self.recovery_mode = false;
        self.validation_error = None;
        clear_recovery_clipboard_now();
    }

    /// Renders the locked / first-run authentication screen centered in the window.
    ///
    /// Returns `(optional_action, language_changed)`.
    pub fn show_auth_screen(
        &mut self,
        ctx: &egui::Context,
        keystore_exists: bool,
        keystore_path: &Path,
        busy: bool,
        busy_label: &str,
        language: &mut Language,
    ) -> (Option<AuthAction>, bool) {
        let mut action = None;
        let mut lang_changed = false;
        let lang = *language;

        egui::Area::new(egui::Id::unique("auth_root")).order(egui::Order::Background).fixed_pos(ctx.content_rect().min).show(ctx, |ui| {
 ui.set_min_size(ctx.content_rect().size());
            // Top-right compact language switcher on the lock/setup screen.
            ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                egui::ComboBox::from_id_salt("auth_language_selector")
                    .selected_text(format!("{} ({})", language.native_name(), language.code()))
                    .width(130.0)
                    .show_ui(ui, |ui| {
                        for option in Language::ALL {
                            if ui
                                .selectable_value(
                                    language,
                                    option,
                                    format!("{} ({})", option.native_name(), option.code()),
                                )
                                .changed()
                            {
                                lang_changed = true;
                            }
                        }
                    });
            });

            ui.vertical_centered(|ui| {
                ui.add_space(28.0);

                ui.label(
                    RichText::new("ffen")
                        .size(34.0)
                        .strong()
                        .color(Color32::from_rgb(45, 212, 191)),
                );
                ui.label(
                    RichText::new(tr(
                        lang,
                        "다중 중첩 파일/폴더 암호화 & 자동 키 관리(KMS)",
                        "Multi-Layer Nested File/Folder Encryption & Auto KMS",
                        "多層入れ子ファイル/フォルダ暗号化 & 自動鍵管理(KMS)",
                    ))
                    .size(13.5)
                    .color(Color32::from_rgb(156, 163, 175)),
                );

                ui.add_space(24.0);

                let pal = ThemePalette::for_ctx(ctx);
                Frame::new()
                    .fill(pal.card_bg)
                    .stroke(Stroke::new(1.0_f32, pal.card_stroke))
                    .corner_radius(egui::CornerRadius::same(12))
                    .inner_margin(egui::Margin::same(24))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width().min(440.0));

                        if !keystore_exists {
                            action = self.render_setup_form(ui, busy, lang);
                        } else if self.recovery_mode {
                            action = self.render_recovery_form(ui, busy, lang);
                        } else {
                            action = self.render_unlock_form(ui, busy, lang);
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
                                    tr(lang, "처리 중...", "Processing...", "処理中...")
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
                            if !self.recovery_mode
                                && ui
                                    .add_enabled(
                                        !busy,
                                        egui::Button::new(
                                            RichText::new(tr(
                                                lang,
                                                "백업 Keystore 가져오기",
                                                "Import Backup Keystore",
                                                "バックアップKeystoreをインポート",
                                            ))
                                            .size(12.5)
                                            .color(pal.text_secondary),
                                        ),
                                    )
                                    .on_hover_text(tr(
                                        lang,
                                        "백업의 마스터 비밀번호를 입력한 뒤 가져오세요. 기존 저장소는 별도 사본으로 보존됩니다.",
                                        "Enter the backup master password before importing. The existing keystore is retained in a separate copy.",
                                        "バックアップのマスターパスワードを入力してから取り込んでください。既存のキーストアは別のコピーとして保存されます。",
                                    ))
                                    .clicked()
                            {
                                if self.password_input.is_empty() {
                                    self.validation_error = Some(tr(lang, "가져오기 전에 백업의 마스터 비밀번호를 입력하세요.", "Enter the backup master password before importing.", "取り込む前にバックアップのマスターパスワードを入力してください。").to_string());
                                } else if let Some(src_path) = rfd::FileDialog::new()
                                    .add_filter("ffen Keystore", &["db"])
                                    .pick_file()
                                {
                                    let master_password = Zeroizing::new(std::mem::take(&mut self.password_input));
                                    self.clear_secret_inputs();
                                    self.validation_error = None;
                                    self.recovery_mode = false;
                                    action = Some(AuthAction::ImportAuthenticatedBackup { src_path, master_password });
                                }
                            }
                        });
                    });

                ui.add_space(16.0);
                ui.label(
                    RichText::new(format!(
                        "{}: {}",
                        tr(lang, "키 저장소 경로", "Keystore path", "キーストアのパス"),
                        keystore_path.display()
                    ))
                    .size(11.5)
                    .color(Color32::from_rgb(107, 114, 128)),
                );
            });
        });

        (action, lang_changed)
    }

    fn render_setup_form(
        &mut self,
        ui: &mut egui::Ui,
        busy: bool,
        lang: Language,
    ) -> Option<AuthAction> {
        let mut action = None;

        let pal = ThemePalette::for_ctx(ui.ctx());
        ui.label(
            RichText::new(tr(
                lang,
                "마스터 비밀번호 초기 설정",
                "Initial Master Password Setup",
                "マスターパスワードの初期設定",
            ))
            .size(18.0)
            .strong()
            .color(pal.text_primary),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(tr(
                lang,
                "최초 실행입니다. 모든 파일/폴더 암호화 키를 안전하게 보호할 마스터 비밀번호를 설정하세요. (최소 8자 이상)",
                "First-time setup. Choose a master password to protect all encryption keys. (Minimum 8 characters)",
                "初回起動です。すべての暗号化鍵を安全に保護するマスターパスワードを設定してください。（8文字以上）",
            ))
            .size(12.5)
            .color(pal.text_secondary),
        );
        ui.add_space(14.0);

        ui.label(tr(
            lang,
            "마스터 비밀번호",
            "Master Password",
            "マスターパスワード",
        ));
        ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.password_input)
                .password(!self.show_password)
                .hint_text(tr(
                    lang,
                    "8자 이상의 강력한 비밀번호",
                    "Strong password (8+ characters)",
                    "8文字以上の強力なパスワード",
                ))
                .desired_width(f32::INFINITY),
        );

        ui.add_space(4.0);
        render_password_strength_bar(ui, &self.password_input, lang);
        ui.add_space(6.0);
        ui.label(tr(
            lang,
            "마스터 비밀번호 확인",
            "Confirm Master Password",
            "マスターパスワード（確認）",
        ));
        let confirm_resp = ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.confirm_input)
                .password(!self.show_password)
                .hint_text(tr(
                    lang,
                    "비밀번호를 다시 입력하세요",
                    "Re-enter your password",
                    "パスワードをもう一度入力してください",
                ))
                .desired_width(f32::INFINITY),
        );

        ui.add_space(6.0);
        ui.checkbox(
            &mut self.show_password,
            tr(lang, "비밀번호 표시", "Show password", "パスワードを表示"),
        );

        ui.add_space(12.0);
        let enter_pressed =
            confirm_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        let submit_clicked = ui
            .add_enabled(
                !busy,
                egui::Button::new(
                    RichText::new(tr(
                        lang,
                        "키 저장소 생성 및 시작",
                        "Create Keystore & Start",
                        "キーストアを作成して開始",
                    ))
                    .strong()
                    .color(Color32::from_rgb(10, 20, 24)),
                )
                .fill(Color32::from_rgb(45, 212, 191))
                .min_size(egui::vec2(ui.available_width(), 36.0)),
            )
            .clicked();

        if (submit_clicked || enter_pressed) && !busy {
            if self.password_input.chars().count() < MIN_PASSWORD_LEN {
                self.validation_error = Some(match lang {
                    Language::Korean => {
                        format!("마스터 비밀번호는 최소 {MIN_PASSWORD_LEN}자 이상이어야 합니다.")
                    }
                    Language::English => {
                        format!("Master password must be at least {MIN_PASSWORD_LEN} characters.")
                    }
                    Language::Japanese => {
                        format!(
                            "マスターパスワードは{MIN_PASSWORD_LEN}文字以上で入力してください。"
                        )
                    }
                });
            } else if self.password_input != self.confirm_input {
                self.validation_error = Some(
                    tr(
                        lang,
                        "비밀번호와 비밀번호 확인이 일치하지 않습니다.",
                        "Password and confirmation do not match.",
                        "パスワードと確認用パスワードが一致しません。",
                    )
                    .into(),
                );
            } else {
                self.validation_error = None;
                let pw = Zeroizing::new(std::mem::take(&mut self.password_input));
                self.clear_secret_inputs();
                action = Some(AuthAction::Initialize {
                    master_password: pw,
                });
            }
        }

        action
    }

    fn render_unlock_form(
        &mut self,
        ui: &mut egui::Ui,
        busy: bool,
        lang: Language,
    ) -> Option<AuthAction> {
        let mut action = None;

        let pal = ThemePalette::for_ctx(ui.ctx());
        ui.label(
            RichText::new(tr(
                lang,
                "볼트 잠금 해제",
                "Unlock Vault",
                "ボルトのロック解除",
            ))
            .size(18.0)
            .strong()
            .color(pal.text_primary),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(tr(
                lang,
                "암호화된 키 저장소를 잠금 해제하려면 마스터 비밀번호를 입력하세요.",
                "Enter your master password to unlock the encrypted keystore.",
                "暗号化されたキーストアのロックを解除するにはマスターパスワードを入力してください。",
            ))
            .size(12.5)
            .color(pal.text_secondary),
        );
        ui.add_space(14.0);

        ui.label(tr(
            lang,
            "마스터 비밀번호",
            "Master Password",
            "マスターパスワード",
        ));
        let pw_resp = ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.password_input)
                .password(!self.show_password)
                .hint_text(tr(
                    lang,
                    "마스터 비밀번호 입력 후 Enter",
                    "Enter master password and press Enter",
                    "マスターパスワードを入力して Enter",
                ))
                .desired_width(f32::INFINITY),
        );

        ui.add_space(6.0);
        ui.checkbox(
            &mut self.show_password,
            tr(lang, "비밀번호 표시", "Show password", "パスワードを表示"),
        );

        ui.add_space(12.0);
        let enter_pressed = pw_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        let submit_clicked = ui
            .add_enabled(
                !busy,
                egui::Button::new(
                    RichText::new(tr(lang, "잠금 해제", "Unlock", "ロック解除"))
                        .strong()
                        .color(Color32::from_rgb(10, 20, 24)),
                )
                .fill(Color32::from_rgb(45, 212, 191))
                .min_size(egui::vec2(ui.available_width(), 36.0)),
            )
            .clicked();

        if (submit_clicked || enter_pressed) && !busy {
            if self.password_input.is_empty() {
                self.validation_error = Some(
                    tr(
                        lang,
                        "마스터 비밀번호를 입력하세요.",
                        "Please enter your master password.",
                        "マスターパスワードを入力してください。",
                    )
                    .into(),
                );
            } else {
                self.validation_error = None;
                let pw = Zeroizing::new(std::mem::take(&mut self.password_input));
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
                        RichText::new(tr(
                            lang,
                            "복구 키로 비밀번호 재설정",
                            "Reset Password with Recovery Key",
                            "リカバリーキーでパスワードを再設定",
                        ))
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

    fn render_recovery_form(
        &mut self,
        ui: &mut egui::Ui,
        busy: bool,
        lang: Language,
    ) -> Option<AuthAction> {
        let mut action = None;

        let pal = ThemePalette::for_ctx(ui.ctx());
        ui.label(
            RichText::new(tr(
                lang,
                "복구 키로 비밀번호 재설정",
                "Reset Password with Recovery Key",
                "リカバリーキーでパスワードを再設定",
            ))
            .size(18.0)
            .strong()
            .color(pal.text_primary),
        );
        ui.add_space(4.0);
        ui.label(
            RichText::new(tr(
                lang,
                "최초 설정 시 백업한 256비트 복구 키를 입력하고 새 마스터 비밀번호를 지정하세요.",
                "Enter your backed-up 256-bit Recovery Key and choose a new master password.",
                "バックアップした256ビットのリカバリーキーを入力し、新しいマスターパスワードを設定してください。",
            ))
            .size(12.5)
            .color(pal.text_secondary),
        );
        ui.add_space(12.0);

        ui.label(tr(
            lang,
            "복구 키 (Recovery Key)",
            "Recovery Key",
            "リカバリーキー (Recovery Key)",
        ));
        ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.recovery_key_input)
                .font(egui::TextStyle::Monospace)
                .hint_text("XXXXXXXX-XXXXXXXX-...")
                .desired_width(f32::INFINITY),
        );

        ui.add_space(8.0);
        ui.label(tr(
            lang,
            "새 마스터 비밀번호",
            "New Master Password",
            "新しいマスターパスワード",
        ));
        ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.password_input)
                .password(!self.show_password)
                .hint_text(tr(
                    lang,
                    "8자 이상의 새 비밀번호",
                    "New password (8+ characters)",
                    "8文字以上の新しいパスワード",
                ))
                .desired_width(f32::INFINITY),
        );
        render_password_strength_bar(ui, &self.password_input, lang);

        ui.add_space(8.0);
        ui.label(tr(
            lang,
            "새 마스터 비밀번호 확인",
            "Confirm New Master Password",
            "新しいマスターパスワード（確認）",
        ));
        let confirm_resp = ui.add_enabled(
            !busy,
            TextEdit::singleline(&mut self.confirm_input)
                .password(!self.show_password)
                .hint_text(tr(
                    lang,
                    "새 비밀번호를 다시 입력하세요",
                    "Re-enter new password",
                    "新しいパスワードを再入力してください",
                ))
                .desired_width(f32::INFINITY),
        );

        ui.add_space(6.0);
        ui.checkbox(
            &mut self.show_password,
            tr(lang, "비밀번호 표시", "Show password", "パスワードを表示"),
        );

        ui.add_space(12.0);
        let enter_pressed =
            confirm_resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));

        let submit_clicked = ui
            .add_enabled(
                !busy,
                egui::Button::new(
                    RichText::new(tr(
                        lang,
                        "복구 및 비밀번호 재설정",
                        "Recover & Reset Password",
                        "復旧してパスワードを再設定",
                    ))
                    .strong()
                    .color(Color32::from_rgb(10, 20, 24)),
                )
                .fill(Color32::from_rgb(245, 158, 11))
                .min_size(egui::vec2(ui.available_width(), 36.0)),
            )
            .clicked();

        if (submit_clicked || enter_pressed) && !busy {
            if self.recovery_key_input.trim().is_empty() {
                self.validation_error = Some(
                    tr(
                        lang,
                        "복구 키를 입력하세요.",
                        "Please enter your Recovery Key.",
                        "リカバリーキーを入力してください。",
                    )
                    .into(),
                );
            } else if self.password_input.chars().count() < MIN_PASSWORD_LEN {
                self.validation_error = Some(match lang {
                    Language::Korean => {
                        format!("새 마스터 비밀번호는 최소 {MIN_PASSWORD_LEN}자 이상이어야 합니다.")
                    }
                    Language::English => {
                        format!(
                            "New master password must be at least {MIN_PASSWORD_LEN} characters."
                        )
                    }
                    Language::Japanese => {
                        format!(
                            "新しいマスターパスワードは{MIN_PASSWORD_LEN}文字以上で入力してください。"
                        )
                    }
                });
            } else if self.password_input != self.confirm_input {
                self.validation_error = Some(
                    tr(
                        lang,
                        "새 비밀번호와 확인 입력이 일치하지 않습니다.",
                        "New password and confirmation do not match.",
                        "新しいパスワードと確認入力が一致しません。",
                    )
                    .into(),
                );
            } else {
                self.validation_error = None;
                let rk = Zeroizing::new(std::mem::take(&mut self.recovery_key_input));
                let pw = Zeroizing::new(std::mem::take(&mut self.password_input));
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
                        RichText::new(tr(
                            lang,
                            "비밀번호 잠금 해제로 돌아가기",
                            "Back to Password Unlock",
                            "パスワード解除画面に戻る",
                        ))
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
    pub fn show_recovery_key_modal(&mut self, ctx: &egui::Context, lang: Language) {
        let Some(recovery_key) = self
            .modal_recovery_key
            .as_ref()
            .map(|k| Zeroizing::new(k.clone()))
        else {
            return;
        };

        let pal = ThemePalette::for_ctx(ctx);
        // Dimmed backdrop blocks clicks to underlying UI while the recovery key modal is open.
        egui::Area::new(egui::Id::unique("recovery_key_modal_backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(egui::pos2(0.0, 0.0))
            .show(ctx, |ui| {
                let rect = ctx.content_rect();
                let resp = ui.allocate_rect(rect, egui::Sense::click());
                let _ = resp;
                ui.painter()
                    .rect_filled(rect, 0.0, Color32::from_black_alpha(150));
            });

        let mut should_close = false;
        let max_w = (ctx.content_rect().width() - 32.0).clamp(320.0, 560.0);

        egui::Window::new(tr(
            lang,
            "복구 키(Recovery Key) 백업 필수",
            "Recovery Key Backup Required",
            "リカバリーキーのバックアップ必須",
        ))
        .id(egui::Id::unique("recovery_key_backup_modal"))
        .order(egui::Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .min_width(max_w)
        .max_width(max_w)
        .show(ctx, |ui| {
            Frame::new()
                .fill(pal.warn_bg)
                .stroke(Stroke::new(1.0_f32, pal.warning))
                .corner_radius(egui::CornerRadius::same(6))
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "주의: 이 복구 키는 지금 단 한 번만 표시됩니다. 마스터 비밀번호를 분실했을 때 키 저장소를 복구할 수 있는 유일한 수단이므로 안전한 곳에 보관하세요.",
                            "Warning: This Recovery Key is shown only ONCE. It is the sole way to recover your keystore if you forget your master password. Store it somewhere safe.",
                            "注意: このリカバリーキーは一度だけ表示されます。マスターパスワードを忘れた場合にキーストアを復旧できる唯一の手段ですので、安全な場所に保管してください。",
                        ))
                        .size(12.5)
                        .color(pal.warn_fg),
                    );
                });

            ui.add_space(12.0);

            Frame::new()
                .fill(pal.inset_bg)
                .stroke(Stroke::new(1.0_f32, pal.accent))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::same(12))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.add(
                        egui::Label::new(
                            RichText::new(recovery_key.as_str())
                                .monospace()
                                .strong()
                                .size(14.0)
                                .color(pal.text_primary),
                        )
                        .wrap(),
                    );
                });

            ui.add_space(10.0);

            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new(tr(
                                lang,
                                "클립보드에 복사",
                                "Copy to Clipboard",
                                "クリップボードにコピー",
                            ))
                            .strong()
                            .color(pal.accent_fg),
                        )
                        .fill(pal.accent),
                    )
                    .clicked()
                {
                    match copy_recovery_key_with_auto_clear(&recovery_key) {
                        Ok(()) => {
                            self.modal_clipboard_copied_at = Some(Instant::now());
                            self.modal_clipboard_status = None;
                        }
                        Err(e) => {
                            self.modal_clipboard_copied_at = None;
                            self.modal_clipboard_status = Some((
                                false,
                                format!(
                                    "{}: {e}",
                                    tr(
                                        lang,
                                        "클립보드 복사 실패",
                                        "Failed to copy to clipboard",
                                        "クリップボードへのコピーに失敗",
                                    )
                                ),
                            ));
                        }
                    }
                }

                ui.add_space(4.0);
                if ui
                    .button(tr(
                        lang,
                        "인쇄용 복구 시트 저장 (.html)",
                        "Save Printable Recovery Sheet (.html)",
                        "印刷用リカバリーシートを保存 (.html)",
                    ))
                    .clicked()
                {
                    if let Some(dest) = rfd::FileDialog::new()
                        .set_file_name("ffen_recovery_sheet.html")
                        .add_filter("HTML", &["html"])
                        .save_file()
                    {
                        let mut html = format_printable_recovery_sheet(&recovery_key, lang);
                        let write_res = crate::secure_fs::create_private_file(&dest).and_then(|mut file| {
                            use std::io::Write;
                            file.write_all(html.as_bytes())?;
                            file.sync_all()?;
                            crate::secure_fs::sync_parent(&dest)
                        });
                        html.zeroize();
                        match write_res {
                            Ok(()) => {
                                self.modal_clipboard_status = Some((
                                    true,
                                    format!(
                                        "{}: {}",
                                        tr(
                                            lang,
                                            "인쇄용 시트 저장 완료",
                                            "Saved printable sheet",
                                            "印刷用シートを保存しました",
                                        ),
                                        dest.display()
                                    ),
                                ));
                            }
                            Err(e) => {
                                self.modal_clipboard_status = Some((
                                    false,
                                    format!(
                                        "{}: {e}",
                                        tr(
                                            lang,
                                            "저장 실패",
                                            "Save failed",
                                            "保存に失敗",
                                        )
                                    ),
                                ));
                            }
                        }
                    }
                }
            });

            if let Some(copied_at) = self.modal_clipboard_copied_at {
                ui.add_space(4.0);
                let elapsed = copied_at.elapsed();
                if elapsed < RECOVERY_CLIPBOARD_TTL {
                    let rem = (RECOVERY_CLIPBOARD_TTL - elapsed).as_secs().max(1);
                    ctx.request_repaint_after(Duration::from_secs(1));
                    let msg = match lang {
                        Language::Korean => {
                            format!("✓ 복구 키가 클립보드에 복사되었습니다. ({rem}초 후 자동 삭제)")
                        }
                        Language::English => {
                            format!("✓ Recovery Key copied to clipboard. (auto-clears in {rem}s)")
                        }
                        Language::Japanese => {
                            format!("✓ リカバリーキーをクリップボードにコピーしました。({rem}秒後に自動消去)")
                        }
                    };
                    ui.label(RichText::new(msg).size(12.0).color(pal.success));
                } else {
                    let msg = tr(
                        lang,
                        "보안을 위해 클립보드에서 복구 키가 자동 삭제되었습니다.",
                        "Recovery Key was automatically cleared from the clipboard.",
                        "セキュリティのためクリップボードからリカバリーキーを自動消去しました。",
                    );
                    ui.label(RichText::new(msg).size(12.0).color(pal.text_muted));
                }
            }
            if let Some((ok, msg)) = &self.modal_clipboard_status {
                ui.add_space(4.0);
                let (prefix, color) = if *ok {
                    ("✓ ", pal.success)
                } else {
                    ("✕ ", pal.danger)
                };
                ui.label(
                    RichText::new(format!("{prefix}{msg}"))
                        .size(12.0)
                        .color(color),
                );
            }

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);

            ui.checkbox(
                &mut self.modal_confirmed,
                tr(
                    lang,
                    "복구 키를 안전한 곳에 백업했음을 확인합니다.",
                    "I confirm that I have safely backed up this Recovery Key.",
                    "リカバリーキーを安全な場所にバックアップしたことを確認します。",
                ),
            );

            ui.add_space(10.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add_enabled(
                        self.modal_confirmed,
                        egui::Button::new(
                            RichText::new(tr(lang, "확인 및 닫기", "Confirm & Close", "確認して閉じる"))
                                .strong(),
                        )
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

/// Copies the recovery key to the OS clipboard (excluding it from Windows Clipboard History
/// and Cloud Sync where supported) and schedules automatic clearing after [`RECOVERY_CLIPBOARD_TTL`]
/// if the clipboard still holds the same recovery key.
fn copy_recovery_key_with_auto_clear(
    recovery_key: &str,
) -> std::result::Result<(), arboard::Error> {
    let mut clipboard = arboard::Clipboard::new()?;

    #[cfg(windows)]
    {
        use arboard::SetExtWindows;
        clipboard
            .set()
            .exclude_from_history()
            .exclude_from_cloud()
            .text(recovery_key.to_owned())?;
    }
    #[cfg(not(windows))]
    {
        clipboard.set_text(recovery_key.to_owned())?;
    }

    let gen = CLIPBOARD_CLEAR_GEN
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1);
    let expected = Zeroizing::new(recovery_key.to_owned());
    if let Ok(mut slot) = LAST_COPIED_RECOVERY_KEY.lock() {
        *slot = Some(Zeroizing::new(recovery_key.to_owned()));
    }

    let _ = thread::Builder::new()
        .name("ffen-clip-clear".to_string())
        .spawn(move || {
            thread::sleep(RECOVERY_CLIPBOARD_TTL);
            if CLIPBOARD_CLEAR_GEN.load(Ordering::SeqCst) != gen {
                return;
            }
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if let Ok(mut current) = cb.get_text() {
                    if current == *expected {
                        let _ = cb.clear();
                    }
                    current.zeroize();
                }
            }
            if let Ok(mut slot) = LAST_COPIED_RECOVERY_KEY.lock() {
                *slot = None;
            }
            drop(expected);
        });

    Ok(())
}

/// Immediately clears the OS clipboard if it still contains the last copied recovery key.
/// Called on keystore lock and application exit.
pub fn clear_recovery_clipboard_now() {
    // Invalidate any pending auto-clear timer threads so they do not wake up later and touch
    // unrelated clipboard contents.
    CLIPBOARD_CLEAR_GEN.fetch_add(1, Ordering::SeqCst);
    let expected = LAST_COPIED_RECOVERY_KEY
        .lock()
        .ok()
        .and_then(|mut slot| slot.take());
    let Some(expected) = expected else {
        return;
    };
    if let Ok(mut cb) = arboard::Clipboard::new() {
        if let Ok(mut current) = cb.get_text() {
            if current == *expected {
                let _ = cb.clear();
            }
            current.zeroize();
        }
    }
}

/// Qualitative password strength tier for visual feedback during setup and password changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PasswordStrength {
    Weak,
    Fair,
    Good,
    Strong,
}

impl PasswordStrength {
    pub fn progress(self) -> f32 {
        match self {
            Self::Weak => 0.25,
            Self::Fair => 0.50,
            Self::Good => 0.75,
            Self::Strong => 1.0,
        }
    }

    pub fn color(self) -> Color32 {
        match self {
            Self::Weak => Color32::from_rgb(248, 113, 113),
            Self::Fair => Color32::from_rgb(251, 191, 36),
            Self::Good => Color32::from_rgb(56, 189, 248),
            Self::Strong => Color32::from_rgb(52, 211, 153),
        }
    }

    pub fn label_in(self, lang: Language) -> &'static str {
        match self {
            Self::Weak => tr(lang, "약함", "Weak", "弱い"),
            Self::Fair => tr(lang, "보통", "Fair", "普通"),
            Self::Good => tr(lang, "양호", "Good", "良好"),
            Self::Strong => tr(lang, "강함", "Strong", "強力"),
        }
    }
}

/// Evaluates password strength based on length, character-class diversity, and unique characters.
pub fn evaluate_password_strength(password: &str) -> PasswordStrength {
    let char_count = password.chars().count();
    if char_count < MIN_PASSWORD_LEN {
        return PasswordStrength::Weak;
    }

    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut has_non_ascii = false;
    let mut unique = std::collections::HashSet::new();

    for ch in password.chars() {
        unique.insert(ch);
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if ch.is_ascii_punctuation() || ch == ' ' {
            has_symbol = true;
        } else {
            has_non_ascii = true;
        }
    }

    let classes = [has_lower, has_upper, has_digit, has_symbol, has_non_ascii]
        .into_iter()
        .filter(|&b| b)
        .count();

    let mut score: i32 = 0;
    if char_count >= 8 {
        score += 1;
    }
    if char_count >= 12 {
        score += 1;
    }
    if char_count >= 16 {
        score += 1;
    }
    if classes >= 2 {
        score += 1;
    }
    if classes >= 3 {
        score += 1;
    }
    if classes >= 4 {
        score += 1;
    }
    // Penalize low-entropy repetition (e.g. "aaaaaaaaaaaa").
    if unique.len() * 3 < char_count {
        score -= 2;
    }

    match score {
        ..=2 => PasswordStrength::Weak,
        3 => PasswordStrength::Fair,
        4..=5 => PasswordStrength::Good,
        _ => PasswordStrength::Strong,
    }
}

/// Renders a compact visual strength bar below a password input field.
pub fn render_password_strength_bar(ui: &mut egui::Ui, password: &str, lang: Language) {
    if password.is_empty() {
        return;
    }
    let strength = evaluate_password_strength(password);
    let color = strength.color();
    ui.horizontal(|ui| {
        ui.add(
            egui::ProgressBar::new(strength.progress())
                .desired_width(140.0)
                .desired_height(6.0)
                .fill(color),
        );
        ui.label(
            RichText::new(format!(
                "{}: {}",
                tr(lang, "비밀번호 강도", "Strength", "強度"),
                strength.label_in(lang)
            ))
            .size(11.5)
            .color(color),
        );
    });
}

/// Generates a clean, self-contained printable HTML offline recovery sheet.
pub fn format_printable_recovery_sheet(recovery_key: &str, lang: Language) -> String {
    let title = tr(
        lang,
        "ffen 비상 복구 키 시트 (오프라인 보관용)",
        "ffen Emergency Recovery Key Sheet (Offline Backup)",
        "ffen 緊急リカバリーキーシート（オフライン保管用）",
    );
    let warning = tr(
        lang,
        "이 문서를 인쇄하여 안전한 오프라인 장소에 보관한 뒤, PC에서 이 HTML 파일을 삭제하세요.",
        "Print this sheet, store it in a secure offline location, and delete this HTML file from your PC.",
        "このシートを印刷して安全なオフライン場所に保管した後、PCからこのHTMLファイルを削除してください。",
    );
    let mut escaped_key = Zeroizing::new(String::with_capacity(recovery_key.len() + 16));
    for c in recovery_key.chars() {
        match c {
            '&' => escaped_key.push_str("&amp;"),
            '<' => escaped_key.push_str("&lt;"),
            '>' => escaped_key.push_str("&gt;"),
            _ => escaped_key.push(c),
        }
    }
    let html_lang = match lang {
        Language::Korean => "ko",
        Language::English => "en",
        Language::Japanese => "ja",
    };
    let generated_label = tr(lang, "생성 시각", "Generated", "作成日時");
    let timestamp = jiff::Zoned::now().strftime("%Y-%m-%d %H:%M:%S");

    let escaped_ref = escaped_key.as_str();
    format!(
        "<!DOCTYPE html>\n<html lang=\"{html_lang}\">\n<head>\n<meta charset=\"utf-8\">\n<title>{title}</title>\n\
         <style>body{{font-family:sans-serif;max-width:720px;margin:40px auto;padding:24px;color:#111;}}\
         .box{{border:2px solid #0f766e;border-radius:8px;padding:20px;background:#f8fafc;}}\
         .key{{font-family:monospace;font-size:20px;letter-spacing:1px;word-break:break-all;padding:14px;background:#fff;border:1px dashed #64748b;margin:16px 0;}}\
         .warn{{color:#b91c1c;font-weight:bold;}}</style>\n</head>\n<body>\n\
         <div class=\"box\">\n<h1>{title}</h1>\n<p>{generated_label}: {timestamp}</p>\n\
         <div class=\"key\">{escaped_ref}</div>\n<p class=\"warn\">{warning}</p>\n</div>\n</body>\n</html>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_action_debug_redacts_secrets() {
        let init = format!(
            "{:?}",
            AuthAction::Initialize {
                master_password: Zeroizing::new("super-secret-password".to_string()),
            }
        );
        assert!(!init.contains("super-secret-password"));
        assert!(init.contains("[REDACTED]"));

        let unlock = format!(
            "{:?}",
            AuthAction::Unlock {
                master_password: Zeroizing::new("unlock-secret-123".to_string()),
            }
        );
        assert!(!unlock.contains("unlock-secret-123"));
        assert!(unlock.contains("[REDACTED]"));

        let recover = format!(
            "{:?}",
            AuthAction::Recover {
                recovery_key: Zeroizing::new("AAAA-BBBB-CCCC-DDDD".to_string()),
                new_master_password: Zeroizing::new("new-secret-password".to_string()),
            }
        );
        assert!(!recover.contains("AAAA-BBBB-CCCC-DDDD"));
        assert!(!recover.contains("new-secret-password"));
        assert!(recover.contains("[REDACTED]"));

        let import = format!(
            "{:?}",
            AuthAction::ImportAuthenticatedBackup {
                src_path: PathBuf::from("/tmp/backup.ffen.db"),
                master_password: Zeroizing::new("backup-pass-123".to_string()),
            }
        );
        assert!(import.contains("backup.ffen.db"));
        assert!(!import.contains("backup-pass-123"));
        assert!(import.contains("[REDACTED]"));
    }

    #[test]
    fn auth_state_lifecycle_clears_secrets_errors_and_modal() {
        let mut state = AuthState::default();
        state.password_input = "secret-pass".to_string();
        state.confirm_input = "secret-pass".to_string();
        state.recovery_key_input = "RK-1234-5678".to_string();
        state.recovery_mode = true;
        state.set_error("wrong password".to_string());
        state.open_recovery_key_modal("RK-MODAL-VALUE".to_string());

        assert!(state.is_recovery_modal_open());
        assert_eq!(state.validation_error.as_deref(), Some("wrong password"));

        state.on_locked();
        assert!(state.password_input.is_empty());
        assert!(state.confirm_input.is_empty());
        assert!(state.recovery_key_input.is_empty());
        assert!(!state.recovery_mode);
        assert!(state.validation_error.is_none());
        // Recovery modal MUST be closed & zeroized on lock so it never leaks over the lock screen.
        assert!(!state.is_recovery_modal_open());
        assert!(!state.modal_confirmed);
    }

    #[test]
    fn show_auth_screen_renders_all_modes_and_languages_headlessly() {
        let ctx = egui::Context::default();
        let keystore_path = PathBuf::from("/tmp/ffen_test/keystore.ffen.db");

        for mut lang in [Language::Korean, Language::English, Language::Japanese] {
            for (keystore_exists, recovery_mode, busy) in [
                (false, false, false),
                (true, false, false),
                (true, true, false),
                (true, false, true),
            ] {
                let mut state = AuthState::default();
                state.recovery_mode = recovery_mode;
                state.set_error("sample error".to_string());

                let mut action = None;
                let mut lang_changed = false;
                let mut rendered = ctx.run_ui(egui::RawInput::default(), |ui| {
                    let ctx = &ui.ctx().clone();
                    let (a, changed) = state.show_auth_screen(
                        ctx,
                        keystore_exists,
                        &keystore_path,
                        busy,
                        "Working...",
                        &mut lang,
                    );
                    action = a;
                    lang_changed = changed;
                });
                rendered.textures_delta.clear();
                assert!(action.is_none());
                assert!(!lang_changed);
            }
        }
    }

    #[test]
    fn show_recovery_key_modal_renders_headlessly_across_languages() {
        let ctx = egui::Context::default();
        for lang in [Language::Korean, Language::English, Language::Japanese] {
            let mut state = AuthState::default();
            state.open_recovery_key_modal(
                "0123-4567-89AB-CDEF-0123-4567-89AB-CDEF-0123-4567-89AB-CDEF-0123-4567".to_string(),
            );
            let mut rendered = ctx.run_ui(egui::RawInput::default(), |ui| {
                let ctx = &ui.ctx().clone();
                state.show_recovery_key_modal(ctx, lang);
            });
            rendered.textures_delta.clear();
            assert!(state.is_recovery_modal_open());
        }
    }

    #[test]
    fn evaluate_password_strength_scores_weak_to_strong_properly() {
        assert_eq!(evaluate_password_strength("short"), PasswordStrength::Weak);
        assert_eq!(
            evaluate_password_strength("aaaaaaaaaaaa"),
            PasswordStrength::Weak
        );
        assert_eq!(
            evaluate_password_strength("Abcdefgh12"),
            PasswordStrength::Fair
        );
        assert!(evaluate_password_strength("CorrectHorse99!") >= PasswordStrength::Good);
        assert_eq!(
            evaluate_password_strength("Tr0ub4dor&3!LongKey"),
            PasswordStrength::Strong
        );
    }

    #[test]
    fn printable_recovery_sheet_escapes_html_and_contains_key() {
        let html = format_printable_recovery_sheet("ABCD-1234-<test>", Language::Korean);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("ABCD-1234-&lt;test&gt;"));
        assert!(!html.contains("<test>"));
    }
}
