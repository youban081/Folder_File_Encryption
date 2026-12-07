//! Settings / Security tab and Language tab rendering.

use super::*;

impl FfenApp {
    pub(super) fn render_settings_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        let pal = ThemePalette::for_ctx(ui.ctx());
        // 1. General Settings Card
        section_card(ui, |ui| {
            ui.label(
                RichText::new(tr(lang, "일반 설정", "General Settings", "一般設定"))
                    .size(15.0)
                    .strong()
                    .color(pal.text_primary),
            );
            ui.add_space(6.0);
            ui.separator();
            ui.add_space(8.0);

            if ui
                .checkbox(
                    &mut self.minimize_to_tray_on_close,
                    tr(
                        lang,
                        "창 닫기(X) 시 시스템 트레이로 최소화",
                        "Minimize to system tray when closing window (X)",
                        "ウィンドウを閉じる(X)ときにシステムトレイに最小化",
                    ),
                )
                .changed()
            {
                self.save_config();
            }
            if self.tray.is_none() {
                ui.label(
                    RichText::new(tr(
                        lang,
                        "참고: 현재 환경에서는 시스템 트레이를 사용할 수 없어 일반 종료로 동작합니다.",
                        "Note: System tray is unavailable in this environment; closing will exit normally.",
                        "注: 現在の環境ではシステムトレイを利用できないため、通常終了として動作します。",
                    ))
                    .size(11.5)
                    .color(Color32::from_rgb(251, 191, 36)),
                );
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(tr(lang, "화면 테마:", "Theme:", "テーマ:"));
                let mut theme_changed = false;
                egui::ComboBox::from_id_salt("settings_theme_selector")
                    .selected_text(self.theme.label_in(lang))
                    .width(140.0)
                    .show_ui(ui, |ui| {
                        for mode in ThemeMode::ALL {
                            if ui
                                .selectable_value(&mut self.theme, mode, mode.label_in(lang))
                                .changed()
                            {
                                theme_changed = true;
                            }
                        }
                    });
                if theme_changed {
                    self.apply_theme_to_ctx(ui.ctx());
                    self.save_config();
                }

                ui.add_space(12.0);
                ui.label(tr(lang, "글자 크기:", "Font scale:", "文字サイズ:"));
                let mut pct = self.font_scale_pct;
                let slider_resp = ui.add(egui::Slider::new(&mut pct, 85..=140).suffix("%"));
                if slider_resp.changed() {
                    self.font_scale_pct = pct;
                    self.apply_theme_to_ctx(ui.ctx());
                }
                if slider_resp.drag_stopped() || slider_resp.lost_focus() {
                    self.save_config();
                }
            });

            ui.add_space(8.0);
            if ui
                .checkbox(
                    &mut self.compress_vaults,
                    tr(
                        lang,
                        "볼트 생성 전 gzip 압축 적용 (문서·로그 용량 절감, 기본 꺼짐)",
                        "Compress vault archives with gzip before encryption (saves space, off by default)",
                        "暗号化前にgzip圧縮を適用 (文書・ログの容量削減、デフォルト無効)",
                    ),
                )
                .changed()
            {
                self.save_config();
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(tr(
                    lang,
                    "유휴 자동 잠금:",
                    "Idle Auto-lock:",
                    "無操作自動ロック:",
                ));
                let mut changed = false;
                egui::ComboBox::from_id_salt("settings_auto_lock_selector")
                    .selected_text(self.auto_lock.label_in(lang))
                    .width(130.0)
                    .show_ui(ui, |ui| {
                        for option in AutoLockTimeout::ALL {
                            if ui
                                .selectable_value(
                                    &mut self.auto_lock,
                                    option,
                                    option.label_in(lang),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                        }
                    });
                if changed {
                    self.last_activity = Instant::now();
                    self.save_config();
                }
            });

            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(tr(
                        lang,
                        "설정 파일 경로:",
                        "Config File Path:",
                        "設定ファイルパス:",
                    ))
                    .size(12.0)
                    .color(Color32::from_rgb(148, 163, 184)),
                );
                ui.label(
                    RichText::new(self.config_path.display().to_string())
                        .monospace()
                        .size(11.5)
                        .color(Color32::from_rgb(203, 213, 225)),
                );
            });
        });

        ui.add_space(10.0);

        // 2. Master Password Change Card
        section_card(ui, |ui| {
            ui.label(
                RichText::new(tr(
                    lang,
                    "마스터 비밀번호 변경",
                    "Change Master Password",
                    "マスターパスワードの変更",
                ))
                .size(15.0)
                .strong()
                .color(pal.text_primary),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(tr(
                    lang,
                    "현재 마스터 비밀번호를 확인한 뒤 새 비밀번호로 Keystore를 재암호화합니다. (최소 8자 이상)",
                    "Verify your current master password and re-encrypt the Keystore with a new password. (Min 8 characters)",
                    "現在のマスターパスワードを確認した後、新しいパスワードでKeystoreを再暗号化します。(8文字以上)",
                ))
                .size(12.0)
                .color(Color32::from_rgb(148, 163, 184)),
            );
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            ui.label(tr(
                lang,
                "현재 비밀번호",
                "Current Password",
                "現在のパスワード",
            ));
            ui.add_enabled(
                !self.busy,
                TextEdit::singleline(&mut self.pw_current)
                    .password(!self.pw_show)
                    .hint_text(tr(
                        lang,
                        "현재 마스터 비밀번호",
                        "Current master password",
                        "現在のマスターパスワード",
                    ))
                    .desired_width(360.0),
            );

            ui.add_space(6.0);
            ui.label(tr(lang, "새 비밀번호", "New Password", "新しいパスワード"));
            ui.add_enabled(
                !self.busy,
                TextEdit::singleline(&mut self.pw_new)
                    .password(!self.pw_show)
                    .hint_text(tr(
                        lang,
                        "8자 이상의 새 마스터 비밀번호",
                        "New master password (at least 8 characters)",
                        "8文字以上の新しいマスターパスワード",
                    ))
                    .desired_width(360.0),
            );
            render_password_strength_bar(ui, &self.pw_new, lang);

            ui.add_space(6.0);
            ui.label(tr(
                lang,
                "새 비밀번호 확인",
                "Confirm New Password",
                "新しいパスワードの確認",
            ));
            ui.add_enabled(
                !self.busy,
                TextEdit::singleline(&mut self.pw_confirm)
                    .password(!self.pw_show)
                    .hint_text(tr(
                        lang,
                        "새 마스터 비밀번호를 다시 입력하세요",
                        "Re-enter the new master password",
                        "新しいマスターパスワードをもう一度入力してください",
                    ))
                    .desired_width(360.0),
            );

            ui.add_space(6.0);
            ui.checkbox(
                &mut self.pw_show,
                tr(lang, "비밀번호 표시", "Show password", "パスワードを表示"),
            );

            ui.add_space(10.0);
            if ui
                .add_enabled(
                    !self.busy,
                    egui::Button::new(
                        RichText::new(tr(
                            lang,
                            "비밀번호 변경",
                            "Change Password",
                            "パスワードを変更",
                        ))
                        .strong()
                        .color(Color32::from_rgb(10, 20, 24)),
                    )
                    .fill(Color32::from_rgb(45, 212, 191)),
                )
                .clicked()
            {
                if self.pw_current.is_empty() {
                    self.pw_change_status = Some((
                        false,
                        tr(
                            lang,
                            "현재 마스터 비밀번호를 입력하세요.",
                            "Please enter your current master password.",
                            "現在のマスターパスワードを入力してください。",
                        )
                        .into(),
                    ));
                } else if self.pw_new.chars().count() < MIN_PASSWORD_LEN {
                    let msg = match lang {
                        Language::Korean => {
                            format!("새 비밀번호는 최소 {MIN_PASSWORD_LEN}자 이상이어야 합니다.")
                        }
                        Language::English => {
                            format!(
                                "New password must be at least {MIN_PASSWORD_LEN} characters long."
                            )
                        }
                        Language::Japanese => {
                            format!("新しいパスワードは{MIN_PASSWORD_LEN}文字以上である必要があります。")
                        }
                    };
                    self.pw_change_status = Some((false, msg));
                } else if self.pw_new != self.pw_confirm {
                    self.pw_change_status = Some((
                        false,
                        tr(
                            lang,
                            "새 비밀번호와 비밀번호 확인이 일치하지 않습니다.",
                            "New password and confirmation do not match.",
                            "新しいパスワードと確認用パスワードが一致しません。",
                        )
                        .into(),
                    ));
                } else {
                    self.pw_change_status = None;
                    let current_password = std::mem::take(&mut self.pw_current);
                    let new_password = std::mem::take(&mut self.pw_new);
                    self.clear_password_change_inputs();
                    self.pw_change_pending = true;
                    self.send_command(WorkerCommand::ChangeMasterPassword {
                        current_password,
                        new_password,
                    });
                }
            }

            if let Some((ok, msg)) = &self.pw_change_status {
                ui.add_space(8.0);
                let color = if *ok {
                    Color32::from_rgb(52, 211, 153)
                } else {
                    Color32::from_rgb(248, 113, 113)
                };
                ui.label(RichText::new(msg).size(12.5).color(color));
            }
        });

        ui.add_space(10.0);

        // 3. Keystore Backup Card
        section_card(ui, |ui| {
            ui.label(
                RichText::new(tr(
                    lang,
                    "Keystore 백업",
                    "Keystore Backup",
                    "Keystore バックアップ",
                ))
                .size(15.0)
                .strong()
                .color(pal.text_primary),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(tr(
                    lang,
                    "현재 암호화된 Keystore 데이터베이스 파일을 안전한 위치에 백업합니다. 잠금 화면의 '백업 Keystore 가져오기'로 복원할 수 있습니다.",
                    "Back up the encrypted Keystore database file to a safe location. You can restore it via 'Import Backup Keystore' on the lock screen.",
                    "暗号化されたKeystoreデータベースファイルを安全な場所にバックアップします。ロック画面の「バックアップKeystoreをインポート」から復元できます。",
                ))
                .size(12.0)
                .color(Color32::from_rgb(148, 163, 184)),
            );
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(tr(
                        lang,
                        "현재 Keystore 경로:",
                        "Current Keystore Path:",
                        "現在のKeystoreパス:",
                    ))
                    .size(12.0)
                    .color(Color32::from_rgb(148, 163, 184)),
                );
                ui.label(
                    RichText::new(self.keystore_path.display().to_string())
                        .monospace()
                        .size(11.5)
                        .color(Color32::from_rgb(203, 213, 225)),
                );
            });

            ui.add_space(10.0);
            if ui
                .add_enabled(
                    !self.busy,
                    egui::Button::new(
                        RichText::new(tr(
                            lang,
                            "Keystore 백업 내보내기",
                            "Export Keystore Backup",
                            "Keystoreバックアップをエクスポート",
                        ))
                        .strong(),
                    ),
                )
                .clicked()
            {
                if let Some(dest_path) = rfd::FileDialog::new()
                    .set_file_name("keystore.ffen.db")
                    .add_filter("ffen Keystore", &["db"])
                    .save_file()
                {
                    self.send_command(WorkerCommand::ExportKeystoreBackup { dest_path });
                }
            }

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);

            ui.label(
                RichText::new(tr(
                    lang,
                    "Keystore 자동 백업 폴더",
                    "Keystore Auto-Backup Folder",
                    "Keystore 自動バックアップフォルダ",
                ))
                .size(13.0)
                .strong()
                .color(Color32::from_rgb(226, 232, 240)),
            );
            ui.label(
                RichText::new(tr(
                    lang,
                    "변경할 때마다 독립 백업을 만들고 최근 20개를 보관합니다. keystore_auto_backup.ffen.db는 최신 사본입니다.",
                    "Each change creates an independent backup; the latest 20 are retained. keystore_auto_backup.ffen.db remains the latest copy.",
                    "変更ごとに独立したバックアップを作成し、最新20個を保持します。keystore_auto_backup.ffen.dbは最新のコピーです。",
                ))
                .size(11.5)
                .color(Color32::from_rgb(148, 163, 184)),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                let backup_display = self
                    .auto_backup_dir
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| {
                        tr(lang, "(사용 안 함)", "(Disabled)", "(無効)").to_string()
                    });
                ui.label(
                    RichText::new(backup_display)
                        .monospace()
                        .size(11.5)
                        .color(Color32::from_rgb(203, 213, 225)),
                );
                if ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new(tr(
                            lang,
                            "자동 백업 폴더 선택...",
                            "Select Auto-Backup Folder...",
                            "自動バックアップフォルダを選択...",
                        )),
                    )
                    .clicked()
                {
                    if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                        self.auto_backup_dir = Some(dir.clone());
                        self.save_config();
                        self.send_command(WorkerCommand::SetAutoBackupDir { dir: Some(dir) });
                    }
                }
                if self.auto_backup_dir.is_some()
                    && ui
                        .add_enabled(
                            !self.busy,
                            egui::Button::new(tr(
                                lang,
                                "자동 백업 해제",
                                "Disable Auto-Backup",
                                "自動バックアップを解除",
                            )),
                        )
                        .clicked()
                {
                    self.auto_backup_dir = None;
                    self.save_config();
                    self.send_command(WorkerCommand::SetAutoBackupDir { dir: None });
                }
            });
        });

        ui.add_space(10.0);

        // 4. Recovery Key Rotation Card
        section_card(ui, |ui| {
            ui.label(
                RichText::new(tr(
                    lang,
                    "복구 키(Recovery Key) 재발급",
                    "Rotate Recovery Key",
                    "リカバリーキーの再発行",
                ))
                .size(15.0)
                .strong()
                .color(pal.text_primary),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(tr(
                    lang,
                    "현재 마스터 비밀번호를 확인한 뒤 새로운 256비트 복구 키를 발급합니다. 기존 복구 키는 즉시 무효화되며 새 복구 키는 1회만 표시됩니다.",
                    "Verify your current master password to issue a new 256-bit recovery key. The previous key is invalidated immediately and the new key is shown only once.",
                    "現在のマスターパスワードを確認した後、新しい256ビットリカバリーキーを発行します。以前のキーは即座に無効化され、新しいキーは1回のみ表示されます。",
                ))
                .size(12.0)
                .color(Color32::from_rgb(148, 163, 184)),
            );
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            ui.label(tr(
                lang,
                "현재 마스터 비밀번호 확인",
                "Confirm Current Master Password",
                "現在のマスターパスワードを確認",
            ));
            ui.horizontal(|ui| {
                ui.add_enabled(
                    !self.busy,
                    TextEdit::singleline(&mut self.rk_rotate_password)
                        .password(!self.pw_show)
                        .hint_text(tr(
                            lang,
                            "현재 마스터 비밀번호를 입력하세요",
                            "Enter your current master password",
                            "現在のマスターパスワードを入力してください",
                        ))
                        .desired_width(300.0),
                );
                if ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new(
                            RichText::new(tr(
                                lang,
                                "새 복구 키 재발급",
                                "Issue New Recovery Key",
                                "新しいリカバリーキーを発行",
                            ))
                            .strong()
                            .color(Color32::from_rgb(10, 20, 24)),
                        )
                        .fill(Color32::from_rgb(245, 158, 11)),
                    )
                    .clicked()
                {
                    if self.rk_rotate_password.is_empty() {
                        self.rk_rotate_status = Some((
                            false,
                            tr(
                                lang,
                                "현재 마스터 비밀번호를 입력하세요.",
                                "Please enter your current master password.",
                                "現在のマスターパスワードを入力してください。",
                            )
                            .into(),
                        ));
                    } else {
                        self.rk_rotate_status = None;
                        let current_password = std::mem::take(&mut self.rk_rotate_password);
                        self.rk_rotate_pending = true;
                        self.send_command(WorkerCommand::RotateRecoveryKey { current_password });
                    }
                }
            });

            if let Some((ok, msg)) = &self.rk_rotate_status {
                ui.add_space(8.0);
                let color = if *ok {
                    Color32::from_rgb(52, 211, 153)
                } else {
                    Color32::from_rgb(248, 113, 113)
                };
                ui.label(RichText::new(msg).size(12.5).color(color));
            }
        });
    }

    pub(super) fn render_language_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        let pal = ThemePalette::for_ctx(ui.ctx());

        section_card(ui, |ui| {
            ui.label(
                RichText::new(tr(
                    lang,
                    "언어 설정 (Language / 言語)",
                    "Language Settings",
                    "言語設定 (Language)",
                ))
                .size(16.0)
                .strong()
                .color(pal.text_primary),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(tr(
                    lang,
                    "인터페이스에 표시할 언어를 선택하세요. 선택한 즉시 화면에 적용되며 설정 파일에 자동 저장됩니다.",
                    "Choose the display language for the interface. Changes apply immediately and are saved automatically.",
                    "インターフェースの表示言語を選択してください。選択すると即座に反映され、設定ファイルに自動保存されます。",
                ))
                .size(12.5)
                .color(Color32::from_rgb(148, 163, 184)),
            );
        });

        ui.add_space(10.0);

        let mut selected_language: Option<Language> = None;

        for option in Language::ALL {
            let is_active = self.language == option;
            let (title_sub, description) = match option {
                Language::Korean => (
                    "Korean",
                    "모든 메뉴, 설정, 대화 상자 및 사용 설명서를 한국어로 표시합니다.",
                ),
                Language::English => (
                    "English",
                    "Display all menus, settings, dialogs, and the user manual in English.",
                ),
                Language::Japanese => (
                    "Japanese",
                    "すべてのメニュー、設定、ダイアログ、使い方ガイドを日本語で表示します。",
                ),
            };

            let (fill, stroke) = if is_active {
                let active_fill = if pal.dark {
                    Color32::from_rgb(16, 44, 48)
                } else {
                    Color32::from_rgb(240, 253, 250)
                };
                (active_fill, Stroke::new(1.5_f32, pal.accent))
            } else {
                (pal.card_bg, Stroke::new(1.0_f32, pal.card_stroke))
            };

            let frame_resp = Frame::new()
                .fill(fill)
                .stroke(stroke)
                .corner_radius(CornerRadius::same(10))
                .inner_margin(egui::Margin::same(16))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(option.native_name())
                                        .size(16.0)
                                        .strong()
                                        .color(pal.text_primary),
                                );
                                ui.label(
                                    RichText::new(format!("({title_sub})"))
                                        .size(12.5)
                                        .color(Color32::from_rgb(148, 163, 184)),
                                );
                                status_badge(
                                    ui,
                                    option.code(),
                                    Color32::from_rgb(34, 40, 52),
                                    Color32::from_rgb(203, 213, 225),
                                );
                                if is_active {
                                    status_badge(
                                        ui,
                                        tr(lang, "사용 중", "Active", "使用中"),
                                        Color32::from_rgb(16, 62, 52),
                                        Color32::from_rgb(52, 211, 153),
                                    );
                                }
                            });
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(description)
                                    .size(12.5)
                                    .color(Color32::from_rgb(203, 213, 225)),
                            );
                        });

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if is_active {
                                ui.add_enabled(
                                    false,
                                    egui::Button::new(
                                        RichText::new(tr(lang, "선택됨", "Selected", "選択中"))
                                            .strong()
                                            .color(Color32::from_rgb(94, 234, 212)),
                                    )
                                    .min_size(egui::vec2(84.0, 30.0)),
                                );
                            } else if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(tr(lang, "선택", "Select", "選択"))
                                            .strong()
                                            .color(Color32::from_rgb(10, 20, 24)),
                                    )
                                    .fill(Color32::from_rgb(45, 212, 191))
                                    .min_size(egui::vec2(84.0, 30.0)),
                                )
                                .clicked()
                            {
                                selected_language = Some(option);
                            }
                        });
                    });
                });

            if !is_active && frame_resp.response.interact(egui::Sense::click()).clicked() {
                selected_language = Some(option);
            }

            ui.add_space(8.0);
        }

        if let Some(new_lang) = selected_language {
            if new_lang != self.language {
                self.language = new_lang;
                self.refresh_vault_subtitles();
                self.apply_language_to_ctx(ui.ctx());
                self.save_config();
            }
        }
    }
}
