//! Main workspace rendering: drag-and-drop zone, encryption controls, and Watch Folder panel.

use super::*;

impl FfenApp {
    pub(super) fn render_main_workspace(&mut self, root_ui: &mut egui::Ui) {
        let ctx = &root_ui.ctx().clone();
        let hovered_files: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .hovered_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        let is_hovering = !hovered_files.is_empty();

        egui::CentralPanel::default().show(root_ui, |ui| match self.active_tab {
            AppTab::Workspace => {
                ScrollArea::vertical()
                    .id_salt("main_workspace_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // 1. Drag & Drop Zone
                        self.render_drop_zone(ui, is_hovering, &hovered_files);
                        ui.add_space(10.0);

                        // 2. Controls & Progress Card
                        self.render_controls_card(ui);
                        ui.add_space(10.0);

                        // 3. Watch Folder Panel
                        self.render_watch_folder_panel(ui);
                        ui.add_space(10.0);

                        // 4. Vault List
                        self.render_vault_list(ui);
                    });
            }
            AppTab::Settings => {
                ScrollArea::vertical()
                    .id_salt("settings_tab_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.render_settings_tab(ui);
                    });
            }
            AppTab::Manual => {
                ScrollArea::vertical()
                    .id_salt("manual_tab_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        manual::render_manual_tab(
                            ui,
                            &self.keystore_path,
                            &self.output_dir,
                            self.language,
                        );
                    });
            }
            AppTab::Language => {
                ScrollArea::vertical()
                    .id_salt("language_tab_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        self.render_language_tab(ui);
                    });
            }
        });
    }

    fn render_drop_zone(&self, ui: &mut egui::Ui, is_hovering: bool, hovered_files: &[PathBuf]) {
        let lang = self.language;
        let (fill, stroke_color) = if is_hovering {
            (
                Color32::from_rgb(18, 54, 62),
                Color32::from_rgb(45, 212, 191),
            )
        } else {
            (Color32::from_rgb(20, 25, 35), Color32::from_rgb(55, 68, 92))
        };

        Frame::new()
            .fill(fill)
            .stroke(Stroke::new(if is_hovering { 2.0_f32 } else { 1.2_f32 }, stroke_color))
            .corner_radius(CornerRadius::same(10))
            .inner_margin(egui::Margin::symmetric(18, 20))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    if is_hovering {
                        let hover_title = match lang {
                            Language::Korean => {
                                format!("여기에 놓아 처리하세요 ({}개 항목 감지됨)", hovered_files.len())
                            }
                            Language::English => {
                                format!("Drop here to process ({} item(s) detected)", hovered_files.len())
                            }
                            Language::Japanese => {
                                format!("ここにドロップして処理 ({}件の項目を検出)", hovered_files.len())
                            }
                        };
                        ui.label(
                            RichText::new(hover_title)
                                .size(16.0)
                                .strong()
                                .color(Color32::from_rgb(94, 234, 212)),
                        );
                        let fallback_item = tr(lang, "항목", "item", "項目");
                        let preview: Vec<String> = hovered_files
                            .iter()
                            .take(3)
                            .map(|p| {
                                p.file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or(fallback_item)
                                    .to_string()
                            })
                            .collect();
                        let suffix = if hovered_files.len() > 3 {
                            let extra = hovered_files.len() - 3;
                            match lang {
                                Language::Korean => format!(" 외 {extra}개"),
                                Language::English => format!(" and {extra} more"),
                                Language::Japanese => format!(" ほか{extra}件"),
                            }
                        } else {
                            String::new()
                        };
                        ui.label(
                            RichText::new(format!("{}{}", preview.join(", "), suffix))
                                .size(12.5)
                                .color(Color32::from_rgb(204, 251, 241)),
                        );
                    } else {
                        ui.label(
                            RichText::new(tr(
                                lang,
                                "파일 또는 폴더를 이곳으로 드래그 앤 드롭하세요",
                                "Drag and drop files or folders here",
                                "ファイルまたはフォルダをここにドラッグ＆ドロップしてください",
                            ))
                            .size(15.5)
                            .strong()
                            .color(Color32::from_rgb(226, 232, 240)),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(tr(
                                lang,
                                "일반 파일 → 2중 암호화  |  폴더 → 3중 중첩 암호화(XChaCha20-Poly1305)  |  .ffen → 자동 복호화",
                                "File → 2-layer encryption  |  Folder → 3-layer nested (XChaCha20-Poly1305)  |  .ffen → Auto decrypt",
                                "ファイル → 2層暗号化  |  フォルダ → 3層入れ子暗号化(XChaCha20-Poly1305)  |  .ffen → 自動復号",
                            ))
                            .size(12.0)
                            .color(Color32::from_rgb(148, 163, 184)),
                        );
                    }
                });
            });
    }

    fn render_controls_card(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        let pal = ThemePalette::for_ctx(ui.ctx());
        section_card(ui, |ui| {
            ui.small(tr(lang,
                "파일 내용 중심의 볼트입니다. ACL·xattr·소유권·하드링크 관계가 중요하면 원본을 보존하세요.",
                "Content vault: keep originals if ACLs, xattrs, ownership or hardlink relationships matter.",
                "内容を保護するボルトです。ACL・xattr・所有権・ハードリンク関係が必要なら元データを保持してください。"));
            // Output directory row
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(tr(lang, "출력 폴더:", "Output Folder:", "出力フォルダ:"))
                        .strong(),
                );
                let out_str = self.output_dir.display().to_string();
                ui.add(
                    egui::Label::new(
                        RichText::new(&out_str)
                            .monospace()
                            .size(12.0)
                            .color(pal.text_secondary),
                    )
                    .truncate(),
                )
                .on_hover_text(&out_str);
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            !self.busy,
                            egui::Button::new(tr(
                                lang,
                                "출력 폴더 변경...",
                                "Change Output Folder...",
                                "出力フォルダを変更...",
                            )),
                        )
                        .clicked()
                    {
                        if let Some(dir) = rfd::FileDialog::new()
                            .set_directory(&self.output_dir)
                            .pick_folder()
                        {
                            self.output_dir = dir;
                            self.save_config();
                        }
                    }
                    if ui
                        .button(tr(lang, "폴더 열기", "Open Folder", "フォルダを開く"))
                        .clicked()
                    {
                        open_path_in_file_manager(&self.output_dir);
                    }
                });
            });

            ui.add_space(6.0);

            // Post-encryption original delete policy selector
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(tr(
                        lang,
                        "암호화 후 원본 처리:",
                        "After Encryption:",
                        "暗号化後の元ファイル:",
                    ))
                    .strong(),
                );
                let mut policy_changed = false;
                egui::ComboBox::from_id_salt("encrypt_delete_policy_selector")
                    .selected_text(self.delete_policy.label_in(lang))
                    .width(240.0)
                    .show_ui(ui, |ui| {
                        for policy in OriginalDeletePolicy::ALL {
                            if ui
                                .selectable_value(
                                    &mut self.delete_policy,
                                    policy,
                                    policy.label_in(lang),
                                )
                                .changed()
                            {
                                policy_changed = true;
                            }
                        }
                    });
                if policy_changed {
                    self.save_config();
                }

                match self.delete_policy {
                    OriginalDeletePolicy::Ask => {
                        ui.label(
                            RichText::new(tr(
                                lang,
                                "암호화·검증 완료 후 삭제 여부를 확인합니다",
                                "Asks whether to delete after encryption & verification",
                                "暗号化・検証の完了後に削除するか確認します",
                            ))
                            .size(11.5)
                            .color(Color32::from_rgb(148, 163, 184)),
                        );
                    }
                    OriginalDeletePolicy::Trash => {
                        ui.label(
                            RichText::new(tr(
                                lang,
                                "검증 통과 시 원본이 휴지통으로 자동 이동됩니다",
                                "Automatically moves originals to Recycle Bin after verification",
                                "検証通過後、元ファイルを自動的にゴミ箱へ移動します",
                            ))
                            .size(11.5)
                            .color(Color32::from_rgb(94, 234, 212)),
                        );
                    }
                    OriginalDeletePolicy::Permanent => {
                        ui.label(
                            RichText::new(tr(
                                lang,
                                "주의: 검증 통과 시 원본이 영구 삭제됩니다",
                                "Warning: Originals are permanently deleted after verification",
                                "注意: 検証通過後、元ファイルは完全に削除されます",
                            ))
                            .size(11.5)
                            .color(Color32::from_rgb(251, 191, 36)),
                        );
                    }
                    OriginalDeletePolicy::SecureWipe => {
                        ui.label(
                            RichText::new(tr(
                                lang,
                                "주의: 덮어쓰기 후 영구 삭제됩니다 (SSD·TRIM·저널링·스냅샷·CoW·백업 환경에서는 물리적 완전 소거가 보장되지 않습니다)",
                                "Warning: Overwrites then permanently deletes (SSD/TRIM, journaling, snapshots, CoW, and backups mean complete physical erasure cannot be guaranteed)",
                                "注意: 上書き後に完全削除されます（SSD・TRIM・ジャーナリング・スナップショット・CoW・バックアップ環境では物理的な完全消去は保証されません）",
                            ))
                            .size(11.5)
                            .color(Color32::from_rgb(248, 113, 113)),
                        );
                    }
                }
            });

            ui.add_space(8.0);

            // File/Folder/Vault action buttons
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new(
                            RichText::new(tr(
                                lang,
                                "파일 선택 암호화",
                                "Encrypt Files",
                                "ファイルを選択して暗号化",
                            ))
                            .strong()
                            .color(Color32::from_rgb(10, 20, 24)),
                        )
                        .fill(Color32::from_rgb(45, 212, 191)),
                    )
                    .clicked()
                {
                    if let Some(files) = rfd::FileDialog::new().pick_files() {
                        if !files.is_empty() {
                            self.send_command(WorkerCommand::EncryptPaths {
                                paths: files,
                                output_dir: self.output_dir.clone(),
                                options: EncryptOptions {
                                    delete_original: false,
                                    delete_mode: self.delete_policy.auto_mode(),
                                    compress: self.compress_vaults,
                                    cancel: None,
                                },
                            });
                        }
                    }
                }

                if ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new(
                            RichText::new(tr(
                                lang,
                                "폴더 선택 암호화",
                                "Encrypt Folder",
                                "フォルダを選択して暗号化",
                            ))
                            .strong(),
                        ),
                    )
                    .clicked()
                {
                    if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                        self.send_command(WorkerCommand::EncryptPaths {
                            paths: vec![folder],
                            output_dir: self.output_dir.clone(),
                            options: EncryptOptions {
                                delete_original: false,
                                delete_mode: self.delete_policy.auto_mode(),
                                compress: self.compress_vaults,
                                cancel: None,
                            },
                        });
                    }
                }

                if ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new(
                            RichText::new(tr(
                                lang,
                                ".ffen 복호화",
                                "Decrypt .ffen",
                                ".ffen を復号",
                            ))
                            .strong(),
                        ),
                    )
                    .clicked()
                {
                    if let Some(vault_file) = rfd::FileDialog::new()
                        .add_filter("ffen Vault", &["ffen"])
                        .pick_file()
                    {
                        self.send_command(WorkerCommand::DecryptVault {
                            vault_path: vault_file,
                            output_dir: self.output_dir.clone(),
                        });
                    }
                }
            });

            // Live progress bar while busy
            if self.busy {
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    ui.spinner();
                    let label = if self.busy_label.is_empty() {
                        tr(lang, "작업 처리 중...", "Processing...", "処理中...")
                    } else {
                        &self.busy_label
                    };
                    ui.label(
                        RichText::new(label)
                            .strong()
                            .color(Color32::from_rgb(94, 234, 212)),
                    );
                });

                let (fraction, detail) = match &self.progress {
                    Some(p) => {
                        let frac = if p.total > 0 {
                            (p.current as f32 / p.total as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        let text =
                            format!("[{}] {} ({}/{})", p.stage, p.message, p.current, p.total);
                        (frac, text)
                    }
                    None => (
                        0.0,
                        tr(lang, "준비 중...", "Preparing...", "準備中...").to_string(),
                    ),
                };

                let mut cancel_clicked = false;
                ui.horizontal(|ui| {
                    let bar_width = (ui.available_width() - 68.0).max(120.0);
                    ui.add(
                        egui::ProgressBar::new(fraction)
                            .desired_width(bar_width)
                            .show_percentage()
                            .animate(true)
                            .text(detail),
                    );
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(tr(lang, "취소", "Cancel", "キャンセル"))
                                    .strong()
                                    .color(Color32::from_rgb(254, 226, 226)),
                            )
                            .fill(Color32::from_rgb(153, 27, 27)),
                        )
                        .clicked()
                    {
                        cancel_clicked = true;
                    }
                });
                if cancel_clicked {
                    self.worker.request_cancel();
                    self.push_log(
                        LogLevel::Warning,
                        tr(
                            lang,
                            "작업 취소를 요청했습니다...",
                            "Cancellation requested...",
                            "処理のキャンセルを要求しました...",
                        ),
                    );
                }
            }
        });
    }

    fn render_watch_folder_panel(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        let pal = ThemePalette::for_ctx(ui.ctx());
        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(tr(
                        lang,
                        "감시 폴더 (Watch Folder)",
                        "Watch Folder",
                        "監視フォルダ (Watch Folder)",
                    ))
                    .size(14.5)
                    .strong()
                    .color(pal.text_primary),
                );
                ui.add_space(6.0);
                if self.watch_active {
                    status_badge(
                        ui,
                        tr(
                            lang,
                            "실시간 감시 중",
                            "Watching Live",
                            "リアルタイム監視中",
                        ),
                        Color32::from_rgb(16, 56, 74),
                        Color32::from_rgb(56, 189, 248),
                    );
                } else {
                    status_badge(
                        ui,
                        tr(lang, "대기 중", "Idle", "待機中"),
                        Color32::from_rgb(34, 40, 52),
                        Color32::from_rgb(148, 163, 184),
                    );
                }
            });

            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.label(tr(lang, "감시 대상:", "Target:", "監視対象:"));
                let display_dir = self
                    .active_watch_dir
                    .as_ref()
                    .or(self.watch_dir.as_ref())
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| {
                        tr(
                            lang,
                            "(선택된 폴더 없음)",
                            "(No folder selected)",
                            "(フォルダ未選択)",
                        )
                        .to_string()
                    });
                ui.label(
                    RichText::new(display_dir)
                        .monospace()
                        .size(12.0)
                        .color(Color32::from_rgb(203, 213, 225)),
                );

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.watch_active {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(tr(
                                        lang,
                                        "감시 중지",
                                        "Stop Watch",
                                        "監視を停止",
                                    ))
                                    .strong()
                                    .color(Color32::from_rgb(254, 226, 226)),
                                )
                                .fill(Color32::from_rgb(153, 27, 27)),
                            )
                            .clicked()
                        {
                            self.send_command(WorkerCommand::StopWatchFolder);
                        }
                    } else {
                        let can_start = self.watch_dir.is_some() && !self.busy;
                        if ui
                            .add_enabled(
                                can_start,
                                egui::Button::new(
                                    RichText::new(tr(
                                        lang,
                                        "감시 시작",
                                        "Start Watch",
                                        "監視を開始",
                                    ))
                                    .strong()
                                    .color(Color32::from_rgb(10, 20, 24)),
                                )
                                .fill(Color32::from_rgb(56, 189, 248)),
                            )
                            .clicked()
                        {
                            if let Some(watch_dir) = self.watch_dir.clone() {
                                self.send_command(WorkerCommand::StartWatchFolderWithOptions {
                                    watch_dir,
                                    output_dir: self.output_dir.clone(),
                                    delete_mode: self.watch_delete_policy.delete_mode(),
                                    recursive: self.watch_recursive,
                                    encrypt_existing: self.watch_encrypt_existing,
                                    compress: self.compress_vaults,
                                });
                            }
                        }
                    }

                    if ui
                        .add_enabled(
                            !self.watch_active,
                            egui::Button::new(tr(
                                lang,
                                "폴더 선택...",
                                "Select Folder...",
                                "フォルダを選択...",
                            )),
                        )
                        .clicked()
                    {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                            self.watch_dir = Some(dir);
                            self.save_config();
                        }
                    }
                });
            });

            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(tr(
                    lang,
                    "자동 암호화 후 원본:",
                    "After Auto-Encrypt:",
                    "自動暗号化後の元ファイル:",
                ));
                let mut watch_policy_changed = false;
                ui.add_enabled_ui(!self.watch_active, |ui| {
                    egui::ComboBox::from_id_salt("watch_delete_policy_selector")
                        .selected_text(self.watch_delete_policy.label_in(lang))
                        .width(185.0)
                        .show_ui(ui, |ui| {
                            for policy in WatchDeletePolicy::ALL {
                                if ui
                                    .selectable_value(
                                        &mut self.watch_delete_policy,
                                        policy,
                                        policy.label_in(lang),
                                    )
                                    .changed()
                                {
                                    watch_policy_changed = true;
                                }
                            }
                        });
                });
                if watch_policy_changed {
                    self.save_config();
                }

                ui.add_space(6.0);
                if ui
                    .add_enabled(
                        !self.watch_active,
                        egui::Checkbox::new(
                            &mut self.watch_recursive,
                            tr(
                                lang,
                                "하위 폴더 포함 감시",
                                "Include subfolders",
                                "サブフォルダも監視",
                            ),
                        ),
                    )
                    .changed()
                {
                    self.save_config();
                }

                if ui
                    .add_enabled(
                        !self.watch_active,
                        egui::Checkbox::new(
                            &mut self.watch_encrypt_existing,
                            tr(
                                lang,
                                "시작 시 기존 파일 일괄 암호화",
                                "Encrypt existing files on start",
                                "開始時に既存ファイルを一括暗号化",
                            ),
                        ),
                    )
                    .changed()
                {
                    self.save_config();
                }

                if let Some(active_out) = &self.active_watch_output_dir {
                    ui.label(
                        RichText::new(format!(
                            "→ {}: {}",
                            tr(lang, "출력", "Output", "出力"),
                            active_out.display()
                        ))
                        .size(11.5)
                        .color(Color32::from_rgb(125, 211, 252)),
                    );
                }
            });
        });
    }
}
