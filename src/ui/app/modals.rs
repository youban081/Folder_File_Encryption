//! Modal dialogs: 2-step original deletion, vault deletion, and vault preview / partial decryption.

use super::*;

impl FfenApp {
    pub(super) fn render_delete_original_modal(&mut self, ctx: &egui::Context) {
        let Some(pending_snapshot) = self.pending_original_delete.clone() else {
            return;
        };
        let lang = self.language;

        // Dim background and absorb stray pointer clicks while modal is open.
        let screen_rect = ctx.content_rect();
        egui::Area::new(egui::Id::unique("delete_original_modal_backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(screen_rect.min)
            .interactable(true)
            .show(ctx, |ui| {
                let (rect, _) = ui.allocate_exact_size(screen_rect.size(), egui::Sense::click());
                ui.painter()
                    .rect_filled(rect, 0.0, Color32::from_black_alpha(150));
            });

        let title = match pending_snapshot.step {
            DeleteOriginalStep::ConfirmDelete => tr(
                lang,
                "원본 파일 삭제 확인",
                "Confirm Original Deletion",
                "元ファイルの削除確認",
            ),
            DeleteOriginalStep::ChooseMethod => tr(
                lang,
                "원본 삭제 방식 선택",
                "Choose Deletion Method",
                "削除方法の選択",
            ),
        };

        enum ModalAction {
            Keep,
            ProceedToChooseMethod,
            BackToConfirm,
            DeleteWithMode(OriginalDeleteMode),
        }

        let mut action: Option<ModalAction> = None;

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            action = Some(match pending_snapshot.step {
                DeleteOriginalStep::ConfirmDelete => ModalAction::Keep,
                DeleteOriginalStep::ChooseMethod => ModalAction::BackToConfirm,
            });
        }

        let pal = ThemePalette::for_ctx(ctx);
        let modal_w = (ctx.content_rect().width() - 32.0).clamp(320.0, 540.0);
        let busy = self.busy;
        egui::Window::new(title)
            .id(egui::Id::unique("delete_original_modal_window"))
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .min_width(modal_w)
            .max_width(modal_w)
            .show(ctx, |ui| {
                match pending_snapshot.step {
                    DeleteOriginalStep::ConfirmDelete => {
                        Frame::new()
                            .fill(Color32::from_rgb(16, 44, 48))
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(45, 212, 191)))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(tr(
                                        lang,
                                        "암호화 및 무결성 검증(AEAD + SHA-256)이 완료되었습니다.",
                                        "Encryption and integrity verification (AEAD + SHA-256) completed.",
                                        "暗号化および整合性検証(AEAD + SHA-256)が完了しました。",
                                    ))
                                    .size(12.5)
                                    .strong()
                                    .color(Color32::from_rgb(94, 234, 212)),
                                );
                            });

                        ui.add_space(10.0);

                        let count = pending_snapshot.paths.len();
                        let prompt_text = if count == 1 {
                            tr(
                                lang,
                                "암호화된 원본 항목을 삭제하시겠습니까?",
                                "Do you want to delete the encrypted original item?",
                                "暗号化した元の項目を削除しますか？",
                            )
                            .to_string()
                        } else {
                            match lang {
                                Language::Korean => {
                                    format!("암호화된 원본 항목 {count}개를 삭제하시겠습니까?")
                                }
                                Language::English => {
                                    format!("Do you want to delete the {count} encrypted original items?")
                                }
                                Language::Japanese => {
                                    format!("暗号化した元の項目 {count}件を削除しますか？")
                                }
                            }
                        };
                        ui.label(
                            RichText::new(prompt_text)
                                .size(14.0)
                                .strong()
                                .color(pal.text_primary),
                        );

                        ui.add_space(8.0);
                        render_delete_target_list(
                            ui,
                            &pending_snapshot.paths,
                            &pending_snapshot.is_dirs,
                            lang,
                        );

                        ui.add_space(12.0);
                        ui.separator();
                        ui.add_space(8.0);

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add_enabled(
                                    !busy,
                                    egui::Button::new(
                                        RichText::new(tr(lang, "삭제", "Delete", "削除"))
                                            .strong()
                                            .color(Color32::WHITE),
                                    )
                                    .fill(Color32::from_rgb(217, 119, 6))
                                    .min_size(egui::vec2(96.0, 32.0)),
                                )
                                .clicked()
                            {
                                action = Some(ModalAction::ProceedToChooseMethod);
                            }

                            ui.add_space(8.0);

                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(tr(
                                            lang,
                                            "보존 (삭제 안 함)",
                                            "Keep (Do Not Delete)",
                                            "保持 (削除しない)",
                                        ))
                                        .strong(),
                                    )
                                    .min_size(egui::vec2(130.0, 32.0)),
                                )
                                .clicked()
                            {
                                action = Some(ModalAction::Keep);
                            }
                        });
                    }
                    DeleteOriginalStep::ChooseMethod => {
                        let count = pending_snapshot.paths.len();
                        let prompt_text = if count == 1 {
                            tr(
                                lang,
                                "원본 항목을 어떤 방식으로 삭제하시겠습니까?",
                                "How would you like to delete the original item?",
                                "元の項目をどの方法で削除しますか？",
                            )
                            .to_string()
                        } else {
                            match lang {
                                Language::Korean => {
                                    format!("원본 항목 {count}개를 어떤 방식으로 삭제하시겠습니까?")
                                }
                                Language::English => {
                                    format!("How would you like to delete the {count} original items?")
                                }
                                Language::Japanese => {
                                    format!("元の項目 {count}件をどの方法で削除しますか？")
                                }
                            }
                        };
                        ui.label(
                            RichText::new(prompt_text)
                                .size(14.0)
                                .strong()
                                .color(pal.text_primary),
                        );

                        ui.add_space(8.0);
                        render_delete_target_list(
                            ui,
                            &pending_snapshot.paths,
                            &pending_snapshot.is_dirs,
                            lang,
                        );

                        ui.add_space(10.0);

                        Frame::new()
                            .fill(Color32::from_rgb(42, 26, 20))
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(217, 119, 6)))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(tr(
                                        lang,
                                        "• 휴지통으로 이동: 휴지통에서 필요 시 원본을 복원할 수 있습니다.",
                                        "• Move to Recycle Bin: You can restore the original from the Recycle Bin if needed.",
                                        "• ゴミ箱へ移動: 必要に応じてゴミ箱から元のファイルを復元できます。",
                                    ))
                                    .size(12.0)
                                    .color(Color32::from_rgb(226, 232, 240)),
                                );
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(tr(
                                        lang,
                                        "• 완전히 삭제: 디스크에서 즉시 영구 삭제되며 복구할 수 없습니다.",
                                        "• Delete Permanently: Immediately and permanently removed from disk; cannot be recovered.",
                                        "• 完全に削除: ディスクから即座に完全削除され、復元できません。",
                                    ))
                                    .size(12.0)
                                    .color(Color32::from_rgb(253, 186, 116)),
                                );
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(tr(
                                        lang,
                                        "• 보안 삭제 (덮어쓰기): 난수·0으로 덮어쓴 뒤 삭제합니다. (SSD는 웨어 레벨링 특성상 완전 소거가 보장되지 않을 수 있음)",
                                        "• Secure Wipe (Overwrite): Overwrites with random bytes and zeros before removal. (SSD wear-leveling may not guarantee complete erasure)",
                                        "• 完全消去 (上書き): 乱数と0で上書きしてから削除します。(SSDはウェアレベリングの特性上、完全消去が保証されない場合があります)",
                                    ))
                                    .size(11.5)
                                    .color(Color32::from_rgb(252, 165, 165)),
                                );
                            });

                        ui.add_space(12.0);
                        ui.separator();
                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            if ui
                                .add(
                                    egui::Button::new(tr(
                                        lang,
                                        "뒤로 (Esc)",
                                        "Back (Esc)",
                                        "戻る (Esc)",
                                    ))
                                    .min_size(egui::vec2(76.0, 32.0)),
                                )
                                .clicked()
                            {
                                action = Some(ModalAction::BackToConfirm);
                            }

                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(tr(
                                                lang,
                                                "보안 삭제",
                                                "Secure Wipe",
                                                "完全消去",
                                            ))
                                            .strong()
                                            .color(Color32::from_rgb(254, 226, 226)),
                                        )
                                        .fill(Color32::from_rgb(127, 29, 29))
                                        .min_size(egui::vec2(86.0, 32.0)),
                                    )
                                    .on_hover_text(tr(
                                        lang,
                                        "난수 + 0으로 덮어쓴 뒤 영구 삭제합니다.",
                                        "Overwrites with random bytes and zeros before permanent deletion.",
                                        "乱数と0で上書きした後、完全に削除します。",
                                    ))
                                    .clicked()
                                {
                                    action = Some(ModalAction::DeleteWithMode(
                                        OriginalDeleteMode::SecureWipe,
                                    ));
                                }

                                ui.add_space(6.0);

                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(tr(
                                                lang,
                                                "완전히 삭제",
                                                "Delete Permanently",
                                                "完全に削除",
                                            ))
                                            .strong()
                                            .color(Color32::from_rgb(254, 226, 226)),
                                        )
                                        .fill(Color32::from_rgb(185, 28, 28))
                                        .min_size(egui::vec2(96.0, 32.0)),
                                    )
                                    .clicked()
                                {
                                    action = Some(ModalAction::DeleteWithMode(
                                        OriginalDeleteMode::Permanent,
                                    ));
                                }

                                ui.add_space(6.0);

                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(tr(
                                                lang,
                                                "휴지통으로 이동",
                                                "Recycle Bin",
                                                "ゴミ箱へ移動",
                                            ))
                                            .strong()
                                            .color(Color32::from_rgb(10, 20, 24)),
                                        )
                                        .fill(Color32::from_rgb(45, 212, 191))
                                        .min_size(egui::vec2(118.0, 32.0)),
                                    )
                                    .clicked()
                                {
                                    action = Some(ModalAction::DeleteWithMode(
                                        OriginalDeleteMode::Trash,
                                    ));
                                }

                                ui.add_space(6.0);

                                if ui
                                    .add(
                                        egui::Button::new(tr(lang, "취소", "Cancel", "キャンセル"))
                                            .min_size(egui::vec2(56.0, 32.0)),
                                    )
                                    .clicked()
                                {
                                    action = Some(ModalAction::Keep);
                                }
                            });
                        });
                    }
                }
            });

        if let Some(act) = action {
            match act {
                ModalAction::Keep => {
                    self.pending_original_delete = None;
                    self.push_log(
                        LogLevel::Info,
                        tr(
                            lang,
                            "원본 항목을 삭제하지 않고 보존했습니다.",
                            "Kept original item(s) without deleting.",
                            "元の項目を削除せずに保持しました。",
                        ),
                    );
                }
                ModalAction::ProceedToChooseMethod => {
                    if let Some(pending) = &mut self.pending_original_delete {
                        pending.step = DeleteOriginalStep::ChooseMethod;
                    }
                }
                ModalAction::BackToConfirm => {
                    if let Some(pending) = &mut self.pending_original_delete {
                        pending.step = DeleteOriginalStep::ConfirmDelete;
                    }
                }
                ModalAction::DeleteWithMode(mode) => {
                    if let Some(pending) = self.pending_original_delete.take() {
                        self.send_command(WorkerCommand::DeleteOriginalPaths {
                            paths: pending.paths,
                            mode,
                        });
                    }
                }
            }
        }
    }

    pub(super) fn render_vault_delete_modal(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.pending_vault_delete.clone() else {
            return;
        };
        let lang = self.language;

        render_modal_backdrop(ctx, "vault_delete_modal_backdrop");

        enum VaultDeleteAction {
            Cancel,
            RecordOnly,
            WithFile(OriginalDeleteMode),
        }

        let mut action: Option<VaultDeleteAction> = None;
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            action = Some(VaultDeleteAction::Cancel);
        }

        let pal = ThemePalette::for_ctx(ctx);
        let modal_w = (ctx.content_rect().width() - 32.0).clamp(320.0, 500.0);
        let busy = self.busy;
        egui::Window::new(tr(
            lang,
            "볼트 삭제 확인",
            "Confirm Vault Deletion",
            "ボルトの削除確認",
        ))
        .id(egui::Id::unique("vault_delete_modal_window"))
        .order(egui::Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .min_width(modal_w)
        .max_width(modal_w)
        .show(ctx, |ui| {
            let prompt = match lang {
                Language::Korean => {
                    format!("'{}' 볼트를 삭제하시겠습니까?", pending.original_name)
                }
                Language::English => {
                    format!("Delete vault '{}'?", pending.original_name)
                }
                Language::Japanese => {
                    format!("ボルト「{}」を削除しますか？", pending.original_name)
                }
            };
            ui.label(
                RichText::new(prompt)
                    .size(14.0)
                    .strong()
                    .color(pal.text_primary),
            );
            ui.add_space(6.0);
            if let Some(p) = &pending.vault_path {
                ui.label(
                    RichText::new(p.display().to_string())
                        .monospace()
                        .size(11.5)
                        .color(pal.text_muted),
                );
            }
            ui.add_space(8.0);
            Frame::new()
                .fill(Color32::from_rgb(42, 26, 20))
                .stroke(Stroke::new(1.0_f32, Color32::from_rgb(217, 119, 6)))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(egui::Margin::symmetric(12, 8))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "주의: Keystore에서 키 기록을 삭제하면 백업이 없는 한 해당 .ffen 볼트를 다시 복호화할 수 없습니다.",
                            "Warning: Deleting the key record from the Keystore makes the .ffen vault permanently undecryptable unless you have a backup.",
                            "注意: Keystoreから鍵記録を削除すると、バックアップがない限りその .ffen ボルトを二度と復号できなくなります。",
                        ))
                        .size(12.0)
                        .color(Color32::from_rgb(253, 186, 116)),
                    );
                });

            ui.add_space(12.0);
            ui.separator();
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                if ui
                    .add(
                        egui::Button::new(tr(lang, "취소 (Esc)", "Cancel (Esc)", "キャンセル (Esc)"))
                            .min_size(egui::vec2(76.0, 32.0)),
                    )
                    .clicked()
                {
                    action = Some(VaultDeleteAction::Cancel);
                }

                if ui
                    .add_enabled(
                        !busy,
                        egui::Button::new(
                            RichText::new(tr(
                                lang,
                                "기록만 삭제",
                                "Record Only",
                                "記録のみ削除",
                            ))
                            .strong(),
                        )
                        .min_size(egui::vec2(96.0, 32.0)),
                    )
                    .on_hover_text(tr(
                        lang,
                        "Keystore 기록만 지우고 .ffen 파일은 디스크에 남깁니다.",
                        "Removes only the Keystore record and keeps the .ffen file on disk.",
                        "Keystoreの記録のみを削除し、.ffenファイルはディスクに残します。",
                    ))
                    .clicked()
                {
                    action = Some(VaultDeleteAction::RecordOnly);
                }

                if pending.file_exists {
                    if ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(
                                RichText::new(tr(
                                    lang,
                                    "기록 + .ffen 휴지통",
                                    "Record + Trash .ffen",
                                    "記録 + .ffenをゴミ箱へ",
                                ))
                                .strong()
                                .color(Color32::from_rgb(10, 20, 24)),
                            )
                            .fill(Color32::from_rgb(45, 212, 191))
                            .min_size(egui::vec2(138.0, 32.0)),
                        )
                        .clicked()
                    {
                        action = Some(VaultDeleteAction::WithFile(OriginalDeleteMode::Trash));
                    }

                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(tr(
                                    lang,
                                    "기록 + .ffen 완전 삭제",
                                    "Record + Delete .ffen",
                                    "記録 + .ffenを完全削除",
                                ))
                                .strong()
                                .color(Color32::from_rgb(254, 226, 226)),
                            )
                            .fill(Color32::from_rgb(153, 27, 27))
                            .min_size(egui::vec2(146.0, 32.0)),
                        )
                        .clicked()
                    {
                        action = Some(VaultDeleteAction::WithFile(OriginalDeleteMode::Permanent));
                    }
                }
            });
        });

        if let Some(act) = action {
            self.pending_vault_delete = None;
            match act {
                VaultDeleteAction::Cancel => {}
                VaultDeleteAction::RecordOnly => {
                    self.send_command(WorkerCommand::DeleteVaultWithFile {
                        vault_id: pending.vault_id,
                        vault_path: None,
                        delete_file_mode: None,
                    });
                }
                VaultDeleteAction::WithFile(mode) => {
                    self.send_command(WorkerCommand::DeleteVaultWithFile {
                        vault_id: pending.vault_id,
                        vault_path: pending.vault_path,
                        delete_file_mode: Some(mode),
                    });
                }
            }
        }
    }

    pub(super) fn render_vault_preview_modal(&mut self, ctx: &egui::Context) {
        if self.vault_preview.is_none() {
            return;
        }
        let lang = self.language;
        let pal = ThemePalette::for_ctx(ctx);

        render_modal_backdrop(ctx, "vault_preview_modal_backdrop");

        let esc_pressed = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut close_modal = esc_pressed;
        let mut decrypt_selected_req: Option<(PathBuf, Vec<String>)> = None;
        let mut decrypt_all_req: Option<PathBuf> = None;
        let busy = self.busy;

        if let Some(preview) = &mut self.vault_preview {
            let total_entries = preview.inspection.entries.len();
            let total_bytes = preview.total_bytes;
            let modal_w = (ctx.content_rect().width() - 32.0).clamp(320.0, 580.0);

            let title = format!(
                "{} — {}",
                tr(lang, "볼트 미리보기", "Vault Preview", "ボルトプレビュー"),
                preview.inspection.root_name
            );
            egui::Window::new(title)
                .id(egui::Id::unique("vault_preview_modal_window"))
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .min_width(modal_w)
                .max_width(modal_w)
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let layers_badge = match lang {
                            Language::Korean => {
                                format!("{}중 암호화", preview.inspection.layer_count)
                            }
                            Language::English => {
                                format!("{}-Layer Encryption", preview.inspection.layer_count)
                            }
                            Language::Japanese => {
                                format!("{}層暗号化", preview.inspection.layer_count)
                            }
                        };
                        status_badge(
                            ui,
                            &layers_badge,
                            Color32::from_rgb(19, 78, 74),
                            Color32::from_rgb(94, 234, 212),
                        );
                        let summary_text = match lang {
                            Language::Korean => format!(
                                "총 {}개 파일 ({})  •  선택됨: {}개",
                                total_entries,
                                format_bytes(total_bytes),
                                preview.selected.len()
                            ),
                            Language::English => format!(
                                "{} file(s) ({})  •  Selected: {}",
                                total_entries,
                                format_bytes(total_bytes),
                                preview.selected.len()
                            ),
                            Language::Japanese => format!(
                                "全{}ファイル ({})  •  選択中: {}件",
                                total_entries,
                                format_bytes(total_bytes),
                                preview.selected.len()
                            ),
                        };
                        ui.label(
                            RichText::new(summary_text)
                                .size(12.5)
                                .color(pal.text_secondary),
                        );
                    });

                    ui.add_space(8.0);

                    let query = preview.search.trim().to_lowercase();
                    let matching_indices: Vec<usize> = preview
                        .rel_paths_lower
                        .iter()
                        .enumerate()
                        .filter(|(_, lower)| query.is_empty() || lower.contains(&query))
                        .map(|(idx, _)| idx)
                        .collect();

                    ui.horizontal(|ui| {
                        let search_resp = ui.add(
                            TextEdit::singleline(&mut preview.search)
                                .hint_text(tr(
                                    lang,
                                    "파일 경로 필터...",
                                    "Filter file paths...",
                                    "ファイルパスで絞り込み...",
                                ))
                                .desired_width(260.0),
                        );
                        if (search_resp.has_focus() || search_resp.lost_focus()) && esc_pressed {
                            close_modal = false;
                        }
                        if ui
                            .small_button(tr(lang, "전체 선택", "Select All", "すべて選択"))
                            .clicked()
                        {
                            for &idx in &matching_indices {
                                preview
                                    .selected
                                    .insert(preview.inspection.entries[idx].rel_path.clone());
                            }
                        }
                        if ui
                            .small_button(tr(lang, "선택 해제", "Clear", "選択解除"))
                            .clicked()
                        {
                            for &idx in &matching_indices {
                                preview
                                    .selected
                                    .remove(&preview.inspection.entries[idx].rel_path);
                            }
                        }
                    });

                    ui.add_space(6.0);

                    Frame::new()
                        .fill(pal.inset_bg)
                        .stroke(Stroke::new(1.0_f32, pal.card_stroke))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            let row_h = ui.text_style_height(&egui::TextStyle::Body).max(20.0);
                            ScrollArea::vertical()
                                .id_salt("vault_preview_entries_scroll")
                                .max_height(260.0)
                                .auto_shrink([false, false])
                                .show_rows(ui, row_h, matching_indices.len(), |ui, row_range| {
                                    for vis_idx in row_range {
                                        let Some(&idx) = matching_indices.get(vis_idx) else {
                                            continue;
                                        };
                                        let entry = &preview.inspection.entries[idx];
                                        let mut checked =
                                            preview.selected.contains(&entry.rel_path);
                                        ui.horizontal(|ui| {
                                            if ui.checkbox(&mut checked, "").changed() {
                                                if checked {
                                                    preview.selected.insert(entry.rel_path.clone());
                                                } else {
                                                    preview.selected.remove(&entry.rel_path);
                                                }
                                            }
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(&entry.rel_path)
                                                        .monospace()
                                                        .size(12.0)
                                                        .color(pal.text_primary),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(&entry.rel_path);
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    ui.label(
                                                        RichText::new(format_bytes(
                                                            entry.plaintext_size,
                                                        ))
                                                        .monospace()
                                                        .size(11.0)
                                                        .color(pal.text_muted),
                                                    );
                                                },
                                            );
                                        });
                                    }
                                });
                        });

                    ui.add_space(12.0);
                    ui.separator();
                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                egui::Button::new(tr(
                                    lang,
                                    "닫기 (Esc)",
                                    "Close (Esc)",
                                    "閉じる (Esc)",
                                ))
                                .min_size(egui::vec2(76.0, 32.0)),
                            )
                            .clicked()
                        {
                            close_modal = true;
                        }

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let selected_count = preview.selected.len();
                            let decrypt_sel_label = match lang {
                                Language::Korean => {
                                    format!("선택 항목 복호화 ({selected_count}개)")
                                }
                                Language::English => {
                                    format!("Decrypt Selected ({selected_count})")
                                }
                                Language::Japanese => {
                                    format!("選択項目を復号 ({selected_count}件)")
                                }
                            };
                            if ui
                                .add_enabled(
                                    !busy && selected_count > 0,
                                    egui::Button::new(
                                        RichText::new(decrypt_sel_label)
                                            .strong()
                                            .color(Color32::from_rgb(10, 20, 24)),
                                    )
                                    .fill(Color32::from_rgb(45, 212, 191))
                                    .min_size(egui::vec2(160.0, 32.0)),
                                )
                                .clicked()
                            {
                                let selected_vec: Vec<String> = preview
                                    .inspection
                                    .entries
                                    .iter()
                                    .filter(|e| preview.selected.contains(&e.rel_path))
                                    .map(|e| e.rel_path.clone())
                                    .collect();
                                decrypt_selected_req =
                                    Some((preview.vault_path.clone(), selected_vec));
                                close_modal = true;
                            }

                            ui.add_space(6.0);

                            if ui
                                .add_enabled(
                                    !busy,
                                    egui::Button::new(
                                        RichText::new(tr(
                                            lang,
                                            "전체 복호화",
                                            "Decrypt All",
                                            "すべて復号",
                                        ))
                                        .strong(),
                                    )
                                    .min_size(egui::vec2(96.0, 32.0)),
                                )
                                .clicked()
                            {
                                decrypt_all_req = Some(preview.vault_path.clone());
                                close_modal = true;
                            }
                        });
                    });
                });
        }

        if close_modal {
            self.vault_preview = None;
        }
        if let Some((vault_path, selected_rel_paths)) = decrypt_selected_req {
            self.send_command(WorkerCommand::DecryptVaultSelected {
                vault_path,
                output_dir: self.output_dir.clone(),
                selected_rel_paths,
            });
        } else if let Some(vault_path) = decrypt_all_req {
            self.send_command(WorkerCommand::DecryptVault {
                vault_path,
                output_dir: self.output_dir.clone(),
            });
        }
    }
}

fn render_delete_target_list(
    ui: &mut egui::Ui,
    paths: &[PathBuf],
    is_dirs: &[bool],
    lang: Language,
) {
    let pal = ThemePalette::for_ctx(ui.ctx());
    Frame::new()
        .fill(pal.inset_bg)
        .stroke(Stroke::new(1.0_f32, pal.card_stroke))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical()
                .id_salt("delete_original_targets_scroll")
                .max_height(140.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for (idx, path) in paths.iter().enumerate() {
                        let is_dir = is_dirs.get(idx).copied().unwrap_or(false);
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| path.display().to_string());
                        let path_str = path.display().to_string();

                        ui.horizontal(|ui| {
                            let (badge_text, bg, fg) = if is_dir {
                                (
                                    tr(lang, "폴더", "Folder", "フォルダ"),
                                    Color32::from_rgb(49, 46, 129),
                                    Color32::from_rgb(165, 180, 252),
                                )
                            } else {
                                (
                                    tr(lang, "파일", "File", "ファイル"),
                                    Color32::from_rgb(19, 78, 74),
                                    Color32::from_rgb(94, 234, 212),
                                )
                            };
                            status_badge(ui, badge_text, bg, fg);
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(&name)
                                        .size(12.5)
                                        .strong()
                                        .color(pal.text_primary),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&path_str)
                                            .monospace()
                                            .size(11.0)
                                            .color(pal.text_muted),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(&path_str);
                            });
                        });
                        ui.add_space(4.0);
                    }
                });
        });
}
