//! Encrypted vault list rendering, search filtering, and per-vault actions.

use super::*;

impl FfenApp {
    pub(super) fn render_vault_list(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        let pal = ThemePalette::for_ctx(ui.ctx());
        section_card(ui, |ui| {
            let mut search_changed = false;
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        tr(lang, "볼트 목록", "Vaults", "ボルト一覧"),
                        self.vault_cache.len()
                    ))
                    .size(14.5)
                    .strong()
                    .color(pal.text_primary),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(
                            !self.busy,
                            egui::Button::new(tr(lang, "새로고침", "Refresh", "更新")),
                        )
                        .clicked()
                    {
                        self.send_command(WorkerCommand::RefreshVaults);
                    }

                    if ui
                        .add_enabled(
                            !self.busy && !self.vault_cache.is_empty(),
                            egui::Button::new(tr(
                                lang,
                                "전체 검사",
                                "Verify All",
                                "一括検証",
                            )),
                        )
                        .on_hover_text(tr(
                            lang,
                            "모든 내부 키·파일·해시를 검사합니다. 파일 평문은 디스크에 저장하지 않습니다.",
                            "Verify every inner key, file and digest without saving file plaintext to disk.",
                            "内部の鍵・ファイル・ハッシュをすべて検証します。ファイルの平文はディスクに保存しません。",
                        ))
                        .clicked()
                    {
                        self.send_command(WorkerCommand::VerifyAllVaults);
                    }

                    let sort_label = match self.vault_sort {
                        VaultSort::Newest => tr(lang, "최신순", "Newest", "新しい順"),
                        VaultSort::NameAsc => tr(lang, "이름 (A-Z)", "Name (A-Z)", "名前 (昇順)"),
                        VaultSort::NameDesc => tr(lang, "이름 (Z-A)", "Name (Z-A)", "名前 (降順)"),
                    };
                    egui::ComboBox::from_id_salt("vault_sort_selector")
                        .selected_text(sort_label)
                        .width(96.0)
                        .show_ui(ui, |ui| {
                            if ui
                                .selectable_value(
                                    &mut self.vault_sort,
                                    VaultSort::Newest,
                                    tr(lang, "최신순", "Newest", "新しい順"),
                                )
                                .changed()
                            {
                                search_changed = true;
                            }
                            if ui
                                .selectable_value(
                                    &mut self.vault_sort,
                                    VaultSort::NameAsc,
                                    tr(lang, "이름 (A-Z)", "Name (A-Z)", "名前 (昇順)"),
                                )
                                .changed()
                            {
                                search_changed = true;
                            }
                            if ui
                                .selectable_value(
                                    &mut self.vault_sort,
                                    VaultSort::NameDesc,
                                    tr(lang, "이름 (Z-A)", "Name (Z-A)", "名前 (降順)"),
                                )
                                .changed()
                            {
                                search_changed = true;
                            }
                        });

                    if ui
                        .checkbox(
                            &mut self.vault_only_missing,
                            tr(lang, "누락만", "Missing", "不在のみ"),
                        )
                        .changed()
                    {
                        search_changed = true;
                    }

                    if !self.vault_search.is_empty()
                        && ui
                            .small_button("✕")
                            .on_hover_text(tr(lang, "검색어 지우기", "Clear search", "検索をクリア"))
                            .clicked()
                    {
                        self.vault_search.clear();
                        search_changed = true;
                    }

                    let search_resp = ui.add(
                        TextEdit::singleline(&mut self.vault_search)
                            .hint_text(tr(
                                lang,
                                "볼트 검색 (Ctrl+F)...",
                                "Search vaults (Ctrl+F)...",
                                "ボルトを検索 (Ctrl+F)...",
                            ))
                            .desired_width(180.0),
                    );
                    if self.focus_vault_search {
                        search_resp.request_focus();
                        self.focus_vault_search = false;
                    }
                    if search_resp.changed() {
                        search_changed = true;
                    }
                });
            });

            if search_changed {
                self.rebuild_filtered_vaults();
            }

            ui.add_space(6.0);

            if self.vault_cache.is_empty() {
                ui.label(
                    RichText::new(tr(
                        lang,
                        "등록된 볼트가 없습니다. 파일이나 폴더를 드래그 앤 드롭하여 첫 번째 볼트를 생성하세요.",
                        "No vaults registered yet. Drag and drop a file or folder to create your first vault.",
                        "登録されたボルトがありません。ファイルまたはフォルダをドラッグ＆ドロップして最初のボルトを作成してください。",
                    ))
                    .size(12.5)
                    .color(Color32::from_rgb(148, 163, 184)),
                );
                return;
            }

            if self.filtered_vault_indices.is_empty() {
                ui.label(
                    RichText::new(tr(
                        lang,
                        "검색 조건과 일치하는 볼트가 없습니다.",
                        "No vaults match your search query.",
                        "検索条件に一致するボルトがありません。",
                    ))
                    .size(12.5)
                    .color(Color32::from_rgb(148, 163, 184)),
                );
                return;
            }

            let mut decrypt_request: Option<PathBuf> = None;
            let mut inspect_request: Option<PathBuf> = None;
            let mut reencrypt_request: Option<PathBuf> = None;
            let mut relink_request: Option<(Uuid, PathBuf)> = None;
            let mut open_delete_modal: Option<PendingVaultDelete> = None;
            let busy = self.busy;

            let total_rows = self.filtered_vault_indices.len();
            ScrollArea::vertical()
                .id_salt("vault_list_scroll")
                .auto_shrink([false, true])
                .max_height(420.0)
                .show_rows(ui, VAULT_ROW_HEIGHT, total_rows, |ui, row_range| {
                    for row_idx in row_range {
                        let Some(&cache_idx) = self.filtered_vault_indices.get(row_idx) else {
                            continue;
                        };
                        let entry = &self.vault_cache[cache_idx];
                        let vault = &entry.vault;
                        let vault_id = vault.id;
                        let (layer_label, badge_bg, badge_fg) = match vault.kind {
                            KeyEntryKind::OuterWrapper => (
                                tr(lang, "3중 폴더", "3-Layer Folder", "3層フォルダ"),
                                Color32::from_rgb(49, 46, 129),
                                Color32::from_rgb(165, 180, 252),
                            ),
                            KeyEntryKind::Folder => (
                                tr(lang, "2중 파일", "2-Layer File", "2層ファイル"),
                                Color32::from_rgb(19, 78, 74),
                                Color32::from_rgb(94, 234, 212),
                            ),
                            KeyEntryKind::File => (
                                tr(lang, "단일 파일", "Single File", "単一ファイル"),
                                Color32::from_rgb(39, 46, 60),
                                Color32::from_rgb(203, 213, 225),
                            ),
                        };

                        Frame::new()
                            .fill(pal.inset_bg)
                            .stroke(Stroke::new(1.0_f32, pal.card_stroke))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(&vault.original_name)
                                                    .size(14.0)
                                                    .strong()
                                                    .color(pal.text_primary),
                                            );
                                            status_badge(ui, layer_label, badge_bg, badge_fg);
                                            if let Some(health) = self.vault_health.get(&vault_id) {
                                                match health {
                                                    VaultHealthStatus::Healthy => status_badge(
                                                        ui,
                                                        tr(lang, "✓ 정상", "✓ OK", "✓ 正常"),
                                                        if pal.dark {
                                                            Color32::from_rgb(16, 62, 52)
                                                        } else {
                                                            Color32::from_rgb(209, 250, 229)
                                                        },
                                                        pal.success,
                                                    ),
                                                    VaultHealthStatus::MissingPath
                                                    | VaultHealthStatus::MissingFile => {
                                                        status_badge(
                                                            ui,
                                                            tr(lang, "! 누락", "! Missing", "! 不在"),
                                                            pal.warn_bg,
                                                            pal.warning,
                                                        )
                                                    }
                                                    VaultHealthStatus::Corrupted(_) => {
                                                        status_badge(
                                                            ui,
                                                            tr(lang, "✕ 손상", "✕ Corrupt", "✕ 破損"),
                                                            pal.danger_bg,
                                                            pal.danger,
                                                        )
                                                    }
                                                }
                                            }
                                            ui.label(
                                                RichText::new(&vault.algorithm)
                                                    .monospace()
                                                    .size(11.5)
                                                    .color(Color32::from_rgb(148, 163, 184)),
                                            );
                                        });

                                        ui.label(
                                            RichText::new(&entry.subtitle)
                                                .size(11.5)
                                                .color(Color32::from_rgb(148, 163, 184)),
                                        );

                                        if let Some(path_str) = &vault.vault_path {
                                            ui.add(
                                                egui::Label::new(
                                                    RichText::new(path_str)
                                                        .monospace()
                                                        .size(11.0)
                                                        .color(Color32::from_rgb(100, 116, 139)),
                                                )
                                                .truncate(),
                                            )
                                            .on_hover_text(path_str);
                                        }
                                    });

                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let has_path = entry.file_exists;

                                        if ui
                                            .add_enabled(
                                                !busy,
                                                egui::Button::new(
                                                    RichText::new(tr(lang, "삭제", "Delete", "削除"))
                                                        .color(Color32::from_rgb(248, 113, 113)),
                                                ),
                                            )
                                            .on_hover_text(tr(
                                                lang,
                                                "Keystore 기록 삭제 또는 .ffen 파일까지 함께 삭제할지 선택합니다.",
                                                "Choose to remove only the Keystore record or also delete the .ffen file.",
                                                "Keystoreの記録のみ削除するか、.ffenファイルも一緒に削除するか選択します。",
                                            ))
                                            .clicked()
                                        {
                                            open_delete_modal = Some(PendingVaultDelete {
                                                vault_id,
                                                original_name: vault.original_name.clone(),
                                                vault_path: vault.vault_path.as_deref().map(PathBuf::from),
                                                file_exists: has_path,
                                            });
                                        }

                                        // Relink vault path button when missing on disk
                                        if !has_path
                                            && ui
                                                .add_enabled(
                                                    !busy,
                                                    egui::Button::new(
                                                        RichText::new(tr(
                                                            lang,
                                                            "경로 재지정",
                                                            "Relink",
                                                            "パス再指定",
                                                        ))
                                                        .color(Color32::from_rgb(251, 191, 36)),
                                                    ),
                                                )
                                                .on_hover_text(tr(
                                                    lang,
                                                    "이동된 .ffen 파일을 선택해 Keystore 경로를 다시 연결합니다.",
                                                    "Select a moved .ffen file to relink its path in the Keystore.",
                                                    "移動した .ffen ファイルを選択してKeystoreのパスを再関連付けします。",
                                                ))
                                                .clicked()
                                        {
                                            if let Some(new_path) = rfd::FileDialog::new()
                                                .add_filter("ffen Vault", &["ffen"])
                                                .pick_file()
                                            {
                                                relink_request = Some((vault_id, new_path));
                                            }
                                        }

                                        if ui
                                            .add_enabled(
                                                !busy && has_path,
                                                egui::Button::new(tr(
                                                    lang,
                                                    "키 교체",
                                                    "Re-key",
                                                    "鍵交換",
                                                )),
                                            )
                                            .on_hover_text(tr(
                                                lang,
                                                "새 랜덤 데이터 키로 볼트를 재암호화해 새 .ffen 파일을 생성합니다.",
                                                "Re-encrypt this vault with fresh random data keys into a new .ffen file.",
                                                "新しいランダム鍵でボルトを再暗号化し、新しい .ffen ファイルを作成します。",
                                            ))
                                            .clicked()
                                        {
                                            if let Some(path_str) = &vault.vault_path {
                                                reencrypt_request = Some(PathBuf::from(path_str));
                                            }
                                        }

                                        if ui
                                            .add_enabled(
                                                !busy && has_path,
                                                egui::Button::new(tr(
                                                    lang,
                                                    "미리보기",
                                                    "Preview",
                                                    "プレビュー",
                                                )),
                                            )
                                            .on_hover_text(tr(
                                                lang,
                                                "볼트 내부 파일 목록을 확인하고 원하는 파일만 선택 복호화합니다.",
                                                "Inspect files inside the vault and selectively decrypt specific files.",
                                                "ボルト内のファイル一覧を確認し、必要なファイルのみを選択復号します。",
                                            ))
                                            .clicked()
                                        {
                                            if let Some(path_str) = &vault.vault_path {
                                                inspect_request = Some(PathBuf::from(path_str));
                                            }
                                        }

                                        let btn = ui
                                            .add_enabled(
                                                !busy && has_path,
                                                egui::Button::new(
                                                    RichText::new(tr(
                                                        lang,
                                                        "복호화",
                                                        "Decrypt",
                                                        "復号",
                                                    ))
                                                    .strong(),
                                                ),
                                            )
                                            .on_disabled_hover_text(if !has_path {
                                                tr(
                                                    lang,
                                                    "원래 경로에서 .ffen 파일을 찾을 수 없습니다.",
                                                    "Could not find the .ffen file at its original path.",
                                                    "元のパスで .ffen ファイルが見つかりません。",
                                                )
                                            } else {
                                                tr(
                                                    lang,
                                                    "다른 작업이 진행 중입니다.",
                                                    "Another operation is in progress.",
                                                    "別の処理が進行中です。",
                                                )
                                            });

                                        if btn.clicked() {
                                            if let Some(path_str) = &vault.vault_path {
                                                decrypt_request = Some(PathBuf::from(path_str));
                                            }
                                        }
                                    });
                                });
                            });

                        ui.add_space(4.0);
                    }
                });

            if let Some(vault_path) = decrypt_request {
                self.send_command(WorkerCommand::DecryptVault {
                    vault_path,
                    output_dir: self.output_dir.clone(),
                });
            }
            if let Some(vault_path) = inspect_request {
                self.send_command(WorkerCommand::InspectVault { vault_path });
            }
            if let Some(vault_path) = reencrypt_request {
                self.send_command(WorkerCommand::ReencryptVault {
                    vault_path,
                    output_dir: self.output_dir.clone(),
                });
            }
            if let Some((vault_id, new_path)) = relink_request {
                self.send_command(WorkerCommand::RelinkVault { vault_id, new_path });
            }
            if let Some(pending) = open_delete_modal {
                self.pending_vault_delete = Some(pending);
            }
        });
    }
}
