//! Worker event polling, system tray events, idle auto-lock, and drag-and-drop handling.

use super::*;

impl FfenApp {
    pub(super) fn poll_worker_events(&mut self) {
        let mut latest_progress: Option<PipelineProgress> = None;
        let mut saw_activity = false;

        while let Some(event) = self.worker.try_recv() {
            // While a lock acknowledgement is pending, discard stale session events from before
            // the lock so they cannot re-unlock the UI or re-open secret modals.
            if self.lock_pending {
                match event {
                    WorkerEvent::Locked => {
                        self.lock_pending = false;
                        self.clear_unlocked_session_state();
                        latest_progress = None;
                        self.keystore_exists = Keystore::exists(&self.keystore_path);
                    }
                    WorkerEvent::Busy { active, label } => {
                        self.busy = active;
                        self.busy_label = label;
                        if !active {
                            self.progress = None;
                            latest_progress = None;
                        }
                    }
                    _ => {}
                }
                continue;
            }
            match event {
                WorkerEvent::KeystoreInitialized {
                    recovery_key,
                    vaults,
                } => {
                    self.keystore_exists = true;
                    self.unlocked = true;
                    self.set_vaults(vaults);
                    saw_activity = true;
                    self.auth.clear_error();
                    self.auth.open_recovery_key_modal(recovery_key);
                }
                WorkerEvent::Unlocked { vaults } => {
                    self.keystore_exists = true;
                    self.unlocked = true;
                    self.set_vaults(vaults);
                    saw_activity = true;
                    self.auth.clear_error();
                }
                WorkerEvent::Locked => {
                    self.clear_unlocked_session_state();
                    latest_progress = None;
                    self.keystore_exists = Keystore::exists(&self.keystore_path);
                }
                WorkerEvent::VaultList(vaults) => {
                    if self.unlocked {
                        self.set_vaults(vaults);
                    }
                }
                WorkerEvent::VaultInspected {
                    vault_path,
                    inspection,
                } => {
                    if !self.unlocked {
                        continue;
                    }
                    let selected: HashSet<String> = inspection
                        .entries
                        .iter()
                        .map(|e| e.rel_path.clone())
                        .collect();
                    let rel_paths_lower: Vec<String> = inspection
                        .entries
                        .iter()
                        .map(|e| e.rel_path.to_lowercase())
                        .collect();
                    let total_bytes: u64 =
                        inspection.entries.iter().map(|e| e.plaintext_size).sum();
                    self.vault_preview = Some(VaultPreviewState {
                        vault_path,
                        inspection,
                        rel_paths_lower,
                        total_bytes,
                        selected,
                        search: String::new(),
                    });
                    saw_activity = true;
                }
                WorkerEvent::Busy { active, label } => {
                    self.busy = active;
                    self.busy_label = label;
                    if !active {
                        self.progress = None;
                        latest_progress = None;
                    }
                }
                WorkerEvent::Progress(p) => {
                    // Coalesce bursts of progress events: keep only the latest for this frame.
                    latest_progress = Some(p);
                }
                WorkerEvent::EncryptCompleted(res) => {
                    let del_note = if res.original_deleted {
                        tr(
                            self.language,
                            " (원본 안전 삭제 완료)",
                            " (original securely deleted)",
                            " (元ファイルを安全に削除済み)",
                        )
                    } else if res.original_delete_warning.is_some() {
                        tr(
                            self.language,
                            " (원본 변경 감지로 삭제 건너뜀)",
                            " (original kept: source changed during encryption)",
                            " (暗号化中に変更を検出したため元ファイルを保持)",
                        )
                    } else {
                        ""
                    };
                    let msg = match self.language {
                        Language::Korean => format!(
                            "암호화 완료: {} ({}중, {}개 파일){}",
                            res.vault_path.display(),
                            res.layer_count,
                            res.file_count,
                            del_note
                        ),
                        Language::English => format!(
                            "Encryption complete: {} ({}-layer, {} file(s)){}",
                            res.vault_path.display(),
                            res.layer_count,
                            res.file_count,
                            del_note
                        ),
                        Language::Japanese => format!(
                            "暗号化完了: {} ({}層、{}ファイル){}",
                            res.vault_path.display(),
                            res.layer_count,
                            res.file_count,
                            del_note
                        ),
                    };
                    self.push_log(LogLevel::Success, msg);
                }
                WorkerEvent::PromptDeleteOriginals { paths } => {
                    if self.unlocked && !paths.is_empty() {
                        match &mut self.pending_original_delete {
                            Some(pending) => {
                                for p in paths {
                                    if !pending.paths.contains(&p) {
                                        let is_dir = p.is_dir();
                                        pending.paths.push(p);
                                        pending.is_dirs.push(is_dir);
                                    }
                                }
                            }
                            None => {
                                let is_dirs = paths.iter().map(|p| p.is_dir()).collect();
                                self.pending_original_delete = Some(PendingOriginalDelete {
                                    paths,
                                    is_dirs,
                                    step: DeleteOriginalStep::ConfirmDelete,
                                });
                            }
                        }
                    }
                }
                WorkerEvent::DecryptCompleted(res) => {
                    let msg = match self.language {
                        Language::Korean => format!(
                            "복호화 완료: {} ({}개 파일)",
                            res.output_path.display(),
                            res.file_count
                        ),
                        Language::English => format!(
                            "Decryption complete: {} ({} file(s))",
                            res.output_path.display(),
                            res.file_count
                        ),
                        Language::Japanese => format!(
                            "復号完了: {} ({}ファイル)",
                            res.output_path.display(),
                            res.file_count
                        ),
                    };
                    self.push_log(LogLevel::Success, msg);
                }
                WorkerEvent::WatchStatus {
                    active,
                    watch_dir,
                    output_dir,
                } => {
                    self.watch_active = active;
                    self.active_watch_dir = watch_dir;
                    self.active_watch_output_dir = output_dir;
                }
                WorkerEvent::PasswordChanged => {
                    self.clear_password_change_inputs();
                    self.pw_change_pending = false;
                    self.pw_change_status = Some((
                        true,
                        tr(
                            self.language,
                            "마스터 비밀번호가 성공적으로 변경되었습니다.",
                            "Master password changed successfully.",
                            "マスターパスワードが正常に変更されました。",
                        )
                        .to_string(),
                    ));
                }
                WorkerEvent::RecoveryKeyRotated { mut recovery_key } => {
                    self.clear_password_change_inputs();
                    self.rk_rotate_pending = false;
                    if !self.unlocked {
                        recovery_key.zeroize();
                        continue;
                    }
                    self.rk_rotate_status = Some((
                        true,
                        tr(
                            self.language,
                            "새 복구 키가 발급되었습니다. 표시된 창에서 반드시 백업하세요.",
                            "A new recovery key has been issued. Be sure to back it up from the dialog.",
                            "新しいリカバリーキーが発行されました。表示されたウィンドウから必ずバックアップしてください。",
                        )
                        .to_string(),
                    ));
                    self.auth.open_recovery_key_modal(recovery_key);
                    saw_activity = true;
                }
                WorkerEvent::KeystoreImported => {
                    self.keystore_exists = Keystore::exists(&self.keystore_path);
                    self.auth.clear_error();
                    self.push_log(
                        LogLevel::Success,
                        tr(
                            self.language,
                            "백업 Keystore를 가져왔습니다. 마스터 비밀번호로 잠금을 해제하세요.",
                            "Backup keystore imported. Unlock with your master password.",
                            "バックアップKeystoreをインポートしました。マスターパスワードでロック解除してください。",
                        ),
                    );
                }
                WorkerEvent::Log { level, message } => {
                    self.push_log(level, message);
                }
                WorkerEvent::VaultHealthChecked(report) => {
                    self.vault_health.clear();
                    for entry in &report.entries {
                        self.vault_health
                            .insert(entry.vault_id, entry.status.clone());
                    }
                    let level = if report.corrupted > 0 {
                        LogLevel::Error
                    } else if report.missing > 0 {
                        LogLevel::Warning
                    } else {
                        LogLevel::Success
                    };
                    let msg = match self.language {
                        Language::Korean => format!(
                            "전체 볼트 검사 완료: 정상 {}/{}, 경로 누락 {}, 손상 {}",
                            report.healthy, report.total, report.missing, report.corrupted
                        ),
                        Language::English => format!(
                            "Vault health check complete: {}/{} healthy, {} missing, {} corrupted",
                            report.healthy, report.total, report.missing, report.corrupted
                        ),
                        Language::Japanese => format!(
                            "全ボルト検証完了: 正常 {}/{}, 不在 {}, 破損 {}",
                            report.healthy, report.total, report.missing, report.corrupted
                        ),
                    };
                    self.push_log(level, msg);
                }
                WorkerEvent::ReencryptCompleted(res) => {
                    let msg = match self.language {
                        Language::Korean => format!(
                            "키 교체(재암호화) 완료: 새 볼트 {}",
                            res.new_vault_path.display()
                        ),
                        Language::English => format!(
                            "Key rotation (re-encryption) complete: {}",
                            res.new_vault_path.display()
                        ),
                        Language::Japanese => format!(
                            "鍵ローテーション（再暗号化）完了: {}",
                            res.new_vault_path.display()
                        ),
                    };
                    self.push_log(LogLevel::Success, msg);
                }
                WorkerEvent::Error(msg) => {
                    if !self.unlocked {
                        self.auth.set_error(msg);
                    } else {
                        self.push_log(LogLevel::Error, msg.clone());
                        if self.pw_change_pending {
                            self.pw_change_pending = false;
                            self.pw_change_status = Some((false, msg));
                        } else if self.rk_rotate_pending {
                            self.rk_rotate_pending = false;
                            self.rk_rotate_status = Some((false, msg));
                        }
                    }
                }
            }
        }

        if let Some(p) = latest_progress {
            self.progress = Some(p);
        }
        if saw_activity {
            self.last_activity = Instant::now();
        }
    }

    pub(super) fn poll_tray_events(&mut self, ctx: &egui::Context) {
        let actions = match &self.tray {
            Some(tray) => tray.poll_events(),
            None => return,
        };

        for action in actions {
            match action {
                TrayAction::Show => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayAction::QuickLock => {
                    if self.unlocked {
                        self.send_command(WorkerCommand::LockKeystore);
                    } else {
                        self.clear_unlocked_session_state();
                    }
                }
                TrayAction::Quit => {
                    self.quitting = true;
                    self.clear_unlocked_session_state();
                    crate::ui::auth::clear_recovery_clipboard_now();
                    self.worker.shutdown();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }

    pub(super) fn check_auto_lock(&mut self, ctx: &egui::Context) {
        // Check idle expiration FIRST so returning from OS sleep or a long-open native file
        // dialog cannot bypass auto-lock via the focus-regain event.
        if self.unlocked {
            if let Some(limit) = self.auto_lock.duration() {
                if self.last_activity.elapsed() >= limit {
                    let label = self.auto_lock.label_in(self.language);
                    let msg = match self.language {
                        Language::Korean => {
                            format!("유휴 시간({label}) 초과로 볼트를 자동 잠금합니다.")
                        }
                        Language::English => {
                            format!("Auto-locking vault after {label} of inactivity.")
                        }
                        Language::Japanese => {
                            format!("無操作時間({label})経過のためボルトを自動ロックします。")
                        }
                    };
                    self.push_log(LogLevel::Warning, msg);
                    self.send_command(WorkerCommand::LockKeystore);
                    self.last_activity = Instant::now();
                    return;
                }
            }
        }

        let had_input = ctx.input(|i| {
            !i.raw.dropped_files.is_empty()
                || i.events.iter().any(|ev| {
                    matches!(
                        ev,
                        egui::Event::Key { .. }
                            | egui::Event::Text(_)
                            | egui::Event::PointerButton { .. }
                            | egui::Event::PointerMoved(_)
                            | egui::Event::MouseWheel { .. }
                            | egui::Event::Touch { .. }
                    )
                })
        });
        if had_input {
            self.last_activity = Instant::now();
        }
    }

    pub(super) fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        });

        if dropped.is_empty() || !self.unlocked || self.active_tab != AppTab::Workspace {
            return;
        }

        if self.busy {
            self.push_log(
                LogLevel::Warning,
                tr(
                    self.language,
                    "다른 작업이 진행 중입니다. 완료 후 다시 드롭하세요.",
                    "Another operation is in progress. Please drop again after it finishes.",
                    "別の処理が進行中です。完了後に再度ドロップしてください。",
                ),
            );
            return;
        }

        if self.auth.is_recovery_modal_open()
            || self.pending_original_delete.is_some()
            || self.pending_vault_delete.is_some()
            || self.vault_preview.is_some()
        {
            self.push_log(
                LogLevel::Warning,
                tr(
                    self.language,
                    "열려 있는 대화 상자를 먼저 닫은 뒤 다시 드롭하세요.",
                    "Please close the open dialog before dropping files.",
                    "開いているダイアログを閉じてから再度ドロップしてください。",
                ),
            );
            return;
        }

        let mut to_decrypt = Vec::new();
        let mut to_encrypt = Vec::new();

        for path in dropped {
            if is_vault_path(&path) {
                to_decrypt.push(path);
            } else {
                to_encrypt.push(path);
            }
        }

        for vault_path in to_decrypt {
            self.send_command(WorkerCommand::DecryptVault {
                vault_path,
                output_dir: self.output_dir.clone(),
            });
        }

        if !to_encrypt.is_empty() {
            self.send_command(WorkerCommand::EncryptPaths {
                paths: to_encrypt,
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
