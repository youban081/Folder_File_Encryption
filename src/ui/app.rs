//! Main `eframe::App` implementation for `ffen`.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Local;
use egui::{Align, Color32, CornerRadius, Frame, Layout, RichText, ScrollArea, Stroke, TextEdit};
use uuid::Uuid;
use zeroize::Zeroize;

pub use crate::config::AutoLockTimeout;
use crate::config::{AppConfig, OriginalDeletePolicy, WatchDeletePolicy};
use crate::keystore::{KeyEntryKind, Keystore, VaultSummary};
use crate::pipeline::{EncryptOptions, PipelineProgress, VaultInspection};
use crate::ui::auth::{AuthAction, AuthState};
use crate::ui::fonts;
use crate::ui::i18n::{app_window_title, tr, Language};
use crate::ui::manual;
use crate::ui::tray::{SystemTray, TrayAction};
use crate::worker::{LogLevel, OriginalDeleteMode, WorkerCommand, WorkerEvent, WorkerHandle};

const MAX_LOG_ENTRIES: usize = 500;
const MIN_PASSWORD_LEN: usize = 8;
const VAULT_ROW_HEIGHT: f32 = 76.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppTab {
    Workspace,
    Settings,
    Manual,
    Language,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeleteOriginalStep {
    /// Step 1: Ask whether to delete the encrypted original file(s)/folder(s).
    ConfirmDelete,
    /// Step 2: Ask whether to move to the Recycle Bin or permanently delete.
    ChooseMethod,
}

#[derive(Debug, Clone)]
struct PendingOriginalDelete {
    paths: Vec<PathBuf>,
    step: DeleteOriginalStep,
}

#[derive(Debug, Clone)]
struct PendingVaultDelete {
    vault_id: Uuid,
    original_name: String,
    vault_path: Option<PathBuf>,
    file_exists: bool,
}

#[derive(Debug, Clone)]
struct VaultPreviewState {
    vault_path: PathBuf,
    inspection: VaultInspection,
    selected: HashSet<String>,
    search: String,
}

#[derive(Debug, Clone)]
struct LogEntry {
    timestamp: String,
    level: LogLevel,
    message: String,
}

struct CachedVaultEntry {
    vault: VaultSummary,
    name_lower: String,
    path_lower: Option<String>,
    created_local: String,
    subtitle: String,
    file_exists: bool,
}

impl CachedVaultEntry {
    #[cfg_attr(not(test), allow(dead_code))]
    fn from_summary(vault: VaultSummary) -> Self {
        Self::from_summary_in(vault, Language::Korean)
    }

    fn from_summary_in(vault: VaultSummary, lang: Language) -> Self {
        let name_lower = vault.original_name.to_lowercase();
        let path_lower = vault.vault_path.as_deref().map(str::to_lowercase);
        let created_local = vault
            .created_at
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M")
            .to_string();
        let subtitle = format_vault_subtitle(vault.child_count, &created_local, lang);
        let file_exists = vault
            .vault_path
            .as_deref()
            .map(|p| Path::new(p).is_file())
            .unwrap_or(false);
        Self {
            vault,
            name_lower,
            path_lower,
            created_local,
            subtitle,
            file_exists,
        }
    }

    fn update_language(&mut self, lang: Language) {
        self.subtitle = format_vault_subtitle(self.vault.child_count, &self.created_local, lang);
    }
}

fn format_vault_subtitle(child_count: usize, created_local: &str, lang: Language) -> String {
    match lang {
        Language::Korean => format!("하위 항목 {child_count}개  •  생성: {created_local}"),
        Language::English => format!("{child_count} item(s)  •  Created: {created_local}"),
        Language::Japanese => format!("項目数 {child_count}件  •  作成: {created_local}"),
    }
}

/// Top-level `eframe` application state for `ffen`.
pub struct FfenApp {
    worker: WorkerHandle,
    tray: Option<SystemTray>,
    quitting: bool,

    config_path: PathBuf,
    language: Language,
    minimize_to_tray_on_close: bool,

    keystore_path: PathBuf,
    keystore_exists: bool,
    unlocked: bool,
    active_tab: AppTab,
    auth: AuthState,

    auto_lock: AutoLockTimeout,
    last_activity: Instant,

    output_dir: PathBuf,
    delete_policy: OriginalDeletePolicy,

    watch_dir: Option<PathBuf>,
    watch_delete_policy: WatchDeletePolicy,
    watch_recursive: bool,
    watch_encrypt_existing: bool,
    watch_active: bool,
    active_watch_dir: Option<PathBuf>,
    active_watch_output_dir: Option<PathBuf>,

    auto_backup_dir: Option<PathBuf>,

    busy: bool,
    busy_label: String,
    progress: Option<PipelineProgress>,

    vault_cache: Vec<CachedVaultEntry>,
    vault_search: String,
    filtered_vault_indices: Vec<usize>,
    pending_vault_delete: Option<PendingVaultDelete>,
    vault_preview: Option<VaultPreviewState>,
    pending_original_delete: Option<PendingOriginalDelete>,

    // Settings tab: master password change state (zeroized on submit, lock, exit, Drop).
    pw_current: String,
    pw_new: String,
    pw_confirm: String,
    pw_show: bool,
    pw_change_pending: bool,
    pw_change_status: Option<(bool, String)>,

    // Settings tab: recovery key rotation state (zeroized on submit, lock, exit, Drop).
    rk_rotate_password: String,
    rk_rotate_pending: bool,
    rk_rotate_status: Option<(bool, String)>,

    logs: VecDeque<LogEntry>,
}

impl Drop for FfenApp {
    fn drop(&mut self) {
        self.clear_password_change_inputs();
    }
}

impl FfenApp {
    /// Creates a new `FfenApp` wired to an already-spawned [`WorkerHandle`].
    pub fn new(
        worker: WorkerHandle,
        loaded_font: Option<String>,
        on_tray_event: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let config_path = AppConfig::default_path();
        let config = AppConfig::load(&config_path);

        let keystore_path = Keystore::default_path();
        let keystore_exists = Keystore::exists(&keystore_path);
        let delete_policy = config.effective_delete_policy();
        let watch_delete_policy = config.effective_watch_delete_policy();
        let output_dir = config.output_dir.unwrap_or_else(default_output_dir);
        let auto_backup_dir = config.auto_backup_dir;

        let language = config.language;

        let mut app = Self {
            worker,
            tray: None,
            quitting: false,
            config_path,
            language,
            minimize_to_tray_on_close: config.minimize_to_tray_on_close,
            keystore_path,
            keystore_exists,
            unlocked: false,
            active_tab: AppTab::Workspace,
            auth: AuthState::default(),
            auto_lock: config.auto_lock,
            last_activity: Instant::now(),
            output_dir,
            delete_policy,
            watch_dir: config.watch_dir,
            watch_delete_policy,
            watch_recursive: config.watch_recursive,
            watch_encrypt_existing: config.watch_encrypt_existing,
            watch_active: false,
            active_watch_dir: None,
            active_watch_output_dir: None,
            auto_backup_dir: auto_backup_dir.clone(),
            busy: false,
            busy_label: String::new(),
            progress: None,
            vault_cache: Vec::new(),
            vault_search: String::new(),
            filtered_vault_indices: Vec::new(),
            pending_vault_delete: None,
            vault_preview: None,
            pending_original_delete: None,
            pw_current: String::new(),
            pw_new: String::new(),
            pw_confirm: String::new(),
            pw_show: false,
            pw_change_pending: false,
            pw_change_status: None,
            rk_rotate_password: String::new(),
            rk_rotate_pending: false,
            rk_rotate_status: None,
            logs: VecDeque::with_capacity(MAX_LOG_ENTRIES),
        };

        if auto_backup_dir.is_some() {
            app.send_command(WorkerCommand::SetAutoBackupDir {
                dir: auto_backup_dir,
            });
        }

        if let Some(font_path) = loaded_font {
            let msg = match app.language {
                Language::Korean => format!("다국어 폰트 로드 완료: {font_path}"),
                Language::English => format!("Multilingual font loaded: {font_path}"),
                Language::Japanese => format!("多言語フォントを読み込みました: {font_path}"),
            };
            app.push_log(LogLevel::Info, msg);
        } else {
            app.push_log(
                LogLevel::Warning,
                tr(
                    app.language,
                    "Windows 한글/일본어 폰트(malgun.ttf 등)를 찾지 못해 기본 폰트를 사용합니다.",
                    "Could not find Windows CJK fonts (malgun.ttf, etc.); using default font.",
                    "Windowsの日本語/韓国語フォント(malgun.ttf等)が見つからないため、デフォルトフォントを使用します。",
                ),
            );
        }

        match SystemTray::new_with_callback(on_tray_event) {
            Ok(tray) => {
                app.tray = Some(tray);
                app.push_log(
                    LogLevel::Info,
                    tr(
                        app.language,
                        "시스템 트레이 아이콘이 활성화되었습니다.",
                        "System tray icon enabled.",
                        "システムトレイアイコンが有効になりました。",
                    ),
                );
            }
            Err(err) => {
                let msg = match app.language {
                    Language::Korean => format!("시스템 트레이 초기화 건너뜀: {err}"),
                    Language::English => format!("Skipped system tray initialization: {err}"),
                    Language::Japanese => {
                        format!("システムトレイの初期化をスキップしました: {err}")
                    }
                };
                app.push_log(LogLevel::Warning, msg);
            }
        }

        app
    }

    fn apply_language_to_ctx(&self, ctx: &egui::Context) {
        fonts::configure_fonts_for_language(ctx, self.language);
        ctx.send_viewport_cmd(egui::ViewportCommand::Title(
            app_window_title(self.language).to_string(),
        ));
    }

    fn save_config(&mut self) {
        let cfg = AppConfig {
            language: self.language,
            output_dir: Some(self.output_dir.clone()),
            watch_dir: self.watch_dir.clone(),
            delete_original: self.delete_policy != OriginalDeletePolicy::Ask,
            delete_policy: self.delete_policy,
            watch_delete_original: self.watch_delete_policy != WatchDeletePolicy::Keep,
            watch_delete_policy: self.watch_delete_policy,
            watch_recursive: self.watch_recursive,
            watch_encrypt_existing: self.watch_encrypt_existing,
            auto_backup_dir: self.auto_backup_dir.clone(),
            auto_lock: self.auto_lock,
            minimize_to_tray_on_close: self.minimize_to_tray_on_close,
        };
        if let Err(e) = cfg.save(&self.config_path) {
            let msg = match self.language {
                Language::Korean => format!("설정 저장 실패: {e}"),
                Language::English => format!("Failed to save settings: {e}"),
                Language::Japanese => format!("設定の保存に失敗しました: {e}"),
            };
            self.push_log(LogLevel::Warning, msg);
        }
    }

    fn clear_password_change_inputs(&mut self) {
        self.pw_current.zeroize();
        self.pw_current.clear();
        self.pw_new.zeroize();
        self.pw_new.clear();
        self.pw_confirm.zeroize();
        self.pw_confirm.clear();
        self.rk_rotate_password.zeroize();
        self.rk_rotate_password.clear();
    }

    fn push_log(&mut self, level: LogLevel, message: impl Into<String>) {
        if self.logs.len() >= MAX_LOG_ENTRIES {
            self.logs.pop_front();
        }
        self.logs.push_back(LogEntry {
            timestamp: format!("[{}]", Local::now().format("%H:%M:%S")),
            level,
            message: message.into(),
        });
    }

    fn set_vaults(&mut self, vaults: Vec<VaultSummary>) {
        let lang = self.language;
        self.vault_cache = vaults
            .into_iter()
            .map(|v| CachedVaultEntry::from_summary_in(v, lang))
            .collect();
        self.rebuild_filtered_vaults();
    }

    fn refresh_vault_subtitles(&mut self) {
        let lang = self.language;
        for entry in &mut self.vault_cache {
            entry.update_language(lang);
        }
    }

    fn clear_vaults(&mut self) {
        self.vault_cache.clear();
        self.filtered_vault_indices.clear();
    }

    fn rebuild_filtered_vaults(&mut self) {
        let query = self.vault_search.trim().to_lowercase();
        self.filtered_vault_indices.clear();
        if query.is_empty() {
            self.filtered_vault_indices
                .extend(0..self.vault_cache.len());
            return;
        }
        for (i, entry) in self.vault_cache.iter().enumerate() {
            let name_match = entry.name_lower.contains(&query);
            let path_match = entry
                .path_lower
                .as_deref()
                .map(|p| p.contains(&query))
                .unwrap_or(false);
            if name_match || path_match {
                self.filtered_vault_indices.push(i);
            }
        }
    }

    fn next_auto_lock_repaint(&self) -> Option<Duration> {
        if !self.unlocked || self.busy {
            return None;
        }
        let limit = self.auto_lock.duration()?;
        let remaining = limit.saturating_sub(self.last_activity.elapsed());
        Some(remaining.max(Duration::from_millis(50)))
    }

    fn send_command(&mut self, cmd: WorkerCommand) {
        if let Err(e) = self.worker.send(cmd) {
            let msg = match self.language {
                Language::Korean => format!("워커 명령 전송 실패: {e}"),
                Language::English => format!("Failed to send worker command: {e}"),
                Language::Japanese => format!("ワーカーコマンドの送信に失敗しました: {e}"),
            };
            self.push_log(LogLevel::Error, msg);
        }
    }

    fn poll_worker_events(&mut self) {
        let mut latest_progress: Option<PipelineProgress> = None;
        let mut saw_activity = false;

        while let Some(event) = self.worker.try_recv() {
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
                    self.unlocked = false;
                    self.clear_vaults();
                    self.pending_vault_delete = None;
                    self.vault_preview = None;
                    self.pending_original_delete = None;
                    self.clear_password_change_inputs();
                    self.pw_change_pending = false;
                    self.pw_change_status = None;
                    self.rk_rotate_pending = false;
                    self.rk_rotate_status = None;
                    self.watch_active = false;
                    self.active_watch_dir = None;
                    self.active_watch_output_dir = None;
                    self.progress = None;
                    latest_progress = None;
                    self.keystore_exists = Keystore::exists(&self.keystore_path);
                    self.auth.on_locked();
                }
                WorkerEvent::VaultList(vaults) => {
                    self.set_vaults(vaults);
                }
                WorkerEvent::VaultInspected {
                    vault_path,
                    inspection,
                } => {
                    let selected: HashSet<String> = inspection
                        .entries
                        .iter()
                        .map(|e| e.rel_path.clone())
                        .collect();
                    self.vault_preview = Some(VaultPreviewState {
                        vault_path,
                        inspection,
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
                    saw_activity = true;
                }
                WorkerEvent::Progress(p) => {
                    // Coalesce bursts of progress events: keep only the latest for this frame.
                    latest_progress = Some(p);
                    saw_activity = true;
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
                    if !paths.is_empty() {
                        match &mut self.pending_original_delete {
                            Some(pending) => {
                                for p in paths {
                                    if !pending.paths.contains(&p) {
                                        pending.paths.push(p);
                                    }
                                }
                            }
                            None => {
                                self.pending_original_delete = Some(PendingOriginalDelete {
                                    paths,
                                    step: DeleteOriginalStep::ConfirmDelete,
                                });
                            }
                        }
                        saw_activity = true;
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
                WorkerEvent::RecoveryKeyRotated { recovery_key } => {
                    self.clear_password_change_inputs();
                    self.rk_rotate_pending = false;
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
                WorkerEvent::Error(msg) => {
                    if !self.unlocked {
                        self.auth.set_error(msg);
                    } else if self.pw_change_pending {
                        self.pw_change_pending = false;
                        self.pw_change_status = Some((false, msg));
                    } else if self.rk_rotate_pending {
                        self.rk_rotate_pending = false;
                        self.rk_rotate_status = Some((false, msg));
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

    fn poll_tray_events(&mut self, ctx: &egui::Context) {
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
                    }
                }
                TrayAction::Quit => {
                    self.quitting = true;
                    self.worker.shutdown();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }

    fn check_auto_lock(&mut self, ctx: &egui::Context) {
        let had_input = ctx.input(|i| !i.events.is_empty() || !i.raw.dropped_files.is_empty());
        if had_input || self.busy {
            self.last_activity = Instant::now();
            return;
        }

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
                }
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });

        if dropped.is_empty() || !self.unlocked {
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

        if self.pending_original_delete.is_some()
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
                    cancel: None,
                },
            });
        }
    }

    fn render_header(&mut self, ctx: &egui::Context) {
        let lang = self.language;
        egui::TopBottomPanel::top("header_bar")
            .frame(
                Frame::new()
                    .fill(Color32::from_rgb(14, 18, 26))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(35, 42, 56)))
                    .inner_margin(egui::Margin::symmetric(14, 10)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("ffen")
                            .size(22.0)
                            .strong()
                            .color(Color32::from_rgb(45, 212, 191)),
                    );
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "중첩 파일/폴더 암호화",
                            "Nested File/Folder Encryption",
                            "入れ子ファイル/フォルダ暗号化",
                        ))
                        .size(12.5)
                        .color(Color32::from_rgb(148, 163, 184)),
                    );

                    ui.add_space(10.0);

                    status_badge(
                        ui,
                        tr(lang, "잠금 해제됨", "Unlocked", "ロック解除済み"),
                        Color32::from_rgb(16, 62, 52),
                        Color32::from_rgb(52, 211, 153),
                    );

                    if self.watch_active {
                        status_badge(
                            ui,
                            tr(lang, "감시 폴더 활성", "Watch Active", "監視フォルダ稼働中"),
                            Color32::from_rgb(16, 56, 74),
                            Color32::from_rgb(56, 189, 248),
                        );
                    } else {
                        status_badge(
                            ui,
                            tr(lang, "감시 꺼짐", "Watch Off", "監視オフ"),
                            Color32::from_rgb(34, 40, 52),
                            Color32::from_rgb(148, 163, 184),
                        );
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new(tr(
                                        lang,
                                        "지금 잠금",
                                        "Lock Now",
                                        "今すぐロック",
                                    ))
                                    .strong()
                                    .color(Color32::from_rgb(254, 226, 226)),
                                )
                                .fill(Color32::from_rgb(127, 29, 29)),
                            )
                            .clicked()
                        {
                            self.send_command(WorkerCommand::LockKeystore);
                        }

                        ui.add_space(8.0);

                        let mut auto_lock_changed = false;
                        let auto_lock_prefix = tr(lang, "자동 잠금", "Auto-lock", "自動ロック");
                        egui::ComboBox::from_id_salt("auto_lock_selector")
                            .selected_text(format!(
                                "{}: {}",
                                auto_lock_prefix,
                                self.auto_lock.label_in(lang)
                            ))
                            .width(140.0)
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
                                        auto_lock_changed = true;
                                    }
                                }
                            });
                        if auto_lock_changed {
                            self.last_activity = Instant::now();
                            self.save_config();
                        }
                    });
                });
            });
    }

    fn render_tab_bar(&mut self, ctx: &egui::Context) {
        let lang = self.language;
        egui::TopBottomPanel::top("tab_bar")
            .frame(
                Frame::new()
                    .fill(Color32::from_rgb(16, 20, 29))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(35, 42, 56)))
                    .inner_margin(egui::Margin::symmetric(14, 6)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.selectable_value(
                        &mut self.active_tab,
                        AppTab::Workspace,
                        RichText::new(tr(
                            lang,
                            "암호화 / 볼트",
                            "Encrypt / Vaults",
                            "暗号化 / ボルト",
                        ))
                        .size(13.5)
                        .strong(),
                    );
                    ui.selectable_value(
                        &mut self.active_tab,
                        AppTab::Settings,
                        RichText::new(tr(
                            lang,
                            "설정 / 보안",
                            "Settings / Security",
                            "設定 / セキュリティ",
                        ))
                        .size(13.5)
                        .strong(),
                    );
                    ui.selectable_value(
                        &mut self.active_tab,
                        AppTab::Manual,
                        RichText::new(tr(lang, "사용 설명서", "User Manual", "使い方ガイド"))
                            .size(13.5)
                            .strong(),
                    );
                    ui.selectable_value(
                        &mut self.active_tab,
                        AppTab::Language,
                        RichText::new(tr(lang, "언어", "Language", "言語"))
                            .size(13.5)
                            .strong(),
                    );
                });
            });
    }

    fn render_activity_log_panel(&mut self, ctx: &egui::Context) {
        let lang = self.language;
        egui::TopBottomPanel::bottom("activity_log_panel")
            .resizable(true)
            .default_height(145.0)
            .min_height(95.0)
            .max_height(320.0)
            .frame(
                Frame::new()
                    .fill(Color32::from_rgb(13, 16, 23))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(35, 42, 56)))
                    .inner_margin(egui::Margin::symmetric(14, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} ({})",
                            tr(lang, "활동 로그", "Activity Log", "アクティビティログ"),
                            self.logs.len()
                        ))
                        .size(13.0)
                        .strong()
                        .color(Color32::from_rgb(203, 213, 225)),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .small_button(tr(lang, "로그 지우기", "Clear Log", "ログを消去"))
                            .clicked()
                        {
                            self.logs.clear();
                        }
                    });
                });
                ui.add_space(4.0);

                if self.logs.is_empty() {
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "아직 기록된 활동이 없습니다.",
                            "No activity recorded yet.",
                            "まだ記録されたアクティビティはありません。",
                        ))
                        .size(12.0)
                        .color(Color32::from_rgb(100, 116, 139)),
                    );
                } else {
                    let row_height = ui.text_style_height(&egui::TextStyle::Body).max(18.0);
                    ScrollArea::vertical()
                        .id_salt("activity_log_scroll")
                        .auto_shrink([false, false])
                        .stick_to_bottom(true)
                        .show_rows(ui, row_height, self.logs.len(), |ui, row_range| {
                            for idx in row_range {
                                let Some(entry) = self.logs.get(idx) else {
                                    continue;
                                };
                                let (tag, color) = match entry.level {
                                    LogLevel::Info => (
                                        tr(lang, "[정보]", "[INFO]", "[情報]"),
                                        Color32::from_rgb(148, 163, 184),
                                    ),
                                    LogLevel::Success => (
                                        tr(lang, "[완료]", "[OK]", "[完了]"),
                                        Color32::from_rgb(52, 211, 153),
                                    ),
                                    LogLevel::Warning => (
                                        tr(lang, "[경고]", "[WARN]", "[警告]"),
                                        Color32::from_rgb(251, 191, 36),
                                    ),
                                    LogLevel::Error => (
                                        tr(lang, "[오류]", "[ERR]", "[エラー]"),
                                        Color32::from_rgb(248, 113, 113),
                                    ),
                                };
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&entry.timestamp)
                                            .monospace()
                                            .size(11.5)
                                            .color(Color32::from_rgb(100, 116, 139)),
                                    );
                                    ui.label(RichText::new(tag).size(11.5).strong().color(color));
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&entry.message).size(12.0).color(color),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(&entry.message);
                                });
                            }
                        });
                }
            });
    }

    fn render_main_workspace(&mut self, ctx: &egui::Context) {
        let hovered_files: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .hovered_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        let is_hovering = !hovered_files.is_empty();

        egui::CentralPanel::default().show(ctx, |ui| match self.active_tab {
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
        section_card(ui, |ui| {
            // Output directory row
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(tr(lang, "출력 폴더:", "Output Folder:", "出力フォルダ:"))
                        .strong(),
                );
                ui.label(
                    RichText::new(self.output_dir.display().to_string())
                        .monospace()
                        .size(12.0)
                        .color(Color32::from_rgb(203, 213, 225)),
                );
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
                        .add_filter("ffen Vault", &["ffen", "evault"])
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
                    .color(Color32::WHITE),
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

    fn render_vault_list(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        section_card(ui, |ui| {
            let mut search_changed = false;
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} ({})",
                        tr(lang, "볼트 목록", "Vaults", "ボルト一覧"),
                        self.vault_cache.len()
                    ))
                    .size(14.5)
                    .strong()
                    .color(Color32::WHITE),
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

                    if !self.vault_search.is_empty() && ui.small_button("✕").clicked() {
                        self.vault_search.clear();
                        search_changed = true;
                    }

                    if ui
                        .add(
                            TextEdit::singleline(&mut self.vault_search)
                                .hint_text(tr(
                                    lang,
                                    "볼트 검색 (이름 또는 경로)...",
                                    "Search vaults (name or path)...",
                                    "ボルトを検索 (名前またはパス)...",
                                ))
                                .desired_width(240.0),
                        )
                        .changed()
                    {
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
                            .fill(Color32::from_rgb(17, 21, 30))
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(38, 46, 62)))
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
                                                    .color(Color32::WHITE),
                                            );
                                            status_badge(ui, layer_label, badge_bg, badge_fg);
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
                                                .add_filter("ffen Vault", &["ffen", "evault"])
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
            if let Some((vault_id, new_path)) = relink_request {
                self.send_command(WorkerCommand::RelinkVault { vault_id, new_path });
            }
            if let Some(pending) = open_delete_modal {
                self.pending_vault_delete = Some(pending);
            }
        });
    }

    fn render_settings_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;
        // 1. General Settings Card
        section_card(ui, |ui| {
            ui.label(
                RichText::new(tr(lang, "일반 설정", "General Settings", "一般設定"))
                    .size(15.0)
                    .strong()
                    .color(Color32::WHITE),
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
                .color(Color32::WHITE),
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
                .color(Color32::WHITE),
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
                    "지정해 두면 새 볼트가 생성되거나 Keystore가 변경될 때마다 keystore_auto_backup.ffen.db 파일을 자동으로 갱신합니다.",
                    "When configured, automatically updates keystore_auto_backup.ffen.db whenever a new vault is created or the Keystore changes.",
                    "設定しておくと、新しいボルトが作成されるかKeystoreが変更されるたびに keystore_auto_backup.ffen.db を自動更新します。",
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
                .color(Color32::WHITE),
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

    fn render_language_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.language;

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
                .color(Color32::WHITE),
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
                (
                    Color32::from_rgb(16, 44, 48),
                    Stroke::new(1.5_f32, Color32::from_rgb(45, 212, 191)),
                )
            } else {
                (
                    Color32::from_rgb(22, 27, 37),
                    Stroke::new(1.0_f32, Color32::from_rgb(42, 50, 66)),
                )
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
                                        .color(Color32::WHITE),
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

    fn render_delete_original_modal(&mut self, ctx: &egui::Context) {
        let Some(pending_snapshot) = self.pending_original_delete.clone() else {
            return;
        };
        let lang = self.language;

        // Dim background and absorb stray pointer clicks while modal is open.
        let screen_rect = ctx.screen_rect();
        egui::Area::new(egui::Id::new("delete_original_modal_backdrop"))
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

        egui::Window::new(title)
            .id(egui::Id::new("delete_original_modal_window"))
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .min_width(540.0)
            .max_width(540.0)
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
                                .color(Color32::WHITE),
                        );

                        ui.add_space(8.0);
                        render_delete_target_list(ui, &pending_snapshot.paths, lang);

                        ui.add_space(12.0);
                        ui.separator();
                        ui.add_space(8.0);

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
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
                                .color(Color32::WHITE),
                        );

                        ui.add_space(8.0);
                        render_delete_target_list(ui, &pending_snapshot.paths, lang);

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

    fn render_vault_delete_modal(&mut self, ctx: &egui::Context) {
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

        egui::Window::new(tr(
            lang,
            "볼트 삭제 확인",
            "Confirm Vault Deletion",
            "ボルトの削除確認",
        ))
        .id(egui::Id::new("vault_delete_modal_window"))
        .order(egui::Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .min_width(500.0)
        .max_width(500.0)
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
                    .color(Color32::WHITE),
            );
            ui.add_space(6.0);
            if let Some(p) = &pending.vault_path {
                ui.label(
                    RichText::new(p.display().to_string())
                        .monospace()
                        .size(11.5)
                        .color(Color32::from_rgb(148, 163, 184)),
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
                    .add(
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
                        .add(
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

    fn render_vault_preview_modal(&mut self, ctx: &egui::Context) {
        if self.vault_preview.is_none() {
            return;
        }
        let lang = self.language;

        render_modal_backdrop(ctx, "vault_preview_modal_backdrop");

        let mut close_modal = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut decrypt_selected_req: Option<(PathBuf, Vec<String>)> = None;
        let mut decrypt_all_req: Option<PathBuf> = None;
        let busy = self.busy;

        if let Some(preview) = &mut self.vault_preview {
            let total_entries = preview.inspection.entries.len();
            let total_bytes: u64 = preview
                .inspection
                .entries
                .iter()
                .map(|e| e.plaintext_size)
                .sum();

            let title = format!(
                "{} — {}",
                tr(lang, "볼트 미리보기", "Vault Preview", "ボルトプレビュー"),
                preview.inspection.root_name
            );
            egui::Window::new(title)
                .id(egui::Id::new("vault_preview_modal_window"))
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .min_width(580.0)
                .max_width(580.0)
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
                                .color(Color32::from_rgb(203, 213, 225)),
                        );
                    });

                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut preview.search)
                                .hint_text(tr(
                                    lang,
                                    "파일 경로 필터...",
                                    "Filter file paths...",
                                    "ファイルパスで絞り込み...",
                                ))
                                .desired_width(260.0),
                        );
                        if ui
                            .small_button(tr(lang, "전체 선택", "Select All", "すべて選択"))
                            .clicked()
                        {
                            preview.selected = preview
                                .inspection
                                .entries
                                .iter()
                                .map(|e| e.rel_path.clone())
                                .collect();
                        }
                        if ui
                            .small_button(tr(lang, "선택 해제", "Clear", "選択解除"))
                            .clicked()
                        {
                            preview.selected.clear();
                        }
                    });

                    ui.add_space(6.0);

                    let query = preview.search.trim().to_lowercase();
                    Frame::new()
                        .fill(Color32::from_rgb(14, 18, 26))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(42, 50, 66)))
                        .corner_radius(CornerRadius::same(8))
                        .inner_margin(egui::Margin::symmetric(10, 8))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ScrollArea::vertical()
                                .id_salt("vault_preview_entries_scroll")
                                .max_height(260.0)
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    for entry in &preview.inspection.entries {
                                        if !query.is_empty()
                                            && !entry.rel_path.to_lowercase().contains(&query)
                                        {
                                            continue;
                                        }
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
                                                        .color(Color32::from_rgb(226, 232, 240)),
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
                                                        .color(Color32::from_rgb(148, 163, 184)),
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

impl eframe::App for FfenApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker_events();
        self.poll_tray_events(ctx);
        self.check_auto_lock(ctx);
        self.handle_dropped_files(ctx);

        if ctx.input(|i| i.viewport().close_requested())
            && !self.quitting
            && self.minimize_to_tray_on_close
            && self.tray.is_some()
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            self.push_log(
                LogLevel::Info,
                tr(
                    self.language,
                    "창을 시스템 트레이로 최소화했습니다. 트레이 아이콘을 클릭해 다시 열 수 있습니다.",
                    "Window minimized to system tray. Click the tray icon to restore it.",
                    "ウィンドウをシステムトレイに最小化しました。トレイアイコンをクリックして再表示できます。",
                ),
            );
        }

        if !self.unlocked {
            let (auth_action, lang_changed) = self.auth.show_auth_screen(
                ctx,
                self.keystore_exists,
                &self.keystore_path,
                self.busy,
                &self.busy_label,
                &mut self.language,
            );
            if lang_changed {
                self.refresh_vault_subtitles();
                self.apply_language_to_ctx(ctx);
                self.save_config();
            }
            if let Some(auth_action) = auth_action {
                match auth_action {
                    AuthAction::Initialize { master_password } => {
                        self.send_command(WorkerCommand::InitializeKeystore {
                            path: self.keystore_path.clone(),
                            master_password,
                        });
                    }
                    AuthAction::Unlock { master_password } => {
                        self.send_command(WorkerCommand::UnlockKeystore {
                            path: self.keystore_path.clone(),
                            master_password,
                        });
                    }
                    AuthAction::Recover {
                        recovery_key,
                        new_master_password,
                    } => {
                        self.send_command(WorkerCommand::RecoverKeystore {
                            path: self.keystore_path.clone(),
                            recovery_key,
                            new_master_password,
                        });
                    }
                    AuthAction::ImportBackup { src_path } => {
                        self.send_command(WorkerCommand::ImportKeystoreBackup {
                            src_path,
                            dest_path: self.keystore_path.clone(),
                        });
                    }
                }
            }
        } else {
            self.render_header(ctx);
            self.render_tab_bar(ctx);
            self.render_activity_log_panel(ctx);
            self.render_main_workspace(ctx);
        }

        // One-time Recovery Key modal stays on top until acknowledged.
        if self.auth.is_recovery_modal_open() {
            self.auth.show_recovery_key_modal(ctx, self.language);
        } else if self.unlocked {
            if self.pending_original_delete.is_some() {
                self.render_delete_original_modal(ctx);
            } else if self.pending_vault_delete.is_some() {
                self.render_vault_delete_modal(ctx);
            } else if self.vault_preview.is_some() {
                self.render_vault_preview_modal(ctx);
            }
        }

        // Demand-driven repaint scheduling:
        // - Worker events and system tray events trigger `ctx.request_repaint()` directly via callbacks.
        // - Only schedule a timed wake-up when unlocked with an auto-lock timeout active.
        if let Some(delay) = self.next_auto_lock_repaint() {
            ctx.request_repaint_after(delay);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.clear_password_change_inputs();
        self.auth.clear_secret_inputs();
        self.auth.clear_modal_recovery_key();
        self.worker.shutdown();
    }
}

fn section_card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    Frame::new()
        .fill(Color32::from_rgb(22, 27, 37))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(42, 50, 66)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn status_badge(ui: &mut egui::Ui, text: &str, fill: Color32, text_color: Color32) {
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, text_color.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(11.5).strong().color(text_color));
        });
}

fn render_modal_backdrop(ctx: &egui::Context, id: &str) {
    let screen_rect = ctx.screen_rect();
    egui::Area::new(egui::Id::new(id))
        .order(egui::Order::Middle)
        .fixed_pos(screen_rect.min)
        .interactable(true)
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(screen_rect.size(), egui::Sense::click());
            ui.painter()
                .rect_filled(rect, 0.0, Color32::from_black_alpha(150));
        });
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn render_delete_target_list(ui: &mut egui::Ui, paths: &[PathBuf], lang: Language) {
    Frame::new()
        .fill(Color32::from_rgb(14, 18, 26))
        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(42, 50, 66)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ScrollArea::vertical()
                .id_salt("delete_original_targets_scroll")
                .max_height(140.0)
                .auto_shrink([false, true])
                .show(ui, |ui| {
                    for path in paths {
                        let is_dir = path.is_dir();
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
                                        .color(Color32::from_rgb(226, 232, 240)),
                                );
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&path_str)
                                            .monospace()
                                            .size(11.0)
                                            .color(Color32::from_rgb(148, 163, 184)),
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

fn is_vault_path(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("ffen") || ext.eq_ignore_ascii_case("evault"))
            .unwrap_or(false)
}

fn default_output_dir() -> PathBuf {
    directories::UserDirs::new()
        .map(|u| u.home_dir().join("ffen_vaults"))
        .or_else(|| {
            directories::ProjectDirs::from("com", "ffen", "ffen")
                .map(|p| p.data_local_dir().join("vaults"))
        })
        .unwrap_or_else(|| {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("ffen_vaults")
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_output_dir_avoids_controlled_folder_access_dirs() {
        let dir = default_output_dir();
        if let Some(user_dirs) = directories::UserDirs::new() {
            assert_eq!(dir, user_dirs.home_dir().join("ffen_vaults"));
            if let Some(doc) = user_dirs.document_dir() {
                assert!(!dir.starts_with(doc));
            }
            if let Some(desktop) = user_dirs.desktop_dir() {
                assert!(!dir.starts_with(desktop));
            }
            if let Some(pictures) = user_dirs.picture_dir() {
                assert!(!dir.starts_with(pictures));
            }
        }
    }

    #[test]
    fn cached_vault_entry_precomputes_lowercase_and_subtitle() {
        let summary = VaultSummary {
            id: Uuid::new_v4(),
            kind: KeyEntryKind::OuterWrapper,
            original_name: "MyProject_한글".to_string(),
            vault_path: Some(r"C:\NonExistent\MyVault.ffen".to_string()),
            algorithm: "XChaCha20-Poly1305".to_string(),
            child_count: 42,
            created_at: chrono::Utc::now(),
        };
        let cached = CachedVaultEntry::from_summary(summary);
        assert_eq!(cached.name_lower, "myproject_한글");
        assert_eq!(
            cached.path_lower.as_deref(),
            Some(r"c:\nonexistent\myvault.ffen")
        );
        assert!(cached.subtitle.contains("하위 항목 42개"));
        assert!(!cached.file_exists);
    }
}
