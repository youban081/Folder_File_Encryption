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
    subtitle: String,
    file_exists: bool,
}

impl CachedVaultEntry {
    fn from_summary(vault: VaultSummary) -> Self {
        let name_lower = vault.original_name.to_lowercase();
        let path_lower = vault.vault_path.as_deref().map(str::to_lowercase);
        let created_local = vault
            .created_at
            .with_timezone(&Local)
            .format("%Y-%m-%d %H:%M");
        let subtitle = format!("하위 항목 {}개  •  생성: {}", vault.child_count, created_local);
        let file_exists = vault
            .vault_path
            .as_deref()
            .map(|p| Path::new(p).is_file())
            .unwrap_or(false);
        Self {
            vault,
            name_lower,
            path_lower,
            subtitle,
            file_exists,
        }
    }
}

/// Top-level `eframe` application state for `ffen`.
pub struct FfenApp {
    worker: WorkerHandle,
    tray: Option<SystemTray>,
    quitting: bool,

    config_path: PathBuf,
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

        let mut app = Self {
            worker,
            tray: None,
            quitting: false,
            config_path,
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
            app.push_log(LogLevel::Info, format!("한글 폰트 로드 완료: {font_path}"));
        } else {
            app.push_log(
                LogLevel::Warning,
                "Windows 한글 폰트(malgun.ttf 등)를 찾지 못해 기본 폰트를 사용합니다.",
            );
        }

        match SystemTray::new_with_callback(on_tray_event) {
            Ok(tray) => {
                app.tray = Some(tray);
                app.push_log(LogLevel::Info, "시스템 트레이 아이콘이 활성화되었습니다.");
            }
            Err(err) => {
                app.push_log(
                    LogLevel::Warning,
                    format!("시스템 트레이 초기화 건너뜀: {err}"),
                );
            }
        }

        app
    }

    fn save_config(&mut self) {
        let cfg = AppConfig {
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
            self.push_log(LogLevel::Warning, format!("설정 저장 실패: {e}"));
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
        self.vault_cache = vaults
            .into_iter()
            .map(CachedVaultEntry::from_summary)
            .collect();
        self.rebuild_filtered_vaults();
    }

    fn clear_vaults(&mut self) {
        self.vault_cache.clear();
        self.filtered_vault_indices.clear();
    }

    fn rebuild_filtered_vaults(&mut self) {
        let query = self.vault_search.trim().to_lowercase();
        self.filtered_vault_indices.clear();
        if query.is_empty() {
            self.filtered_vault_indices.extend(0..self.vault_cache.len());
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
            self.push_log(LogLevel::Error, format!("워커 명령 전송 실패: {e}"));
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
                        " (원본 안전 삭제 완료)"
                    } else {
                        ""
                    };
                    self.push_log(
                        LogLevel::Success,
                        format!(
                            "암호화 완료: {} ({}중, {}개 파일){}",
                            res.vault_path.display(),
                            res.layer_count,
                            res.file_count,
                            del_note
                        ),
                    );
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
                    self.push_log(
                        LogLevel::Success,
                        format!(
                            "복호화 완료: {} ({}개 파일)",
                            res.output_path.display(),
                            res.file_count
                        ),
                    );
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
                        "마스터 비밀번호가 성공적으로 변경되었습니다.".to_string(),
                    ));
                }
                WorkerEvent::RecoveryKeyRotated { recovery_key } => {
                    self.clear_password_change_inputs();
                    self.rk_rotate_pending = false;
                    self.rk_rotate_status = Some((
                        true,
                        "새 복구 키가 발급되었습니다. 표시된 창에서 반드시 백업하세요.".to_string(),
                    ));
                    self.auth.open_recovery_key_modal(recovery_key);
                    saw_activity = true;
                }
                WorkerEvent::KeystoreImported => {
                    self.keystore_exists = Keystore::exists(&self.keystore_path);
                    self.auth.clear_error();
                    self.push_log(
                        LogLevel::Success,
                        "백업 Keystore를 가져왔습니다. 마스터 비밀번호로 잠금을 해제하세요.",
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
                    self.push_log(
                        LogLevel::Warning,
                        format!(
                            "유휴 시간({}) 초과로 볼트를 자동 잠금합니다.",
                            self.auto_lock.label()
                        ),
                    );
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
                "다른 작업이 진행 중입니다. 완료 후 다시 드롭하세요.",
            );
            return;
        }

        if self.pending_original_delete.is_some()
            || self.pending_vault_delete.is_some()
            || self.vault_preview.is_some()
        {
            self.push_log(
                LogLevel::Warning,
                "열려 있는 대화 상자를 먼저 닫은 뒤 다시 드롭하세요.",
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
                        RichText::new("중첩 파일/폴더 암호화")
                            .size(12.5)
                            .color(Color32::from_rgb(148, 163, 184)),
                    );

                    ui.add_space(10.0);

                    status_badge(
                        ui,
                        "잠금 해제됨",
                        Color32::from_rgb(16, 62, 52),
                        Color32::from_rgb(52, 211, 153),
                    );

                    if self.watch_active {
                        status_badge(
                            ui,
                            "감시 폴더 활성",
                            Color32::from_rgb(16, 56, 74),
                            Color32::from_rgb(56, 189, 248),
                        );
                    } else {
                        status_badge(
                            ui,
                            "감시 꺼짐",
                            Color32::from_rgb(34, 40, 52),
                            Color32::from_rgb(148, 163, 184),
                        );
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("지금 잠금")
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
                        egui::ComboBox::from_id_salt("auto_lock_selector")
                            .selected_text(format!("자동 잠금: {}", self.auto_lock.label()))
                            .width(130.0)
                            .show_ui(ui, |ui| {
                                for option in AutoLockTimeout::ALL {
                                    if ui
                                        .selectable_value(
                                            &mut self.auto_lock,
                                            option,
                                            option.label(),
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
                        RichText::new("암호화 / 볼트").size(13.5).strong(),
                    );
                    ui.selectable_value(
                        &mut self.active_tab,
                        AppTab::Settings,
                        RichText::new("설정 / 보안").size(13.5).strong(),
                    );
                    ui.selectable_value(
                        &mut self.active_tab,
                        AppTab::Manual,
                        RichText::new("사용 설명서").size(13.5).strong(),
                    );
                });
            });
    }

    fn render_activity_log_panel(&mut self, ctx: &egui::Context) {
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
                        RichText::new(format!("활동 로그 ({})", self.logs.len()))
                            .size(13.0)
                            .strong()
                            .color(Color32::from_rgb(203, 213, 225)),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("로그 지우기").clicked() {
                            self.logs.clear();
                        }
                    });
                });
                ui.add_space(4.0);

                if self.logs.is_empty() {
                    ui.label(
                        RichText::new("아직 기록된 활동이 없습니다.")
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
                                    LogLevel::Info => ("[정보]", Color32::from_rgb(148, 163, 184)),
                                    LogLevel::Success => ("[완료]", Color32::from_rgb(52, 211, 153)),
                                    LogLevel::Warning => ("[경고]", Color32::from_rgb(251, 191, 36)),
                                    LogLevel::Error => ("[오류]", Color32::from_rgb(248, 113, 113)),
                                };
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(&entry.timestamp)
                                            .monospace()
                                            .size(11.5)
                                            .color(Color32::from_rgb(100, 116, 139)),
                                    );
                                    ui.label(
                                        RichText::new(tag)
                                            .size(11.5)
                                            .strong()
                                            .color(color),
                                    );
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
                        manual::render_manual_tab(ui, &self.keystore_path, &self.output_dir);
                    });
            }
        });
    }

    fn render_drop_zone(
        &self,
        ui: &mut egui::Ui,
        is_hovering: bool,
        hovered_files: &[PathBuf],
    ) {
        let (fill, stroke_color) = if is_hovering {
            (
                Color32::from_rgb(18, 54, 62),
                Color32::from_rgb(45, 212, 191),
            )
        } else {
            (
                Color32::from_rgb(20, 25, 35),
                Color32::from_rgb(55, 68, 92),
            )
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
                        ui.label(
                            RichText::new(format!(
                                "여기에 놓아 처리하세요 ({}개 항목 감지됨)",
                                hovered_files.len()
                            ))
                            .size(16.0)
                            .strong()
                            .color(Color32::from_rgb(94, 234, 212)),
                        );
                        let preview: Vec<String> = hovered_files
                            .iter()
                            .take(3)
                            .map(|p| {
                                p.file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("항목")
                                    .to_string()
                            })
                            .collect();
                        let suffix = if hovered_files.len() > 3 {
                            format!(" 외 {}개", hovered_files.len() - 3)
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
                            RichText::new("파일 또는 폴더를 이곳으로 드래그 앤 드롭하세요")
                                .size(15.5)
                                .strong()
                                .color(Color32::from_rgb(226, 232, 240)),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(
                                "일반 파일 → 2중 암호화  |  폴더 → 3중 중첩 암호화(XChaCha20-Poly1305)  |  .ffen → 자동 복호화",
                            )
                            .size(12.0)
                            .color(Color32::from_rgb(148, 163, 184)),
                        );
                    }
                });
            });
    }

    fn render_controls_card(&mut self, ui: &mut egui::Ui) {
        section_card(ui, |ui| {
            // Output directory row
            ui.horizontal(|ui| {
                ui.label(RichText::new("출력 폴더:").strong());
                ui.label(
                    RichText::new(self.output_dir.display().to_string())
                        .monospace()
                        .size(12.0)
                        .color(Color32::from_rgb(203, 213, 225)),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("출력 폴더 변경..."))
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
                ui.label(RichText::new("암호화 후 원본 처리:").strong());
                let mut policy_changed = false;
                egui::ComboBox::from_id_salt("encrypt_delete_policy_selector")
                    .selected_text(self.delete_policy.label())
                    .width(220.0)
                    .show_ui(ui, |ui| {
                        for policy in OriginalDeletePolicy::ALL {
                            if ui
                                .selectable_value(&mut self.delete_policy, policy, policy.label())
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
                            RichText::new("암호화·검증 완료 후 삭제 여부를 확인합니다")
                                .size(11.5)
                                .color(Color32::from_rgb(148, 163, 184)),
                        );
                    }
                    OriginalDeletePolicy::Trash => {
                        ui.label(
                            RichText::new("검증 통과 시 원본이 휴지통으로 자동 이동됩니다")
                                .size(11.5)
                                .color(Color32::from_rgb(94, 234, 212)),
                        );
                    }
                    OriginalDeletePolicy::Permanent => {
                        ui.label(
                            RichText::new("주의: 검증 통과 시 원본이 영구 삭제됩니다")
                                .size(11.5)
                                .color(Color32::from_rgb(251, 191, 36)),
                        );
                    }
                    OriginalDeletePolicy::SecureWipe => {
                        ui.label(
                            RichText::new(
                                "주의: 덮어쓰기 후 영구 삭제됩니다 (SSD는 웨어 레벨링 특성상 완전 소거가 보장되지 않을 수 있음)",
                            )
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
                            RichText::new("파일 선택 암호화")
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
                        egui::Button::new(RichText::new("폴더 선택 암호화").strong()),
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
                        egui::Button::new(RichText::new(".ffen 복호화").strong()),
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
                        "작업 처리 중..."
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
                        let text = format!("[{}] {} ({}/{})", p.stage, p.message, p.current, p.total);
                        (frac, text)
                    }
                    None => (0.0, "준비 중...".to_string()),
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
                                RichText::new("취소")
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
                    self.push_log(LogLevel::Warning, "작업 취소를 요청했습니다...");
                }
            }
        });
    }

    fn render_watch_folder_panel(&mut self, ui: &mut egui::Ui) {
        section_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("감시 폴더 (Watch Folder)")
                        .size(14.5)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.add_space(6.0);
                if self.watch_active {
                    status_badge(
                        ui,
                        "실시간 감시 중",
                        Color32::from_rgb(16, 56, 74),
                        Color32::from_rgb(56, 189, 248),
                    );
                } else {
                    status_badge(
                        ui,
                        "대기 중",
                        Color32::from_rgb(34, 40, 52),
                        Color32::from_rgb(148, 163, 184),
                    );
                }
            });

            ui.add_space(6.0);

            ui.horizontal(|ui| {
                ui.label("감시 대상:");
                let display_dir = self
                    .active_watch_dir
                    .as_ref()
                    .or(self.watch_dir.as_ref())
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(선택된 폴더 없음)".to_string());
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
                                    RichText::new("감시 중지")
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
                                    RichText::new("감시 시작")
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
                        .add_enabled(!self.watch_active, egui::Button::new("폴더 선택..."))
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
                ui.label("자동 암호화 후 원본:");
                let mut watch_policy_changed = false;
                ui.add_enabled_ui(!self.watch_active, |ui| {
                    egui::ComboBox::from_id_salt("watch_delete_policy_selector")
                        .selected_text(self.watch_delete_policy.label())
                        .width(175.0)
                        .show_ui(ui, |ui| {
                            for policy in WatchDeletePolicy::ALL {
                                if ui
                                    .selectable_value(
                                        &mut self.watch_delete_policy,
                                        policy,
                                        policy.label(),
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
                        egui::Checkbox::new(&mut self.watch_recursive, "하위 폴더 포함 감시"),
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
                            "시작 시 기존 파일 일괄 암호화",
                        ),
                    )
                    .changed()
                {
                    self.save_config();
                }

                if let Some(active_out) = &self.active_watch_output_dir {
                    ui.label(
                        RichText::new(format!("→ 출력: {}", active_out.display()))
                            .size(11.5)
                            .color(Color32::from_rgb(125, 211, 252)),
                    );
                }
            });
        });
    }

    fn render_vault_list(&mut self, ui: &mut egui::Ui) {
        section_card(ui, |ui| {
            let mut search_changed = false;
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("볼트 목록 ({})", self.vault_cache.len()))
                        .size(14.5)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add_enabled(!self.busy, egui::Button::new("새로고침"))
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
                                .hint_text("볼트 검색 (이름 또는 경로)...")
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
                    RichText::new(
                        "등록된 볼트가 없습니다. 파일이나 폴더를 드래그 앤 드롭하여 첫 번째 볼트를 생성하세요.",
                    )
                    .size(12.5)
                    .color(Color32::from_rgb(148, 163, 184)),
                );
                return;
            }

            if self.filtered_vault_indices.is_empty() {
                ui.label(
                    RichText::new("검색 조건과 일치하는 볼트가 없습니다.")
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
                                "3중 폴더",
                                Color32::from_rgb(49, 46, 129),
                                Color32::from_rgb(165, 180, 252),
                            ),
                            KeyEntryKind::Folder => (
                                "2중 파일",
                                Color32::from_rgb(19, 78, 74),
                                Color32::from_rgb(94, 234, 212),
                            ),
                            KeyEntryKind::File => (
                                "단일 파일",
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
                                                    RichText::new("삭제")
                                                        .color(Color32::from_rgb(248, 113, 113)),
                                                ),
                                            )
                                            .on_hover_text(
                                                "Keystore 기록 삭제 또는 .ffen 파일까지 함께 삭제할지 선택합니다.",
                                            )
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
                                                        RichText::new("경로 재지정")
                                                            .color(Color32::from_rgb(251, 191, 36)),
                                                    ),
                                                )
                                                .on_hover_text(
                                                    "이동된 .ffen 파일을 선택해 Keystore 경로를 다시 연결합니다.",
                                                )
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
                                                egui::Button::new("미리보기"),
                                            )
                                            .on_hover_text(
                                                "볼트 내부 파일 목록을 확인하고 원하는 파일만 선택 복호화합니다.",
                                            )
                                            .clicked()
                                        {
                                            if let Some(path_str) = &vault.vault_path {
                                                inspect_request = Some(PathBuf::from(path_str));
                                            }
                                        }

                                        let btn = ui
                                            .add_enabled(
                                                !busy && has_path,
                                                egui::Button::new(RichText::new("복호화").strong()),
                                            )
                                            .on_disabled_hover_text(if !has_path {
                                                "원래 경로에서 .ffen 파일을 찾을 수 없습니다."
                                            } else {
                                                "다른 작업이 진행 중입니다."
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
        // 1. 일반 설정 카드
        section_card(ui, |ui| {
            ui.label(
                RichText::new("일반 설정")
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
                    "창 닫기(X) 시 시스템 트레이로 최소화",
                )
                .changed()
            {
                self.save_config();
            }
            if self.tray.is_none() {
                ui.label(
                    RichText::new("참고: 현재 환경에서는 시스템 트레이를 사용할 수 없어 일반 종료로 동작합니다.")
                        .size(11.5)
                        .color(Color32::from_rgb(251, 191, 36)),
                );
            }

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("유휴 자동 잠금:");
                let mut changed = false;
                egui::ComboBox::from_id_salt("settings_auto_lock_selector")
                    .selected_text(self.auto_lock.label())
                    .width(130.0)
                    .show_ui(ui, |ui| {
                        for option in AutoLockTimeout::ALL {
                            if ui
                                .selectable_value(&mut self.auto_lock, option, option.label())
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
                    RichText::new("설정 파일 경로:")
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

        // 2. 마스터 비밀번호 변경 카드
        section_card(ui, |ui| {
            ui.label(
                RichText::new("마스터 비밀번호 변경")
                    .size(15.0)
                    .strong()
                    .color(Color32::WHITE),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "현재 마스터 비밀번호를 확인한 뒤 새 비밀번호로 Keystore를 재암호화합니다. (최소 8자 이상)",
                )
                .size(12.0)
                .color(Color32::from_rgb(148, 163, 184)),
            );
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            ui.label("현재 비밀번호");
            ui.add_enabled(
                !self.busy,
                TextEdit::singleline(&mut self.pw_current)
                    .password(!self.pw_show)
                    .hint_text("현재 마스터 비밀번호")
                    .desired_width(360.0),
            );

            ui.add_space(6.0);
            ui.label("새 비밀번호");
            ui.add_enabled(
                !self.busy,
                TextEdit::singleline(&mut self.pw_new)
                    .password(!self.pw_show)
                    .hint_text("8자 이상의 새 마스터 비밀번호")
                    .desired_width(360.0),
            );

            ui.add_space(6.0);
            ui.label("새 비밀번호 확인");
            ui.add_enabled(
                !self.busy,
                TextEdit::singleline(&mut self.pw_confirm)
                    .password(!self.pw_show)
                    .hint_text("새 마스터 비밀번호를 다시 입력하세요")
                    .desired_width(360.0),
            );

            ui.add_space(6.0);
            ui.checkbox(&mut self.pw_show, "비밀번호 표시");

            ui.add_space(10.0);
            if ui
                .add_enabled(
                    !self.busy,
                    egui::Button::new(
                        RichText::new("비밀번호 변경")
                            .strong()
                            .color(Color32::from_rgb(10, 20, 24)),
                    )
                    .fill(Color32::from_rgb(45, 212, 191)),
                )
                .clicked()
            {
                if self.pw_current.is_empty() {
                    self.pw_change_status =
                        Some((false, "현재 마스터 비밀번호를 입력하세요.".into()));
                } else if self.pw_new.chars().count() < MIN_PASSWORD_LEN {
                    self.pw_change_status = Some((
                        false,
                        format!("새 비밀번호는 최소 {MIN_PASSWORD_LEN}자 이상이어야 합니다."),
                    ));
                } else if self.pw_new != self.pw_confirm {
                    self.pw_change_status =
                        Some((false, "새 비밀번호와 비밀번호 확인이 일치하지 않습니다.".into()));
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

        // 3. Keystore 백업 카드
        section_card(ui, |ui| {
            ui.label(
                RichText::new("Keystore 백업")
                    .size(15.0)
                    .strong()
                    .color(Color32::WHITE),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "현재 암호화된 Keystore 데이터베이스 파일을 안전한 위치에 백업합니다. 잠금 화면의 '백업 Keystore 가져오기'로 복원할 수 있습니다.",
                )
                .size(12.0)
                .color(Color32::from_rgb(148, 163, 184)),
            );
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("현재 Keystore 경로:")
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
                    egui::Button::new(RichText::new("Keystore 백업 내보내기").strong()),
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
                RichText::new("Keystore 자동 백업 폴더")
                    .size(13.0)
                    .strong()
                    .color(Color32::from_rgb(226, 232, 240)),
            );
            ui.label(
                RichText::new(
                    "지정해 두면 새 볼트가 생성되거나 Keystore가 변경될 때마다 keystore_auto_backup.ffen.db 파일을 자동으로 갱신합니다.",
                )
                .size(11.5)
                .color(Color32::from_rgb(148, 163, 184)),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                let backup_display = self
                    .auto_backup_dir
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "(사용 안 함)".to_string());
                ui.label(
                    RichText::new(backup_display)
                        .monospace()
                        .size(11.5)
                        .color(Color32::from_rgb(203, 213, 225)),
                );
                if ui
                    .add_enabled(!self.busy, egui::Button::new("자동 백업 폴더 선택..."))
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
                        .add_enabled(!self.busy, egui::Button::new("자동 백업 해제"))
                        .clicked()
                {
                    self.auto_backup_dir = None;
                    self.save_config();
                    self.send_command(WorkerCommand::SetAutoBackupDir { dir: None });
                }
            });
        });

        ui.add_space(10.0);

        // 4. 복구 키(Recovery Key) 재발급 카드
        section_card(ui, |ui| {
            ui.label(
                RichText::new("복구 키(Recovery Key) 재발급")
                    .size(15.0)
                    .strong()
                    .color(Color32::WHITE),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "현재 마스터 비밀번호를 확인한 뒤 새로운 256비트 복구 키를 발급합니다. 기존 복구 키는 즉시 무효화되며 새 복구 키는 1회만 표시됩니다.",
                )
                .size(12.0)
                .color(Color32::from_rgb(148, 163, 184)),
            );
            ui.add_space(8.0);
            ui.separator();
            ui.add_space(8.0);

            ui.label("현재 마스터 비밀번호 확인");
            ui.horizontal(|ui| {
                ui.add_enabled(
                    !self.busy,
                    TextEdit::singleline(&mut self.rk_rotate_password)
                        .password(!self.pw_show)
                        .hint_text("현재 마스터 비밀번호를 입력하세요")
                        .desired_width(300.0),
                );
                if ui
                    .add_enabled(
                        !self.busy,
                        egui::Button::new(
                            RichText::new("새 복구 키 재발급")
                                .strong()
                                .color(Color32::from_rgb(10, 20, 24)),
                        )
                        .fill(Color32::from_rgb(245, 158, 11)),
                    )
                    .clicked()
                {
                    if self.rk_rotate_password.is_empty() {
                        self.rk_rotate_status =
                            Some((false, "현재 마스터 비밀번호를 입력하세요.".into()));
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

    fn render_delete_original_modal(&mut self, ctx: &egui::Context) {
        let Some(pending_snapshot) = self.pending_original_delete.clone() else {
            return;
        };

        // Dim background and absorb stray pointer clicks while modal is open.
        let screen_rect = ctx.screen_rect();
        egui::Area::new(egui::Id::new("delete_original_modal_backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(screen_rect.min)
            .interactable(true)
            .show(ctx, |ui| {
                let (rect, _) =
                    ui.allocate_exact_size(screen_rect.size(), egui::Sense::click());
                ui.painter()
                    .rect_filled(rect, 0.0, Color32::from_black_alpha(150));
            });

        let title = match pending_snapshot.step {
            DeleteOriginalStep::ConfirmDelete => "원본 파일 삭제 확인",
            DeleteOriginalStep::ChooseMethod => "원본 삭제 방식 선택",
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
                                    RichText::new(
                                        "암호화 및 무결성 검증(AEAD + SHA-256)이 완료되었습니다.",
                                    )
                                    .size(12.5)
                                    .strong()
                                    .color(Color32::from_rgb(94, 234, 212)),
                                );
                            });

                        ui.add_space(10.0);

                        let prompt_text = if pending_snapshot.paths.len() == 1 {
                            "암호화된 원본 항목을 삭제하시겠습니까?".to_string()
                        } else {
                            format!(
                                "암호화된 원본 항목 {}개를 삭제하시겠습니까?",
                                pending_snapshot.paths.len()
                            )
                        };
                        ui.label(
                            RichText::new(prompt_text)
                                .size(14.0)
                                .strong()
                                .color(Color32::WHITE),
                        );

                        ui.add_space(8.0);
                        render_delete_target_list(ui, &pending_snapshot.paths);

                        ui.add_space(12.0);
                        ui.separator();
                        ui.add_space(8.0);

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("삭제")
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
                                    egui::Button::new(RichText::new("보존 (삭제 안 함)").strong())
                                        .min_size(egui::vec2(130.0, 32.0)),
                                )
                                .clicked()
                            {
                                action = Some(ModalAction::Keep);
                            }
                        });
                    }
                    DeleteOriginalStep::ChooseMethod => {
                        let prompt_text = if pending_snapshot.paths.len() == 1 {
                            "원본 항목을 어떤 방식으로 삭제하시겠습니까?".to_string()
                        } else {
                            format!(
                                "원본 항목 {}개를 어떤 방식으로 삭제하시겠습니까?",
                                pending_snapshot.paths.len()
                            )
                        };
                        ui.label(
                            RichText::new(prompt_text)
                                .size(14.0)
                                .strong()
                                .color(Color32::WHITE),
                        );

                        ui.add_space(8.0);
                        render_delete_target_list(ui, &pending_snapshot.paths);

                        ui.add_space(10.0);

                        Frame::new()
                            .fill(Color32::from_rgb(42, 26, 20))
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(217, 119, 6)))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new(
                                        "• 휴지통으로 이동: 휴지통에서 필요 시 원본을 복원할 수 있습니다.",
                                    )
                                    .size(12.0)
                                    .color(Color32::from_rgb(226, 232, 240)),
                                );
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(
                                        "• 완전히 삭제: 디스크에서 즉시 영구 삭제되며 복구할 수 없습니다.",
                                    )
                                    .size(12.0)
                                    .color(Color32::from_rgb(253, 186, 116)),
                                );
                                ui.add_space(3.0);
                                ui.label(
                                    RichText::new(
                                        "• 보안 삭제 (덮어쓰기): 난수·0으로 덮어쓴 뒤 삭제합니다. (SSD는 웨어 레벨링 특성상 완전 소거가 보장되지 않을 수 있음)",
                                    )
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
                                    egui::Button::new("뒤로 (Esc)")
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
                                            RichText::new("보안 삭제")
                                                .strong()
                                                .color(Color32::from_rgb(254, 226, 226)),
                                        )
                                        .fill(Color32::from_rgb(127, 29, 29))
                                        .min_size(egui::vec2(86.0, 32.0)),
                                    )
                                    .on_hover_text("난수 + 0으로 덮어쓴 뒤 영구 삭제합니다.")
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
                                            RichText::new("완전히 삭제")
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
                                            RichText::new("휴지통으로 이동")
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
                                        egui::Button::new("취소")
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
                    self.push_log(LogLevel::Info, "원본 항목을 삭제하지 않고 보존했습니다.");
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

        egui::Window::new("볼트 삭제 확인")
            .id(egui::Id::new("vault_delete_modal_window"))
            .order(egui::Order::Foreground)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .min_width(500.0)
            .max_width(500.0)
            .show(ctx, |ui| {
                ui.label(
                    RichText::new(format!("'{}' 볼트를 삭제하시겠습니까?", pending.original_name))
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
                            RichText::new(
                                "주의: Keystore에서 키 기록을 삭제하면 백업이 없는 한 해당 .ffen 볼트를 다시 복호화할 수 없습니다.",
                            )
                            .size(12.0)
                            .color(Color32::from_rgb(253, 186, 116)),
                        );
                    });

                ui.add_space(12.0);
                ui.separator();
                ui.add_space(8.0);

                ui.horizontal_wrapped(|ui| {
                    if ui
                        .add(egui::Button::new("취소 (Esc)").min_size(egui::vec2(76.0, 32.0)))
                        .clicked()
                    {
                        action = Some(VaultDeleteAction::Cancel);
                    }

                    if ui
                        .add(
                            egui::Button::new(RichText::new("기록만 삭제").strong())
                                .min_size(egui::vec2(96.0, 32.0)),
                        )
                        .on_hover_text("Keystore 기록만 지우고 .ffen 파일은 디스크에 남깁니다.")
                        .clicked()
                    {
                        action = Some(VaultDeleteAction::RecordOnly);
                    }

                    if pending.file_exists {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("기록 + .ffen 휴지통")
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
                                    RichText::new("기록 + .ffen 완전 삭제")
                                        .strong()
                                        .color(Color32::from_rgb(254, 226, 226)),
                                )
                                .fill(Color32::from_rgb(153, 27, 27))
                                .min_size(egui::vec2(146.0, 32.0)),
                            )
                            .clicked()
                        {
                            action =
                                Some(VaultDeleteAction::WithFile(OriginalDeleteMode::Permanent));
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

            egui::Window::new(format!("볼트 미리보기 — {}", preview.inspection.root_name))
                .id(egui::Id::new("vault_preview_modal_window"))
                .order(egui::Order::Foreground)
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .min_width(580.0)
                .max_width(580.0)
                .show(ctx, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        status_badge(
                            ui,
                            &format!("{}중 암호화", preview.inspection.layer_count),
                            Color32::from_rgb(19, 78, 74),
                            Color32::from_rgb(94, 234, 212),
                        );
                        ui.label(
                            RichText::new(format!(
                                "총 {}개 파일 ({})  •  선택됨: {}개",
                                total_entries,
                                format_bytes(total_bytes),
                                preview.selected.len()
                            ))
                            .size(12.5)
                            .color(Color32::from_rgb(203, 213, 225)),
                        );
                    });

                    ui.add_space(8.0);

                    ui.horizontal(|ui| {
                        ui.add(
                            TextEdit::singleline(&mut preview.search)
                                .hint_text("파일 경로 필터...")
                                .desired_width(260.0),
                        );
                        if ui.small_button("전체 선택").clicked() {
                            preview.selected = preview
                                .inspection
                                .entries
                                .iter()
                                .map(|e| e.rel_path.clone())
                                .collect();
                        }
                        if ui.small_button("선택 해제").clicked() {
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
                                        let mut checked = preview.selected.contains(&entry.rel_path);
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
                            .add(egui::Button::new("닫기 (Esc)").min_size(egui::vec2(76.0, 32.0)))
                            .clicked()
                        {
                            close_modal = true;
                        }

                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let selected_count = preview.selected.len();
                            if ui
                                .add_enabled(
                                    !busy && selected_count > 0,
                                    egui::Button::new(
                                        RichText::new(format!(
                                            "선택 항목 복호화 ({selected_count}개)"
                                        ))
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
                                    egui::Button::new(RichText::new("전체 복호화").strong())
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
                "창을 시스템 트레이로 최소화했습니다. 트레이 아이콘을 클릭해 다시 열 수 있습니다.",
            );
        }

        if !self.unlocked {
            if let Some(auth_action) = self.auth.show_auth_screen(
                ctx,
                self.keystore_exists,
                &self.keystore_path,
                self.busy,
                &self.busy_label,
            ) {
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
            self.auth.show_recovery_key_modal(ctx);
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

fn render_delete_target_list(ui: &mut egui::Ui, paths: &[PathBuf]) {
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
                                    "폴더",
                                    Color32::from_rgb(49, 46, 129),
                                    Color32::from_rgb(165, 180, 252),
                                )
                            } else {
                                (
                                    "파일",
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
