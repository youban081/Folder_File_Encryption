//! Main `eframe::App` implementation for `ffen`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use egui::{Align, Color32, CornerRadius, Frame, Layout, RichText, ScrollArea, Stroke, TextEdit};
use jiff::{tz::TimeZone, Zoned};
use uuid::Uuid;
use zeroize::Zeroize;

pub use crate::config::AutoLockTimeout;
use crate::config::{AppConfig, OriginalDeletePolicy, ThemeMode, WatchDeletePolicy};
use crate::keystore::{KeyEntryKind, Keystore, VaultSummary};
use crate::pipeline::{EncryptOptions, PipelineProgress, VaultHealthStatus, VaultInspection};
use crate::ui::auth::{
    clear_recovery_clipboard_now, render_password_strength_bar, AuthAction, AuthState,
    MIN_PASSWORD_LEN,
};
use crate::ui::fonts::{self, ThemePalette};
use crate::ui::i18n::{app_window_title, tr, Language};
use crate::ui::manual;
use crate::ui::tray::{SystemTray, TrayAction};
use crate::worker::{LogLevel, OriginalDeleteMode, WorkerCommand, WorkerEvent, WorkerHandle};

mod events;
mod modals;
mod settings;
mod vault_list;
mod workspace;

const MAX_LOG_ENTRIES: usize = 500;
const VAULT_ROW_HEIGHT: f32 = 78.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum VaultSort {
    #[default]
    Newest,
    NameAsc,
    NameDesc,
}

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
    /// Precomputed `path.is_dir()` flags so modal rendering avoids per-frame syscalls.
    is_dirs: Vec<bool>,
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
    /// Precomputed lowercase relative paths and total byte count to avoid per-frame allocations.
    rel_paths_lower: Vec<String>,
    total_bytes: u64,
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
    #[allow(dead_code)]
    fn from_summary(vault: VaultSummary) -> Self {
        Self::from_summary_in(vault, Language::Korean)
    }

    fn from_summary_in(vault: VaultSummary, lang: Language) -> Self {
        let name_lower = vault.original_name.to_lowercase();
        let path_lower = vault.vault_path.as_deref().map(str::to_lowercase);
        let created_local = vault
            .created_at
            .to_zoned(TimeZone::system())
            .strftime("%Y-%m-%d %H:%M")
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
    theme: ThemeMode,
    font_scale_pct: u16,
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

    // Optional gzip compression for new vaults, vault health & sorting, log filtering, shortcuts.
    compress_vaults: bool,
    vault_health: HashMap<Uuid, VaultHealthStatus>,
    vault_sort: VaultSort,
    vault_only_missing: bool,
    log_warnings_only: bool,
    focus_vault_search: bool,
    /// True after `LockKeystore` is sent until `WorkerEvent::Locked` is received; prevents
    /// stale in-flight events from the previous session from re-unlocking or leaking secrets.
    lock_pending: bool,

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
        Self::new_with_storage(
            worker,
            loaded_font,
            on_tray_event,
            AppConfig::default_path(),
            Keystore::default_path(),
        )
    }

    pub fn new_with_storage(
        worker: WorkerHandle,
        loaded_font: Option<String>,
        on_tray_event: Option<Arc<dyn Fn() + Send + Sync>>,
        config_path: PathBuf,
        keystore_path: PathBuf,
    ) -> Self {
        let config = AppConfig::load(&config_path);
        let keystore_exists = Keystore::exists(&keystore_path);
        let delete_policy = config.effective_delete_policy();
        let watch_delete_policy = config.effective_watch_delete_policy();
        let output_dir = config.output_dir.unwrap_or_else(default_output_dir);
        let auto_backup_dir = config.auto_backup_dir;

        let language = config.language;
        let theme = config.theme;
        let font_scale_pct = config.font_scale_pct.clamp(85, 140);

        let mut app = Self {
            worker,
            tray: None,
            quitting: false,
            config_path,
            language,
            theme,
            font_scale_pct,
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
            compress_vaults: config.compress_vaults,
            vault_health: HashMap::new(),
            vault_sort: VaultSort::default(),
            vault_only_missing: false,
            log_warnings_only: false,
            focus_vault_search: false,
            lock_pending: false,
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
                    "시스템 CJK 폰트를 찾지 못해 기본 폰트를 사용합니다.",
                    "Could not find system CJK fonts; using default font.",
                    "システムのCJKフォントが見つからないため、デフォルトフォントを使用します。",
                ),
            );
        }

        match SystemTray::new_with_callback_and_lang(on_tray_event, app.language) {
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
        if let Some(tray) = &self.tray {
            tray.set_language(self.language);
        }
    }

    fn apply_theme_to_ctx(&self, ctx: &egui::Context) {
        let scale = (self.font_scale_pct.clamp(85, 140) as f32) / 100.0;
        fonts::configure_theme_with_options(ctx, self.theme, scale);
    }

    fn save_config(&mut self) {
        let cfg = AppConfig {
            language: self.language,
            theme: self.theme,
            font_scale_pct: self.font_scale_pct.clamp(85, 140),
            output_dir: Some(self.output_dir.clone()),
            watch_dir: self.watch_dir.clone(),
            compress_vaults: self.compress_vaults,
            delete_original: self.delete_policy != OriginalDeletePolicy::Ask,
            delete_policy: self.delete_policy,
            watch_delete_original: self.watch_delete_policy != WatchDeletePolicy::Keep,
            watch_delete_policy: self.watch_delete_policy,
            watch_recursive: self.watch_recursive,
            watch_encrypt_existing: self.watch_encrypt_existing,
            auto_backup_dir: self.auto_backup_dir.clone(),
            auto_lock: self.auto_lock,
            minimize_to_tray_on_close: self.minimize_to_tray_on_close,
            // Preserve forward-compatible/reserved settings rather than silently resetting them.
            ..AppConfig::load(&self.config_path)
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
            timestamp: format!("[{}]", Zoned::now().strftime("%H:%M:%S")),
            level,
            message: message.into(),
        });
    }

    fn set_vaults(&mut self, vaults: Vec<VaultSummary>) {
        let lang = self.language;
        let prev_paths: HashMap<Uuid, Option<String>> = self
            .vault_cache
            .iter()
            .map(|e| (e.vault.id, e.vault.vault_path.clone()))
            .collect();
        self.vault_cache = vaults
            .into_iter()
            .map(|v| CachedVaultEntry::from_summary_in(v, lang))
            .collect();
        // Prune stale health badges for removed or relinked vaults.
        let current_paths: HashMap<Uuid, Option<&str>> = self
            .vault_cache
            .iter()
            .map(|e| (e.vault.id, e.vault.vault_path.as_deref()))
            .collect();
        self.vault_health.retain(|id, _| {
            current_paths
                .get(id)
                .is_some_and(|cur| prev_paths.get(id).map(|p| p.as_deref()) == Some(*cur))
        });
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
        for (i, entry) in self.vault_cache.iter().enumerate() {
            if self.vault_only_missing && entry.file_exists {
                continue;
            }
            if !query.is_empty() {
                let name_match = entry.name_lower.contains(&query);
                let path_match = entry
                    .path_lower
                    .as_deref()
                    .map(|p| p.contains(&query))
                    .unwrap_or(false);
                if !name_match && !path_match {
                    continue;
                }
            }
            self.filtered_vault_indices.push(i);
        }
        let cache = &self.vault_cache;
        match self.vault_sort {
            // `keystore.list_vaults()` already orders newest-first; preserve that order by default.
            VaultSort::Newest => {}
            VaultSort::NameAsc => {
                self.filtered_vault_indices
                    .sort_by(|&a, &b| cache[a].name_lower.cmp(&cache[b].name_lower));
            }
            VaultSort::NameDesc => {
                self.filtered_vault_indices
                    .sort_by(|&a, &b| cache[b].name_lower.cmp(&cache[a].name_lower));
            }
        }
    }

    fn next_auto_lock_repaint(&self) -> Option<Duration> {
        if !self.unlocked {
            return None;
        }
        let limit = self.auto_lock.duration()?;
        let remaining = limit.saturating_sub(self.last_activity.elapsed());
        Some(remaining.max(Duration::from_millis(50)))
    }

    /// Consistently clears all unlocked session state, secrets, and sensitive path logs.
    pub(super) fn clear_unlocked_session_state(&mut self) {
        self.unlocked = false;
        self.clear_vaults();
        self.vault_health.clear();
        self.pending_vault_delete = None;
        self.vault_preview = None;
        self.pending_original_delete = None;
        self.clear_password_change_inputs();
        self.pw_show = false;
        self.pw_change_pending = false;
        self.pw_change_status = None;
        self.rk_rotate_pending = false;
        self.rk_rotate_status = None;
        self.watch_active = false;
        self.active_watch_dir = None;
        self.active_watch_output_dir = None;
        self.progress = None;
        self.logs.clear();
        self.auth.on_locked();
    }

    fn send_command(&mut self, cmd: WorkerCommand) {
        if matches!(cmd, WorkerCommand::LockKeystore) {
            // Hide secrets immediately; gate in-flight events until WorkerEvent::Locked arrives.
            self.lock_pending = true;
            self.clear_unlocked_session_state();
        }
        if let Err(e) = self.worker.send(cmd) {
            let msg = match self.language {
                Language::Korean => format!("워커 명령 전송 실패: {e}"),
                Language::English => format!("Failed to send worker command: {e}"),
                Language::Japanese => format!("ワーカーコマンドの送信に失敗しました: {e}"),
            };
            self.push_log(LogLevel::Error, msg);
        }
    }

    fn render_header(&mut self, root_ui: &mut egui::Ui) {
        let ctx = &root_ui.ctx().clone();
        let lang = self.language;
        let pal = ThemePalette::for_ctx(ctx);
        egui::Panel::top("header_bar")
            .frame(
                Frame::new()
                    .fill(pal.header_bg)
                    .stroke(Stroke::new(1.0_f32, pal.card_stroke))
                    .inner_margin(egui::Margin::symmetric(14, 10)),
            )
            .show(root_ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("ffen").size(22.0).strong().color(pal.accent));
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "중첩 파일/폴더 암호화",
                            "Nested File/Folder Encryption",
                            "入れ子ファイル/フォルダ暗号化",
                        ))
                        .size(12.5)
                        .color(pal.text_muted),
                    );

                    ui.add_space(10.0);

                    status_badge(
                        ui,
                        tr(lang, "잠금 해제됨", "Unlocked", "ロック解除済み"),
                        if pal.dark {
                            Color32::from_rgb(16, 62, 52)
                        } else {
                            Color32::from_rgb(209, 250, 229)
                        },
                        pal.success,
                    );

                    if self.watch_active {
                        status_badge(
                            ui,
                            tr(lang, "감시 폴더 활성", "Watch Active", "監視フォルダ稼働中"),
                            if pal.dark {
                                Color32::from_rgb(16, 56, 74)
                            } else {
                                Color32::from_rgb(224, 242, 254)
                            },
                            if pal.dark {
                                Color32::from_rgb(56, 189, 248)
                            } else {
                                Color32::from_rgb(2, 132, 199)
                            },
                        );
                    } else {
                        status_badge(
                            ui,
                            tr(lang, "감시 꺼짐", "Watch Off", "監視オフ"),
                            pal.inset_bg,
                            pal.text_muted,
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
                                .fill(Color32::from_rgb(153, 27, 27)),
                            )
                            .on_hover_text("Ctrl+L")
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

    fn render_tab_bar(&mut self, root_ui: &mut egui::Ui) {
        let ctx = &root_ui.ctx().clone();
        let lang = self.language;
        let pal = ThemePalette::for_ctx(ctx);
        egui::Panel::top("tab_bar")
            .frame(
                Frame::new()
                    .fill(pal.inset_bg)
                    .stroke(Stroke::new(1.0_f32, pal.card_stroke))
                    .inner_margin(egui::Margin::symmetric(14, 6)),
            )
            .show(root_ui, |ui| {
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

    fn render_activity_log_panel(&mut self, root_ui: &mut egui::Ui) {
        let ctx = &root_ui.ctx().clone();
        let lang = self.language;
        let pal = ThemePalette::for_ctx(ctx);
        egui::Panel::bottom("activity_log_panel")
            .resizable(true)
            .default_size(145.0)
            .min_size(95.0)
            .max_size(320.0)
            .frame(
                Frame::new()
                    .fill(pal.inset_bg)
                    .stroke(Stroke::new(1.0_f32, pal.card_stroke))
                    .inner_margin(egui::Margin::symmetric(14, 8)),
            )
            .show(root_ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} ({})",
                            tr(lang, "활동 로그", "Activity Log", "アクティビティログ"),
                            self.logs.len()
                        ))
                        .size(13.0)
                        .strong()
                        .color(pal.text_primary),
                    );
                    ui.add_space(8.0);
                    ui.checkbox(
                        &mut self.log_warnings_only,
                        tr(lang, "경고/오류만", "Warnings & Errors", "警告・エラーのみ"),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .small_button(tr(lang, "로그 지우기", "Clear Log", "ログを消去"))
                            .clicked()
                        {
                            self.logs.clear();
                        }
                        if ui
                            .small_button(tr(lang, "복사", "Copy", "コピー"))
                            .clicked()
                        {
                            let mut text = String::new();
                            for e in &self.logs {
                                text.push_str(&format!(
                                    "{} {:?}: {}\n",
                                    e.timestamp, e.level, e.message
                                ));
                            }
                            ctx.copy_text(text);
                        }
                    });
                });
                ui.add_space(4.0);

                let visible_indices: Vec<usize> = self
                    .logs
                    .iter()
                    .enumerate()
                    .filter(|(_, e)| {
                        !self.log_warnings_only
                            || matches!(e.level, LogLevel::Warning | LogLevel::Error)
                    })
                    .map(|(i, _)| i)
                    .collect();

                if visible_indices.is_empty() {
                    ui.label(
                        RichText::new(tr(
                            lang,
                            "아직 기록된 활동이 없습니다.",
                            "No activity recorded yet.",
                            "まだ記録されたアクティビティはありません。",
                        ))
                        .size(12.0)
                        .color(pal.text_muted),
                    );
                } else {
                    let row_height = ui.text_style_height(&egui::TextStyle::Body).max(18.0);
                    ScrollArea::vertical()
                        .id_salt("activity_log_scroll")
                        .auto_shrink([false, false])
                        .stick_to_bottom(true)
                        .show_rows(ui, row_height, visible_indices.len(), |ui, row_range| {
                            for vis_idx in row_range {
                                let Some(&idx) = visible_indices.get(vis_idx) else {
                                    continue;
                                };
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
}

impl eframe::App for FfenApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker_events();
        self.poll_tray_events(ctx);
        self.check_auto_lock(ctx);
        if let Some(delay) = self.next_auto_lock_repaint() {
            ctx.request_repaint_after(delay);
        }
    }
    fn ui(&mut self, root_ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &root_ui.ctx().clone();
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
                    AuthAction::Initialize {
                        mut master_password,
                    } => {
                        self.send_command(WorkerCommand::InitializeKeystore {
                            path: self.keystore_path.clone(),
                            master_password: std::mem::take(&mut *master_password),
                        });
                    }
                    AuthAction::Unlock {
                        mut master_password,
                    } => {
                        self.send_command(WorkerCommand::UnlockKeystore {
                            path: self.keystore_path.clone(),
                            master_password: std::mem::take(&mut *master_password),
                        });
                    }
                    AuthAction::Recover {
                        mut recovery_key,
                        mut new_master_password,
                    } => {
                        self.send_command(WorkerCommand::RecoverKeystore {
                            path: self.keystore_path.clone(),
                            recovery_key: std::mem::take(&mut *recovery_key),
                            new_master_password: std::mem::take(&mut *new_master_password),
                        });
                    }
                    AuthAction::ImportAuthenticatedBackup {
                        src_path,
                        mut master_password,
                    } => {
                        self.send_command(WorkerCommand::ImportAuthenticatedKeystoreBackup {
                            src_path,
                            dest_path: self.keystore_path.clone(),
                            master_password: std::mem::take(&mut *master_password),
                        });
                    }
                }
            }
        } else {
            // Global keyboard shortcuts when unlocked and no blocking modal is open.
            if !self.auth.is_recovery_modal_open()
                && self.pending_original_delete.is_none()
                && self.pending_vault_delete.is_none()
                && self.vault_preview.is_none()
            {
                ctx.input(|i| {
                    if i.modifiers.command {
                        if i.key_pressed(egui::Key::L) {
                            self.send_command(WorkerCommand::LockKeystore);
                        } else if i.key_pressed(egui::Key::F) {
                            self.active_tab = AppTab::Workspace;
                            self.focus_vault_search = true;
                        } else if i.key_pressed(egui::Key::Num1) {
                            self.active_tab = AppTab::Workspace;
                        } else if i.key_pressed(egui::Key::Num2) {
                            self.active_tab = AppTab::Settings;
                        } else if i.key_pressed(egui::Key::Num3) {
                            self.active_tab = AppTab::Manual;
                        } else if i.key_pressed(egui::Key::Num4) {
                            self.active_tab = AppTab::Language;
                        }
                    }
                });
            }
            self.render_header(root_ui);
            self.render_tab_bar(root_ui);
            self.render_activity_log_panel(root_ui);
            self.render_main_workspace(root_ui);
        }

        // Only render modals while unlocked so the Recovery Key NEVER leaks over the lock screen.
        if self.unlocked {
            if self.auth.is_recovery_modal_open() {
                self.auth.show_recovery_key_modal(ctx, self.language);
            } else if self.pending_original_delete.is_some() {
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
        clear_recovery_clipboard_now();
        self.worker.shutdown();
    }
}

pub(super) fn open_path_in_file_manager(path: &Path) {
    let target = if path.is_file() {
        path.parent().unwrap_or(path)
    } else {
        path
    };
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer").arg(target).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(target).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(target).spawn();
    }
}

fn section_card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    let pal = ThemePalette::for_ctx(ui.ctx());
    Frame::new()
        .fill(pal.card_bg)
        .stroke(Stroke::new(1.0_f32, pal.card_stroke))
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
    let screen_rect = ctx.content_rect();
    egui::Area::new(egui::Id::unique(id))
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

fn is_vault_path(path: &Path) -> bool {
    path.is_file()
        && path
            .extension()
            .and_then(|e| e.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("ffen"))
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
            created_at: jiff::Timestamp::now(),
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

    fn make_test_app(root: &Path) -> FfenApp {
        FfenApp {
            worker: WorkerHandle::spawn(None),
            tray: None,
            quitting: false,
            config_path: root.join("config.json"),
            language: Language::Korean,
            theme: ThemeMode::Dark,
            font_scale_pct: 100,
            minimize_to_tray_on_close: false,
            keystore_path: root.join("keystore.ffen.db"),
            keystore_exists: false,
            unlocked: false,
            active_tab: AppTab::Workspace,
            auth: AuthState::default(),
            auto_lock: AutoLockTimeout::FifteenMinutes,
            last_activity: Instant::now(),
            output_dir: root.join("vaults"),
            delete_policy: OriginalDeletePolicy::Ask,
            watch_dir: None,
            watch_delete_policy: WatchDeletePolicy::Keep,
            watch_recursive: false,
            watch_encrypt_existing: false,
            watch_active: false,
            active_watch_dir: None,
            active_watch_output_dir: None,
            auto_backup_dir: None,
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
            compress_vaults: false,
            vault_health: HashMap::new(),
            vault_sort: VaultSort::default(),
            vault_only_missing: false,
            log_warnings_only: false,
            focus_vault_search: false,
            lock_pending: false,
            logs: VecDeque::with_capacity(MAX_LOG_ENTRIES),
        }
    }

    fn sample_vault(name: &str, path: Option<&str>, algo: &str, children: usize) -> VaultSummary {
        VaultSummary {
            id: Uuid::new_v4(),
            kind: if children > 0 {
                KeyEntryKind::OuterWrapper
            } else {
                KeyEntryKind::Folder
            },
            original_name: name.to_string(),
            vault_path: path.map(|s| s.to_string()),
            algorithm: algo.to_string(),
            child_count: children,
            created_at: jiff::Timestamp::now(),
        }
    }

    #[test]
    fn format_bytes_formats_all_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.0 KB");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.00 MB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");
    }

    #[test]
    fn is_vault_path_recognizes_only_ffen_files() {
        let dir = std::env::temp_dir().join(format!("ffen_app_vault_path_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let ffen = dir.join("sample.ffen");
        let ffen_upper = dir.join("UPPER.FFEN");
        let evault = dir.join("legacy.evault");
        let txt = dir.join("plain.txt");
        let ffen_dir = dir.join("folder.ffen");

        std::fs::write(&ffen, b"x").unwrap();
        std::fs::write(&ffen_upper, b"x").unwrap();
        std::fs::write(&evault, b"x").unwrap();
        std::fs::write(&txt, b"x").unwrap();
        std::fs::create_dir_all(&ffen_dir).unwrap();

        assert!(is_vault_path(&ffen));
        assert!(is_vault_path(&ffen_upper));
        assert!(!is_vault_path(&evault));
        assert!(!is_vault_path(&txt));
        assert!(!is_vault_path(&ffen_dir));
        assert!(!is_vault_path(&dir.join("missing.ffen")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cached_vault_entry_updates_subtitle_across_languages() {
        let mut entry = CachedVaultEntry::from_summary_in(
            sample_vault("Docs", Some("/vaults/docs.ffen"), "XChaCha20-Poly1305", 7),
            Language::Korean,
        );
        assert!(entry.subtitle.contains("하위 항목 7개"));

        entry.update_language(Language::English);
        assert!(entry.subtitle.contains("7 item(s)"));
        assert!(entry.subtitle.contains("Created:"));

        entry.update_language(Language::Japanese);
        assert!(entry.subtitle.contains("項目数 7件"));
        assert!(entry.subtitle.contains("作成:"));

        let file_entry = CachedVaultEntry::from_summary_in(
            sample_vault("report.pdf", None, "AES-256-GCM", 0),
            Language::English,
        );
        assert!(file_entry.subtitle.contains("0 item(s)"));
        assert!(file_entry.subtitle.contains("Created:"));
    }

    #[test]
    fn push_log_enforces_max_capacity_ring_buffer() {
        let dir = std::env::temp_dir().join(format!("ffen_app_log_{}", Uuid::new_v4()));
        let mut app = make_test_app(&dir);

        for i in 0..(MAX_LOG_ENTRIES + 25) {
            app.push_log(LogLevel::Info, format!("msg-{i}"));
        }
        assert_eq!(app.logs.len(), MAX_LOG_ENTRIES);
        assert_eq!(app.logs.front().unwrap().message, "msg-25");
        assert_eq!(
            app.logs.back().unwrap().message,
            format!("msg-{}", MAX_LOG_ENTRIES + 24)
        );
    }

    #[test]
    fn vault_search_filters_by_name_and_path_case_insensitively() {
        let dir = std::env::temp_dir().join(format!("ffen_app_search_{}", Uuid::new_v4()));
        let mut app = make_test_app(&dir);

        app.set_vaults(vec![
            sample_vault(
                "Finance_2026",
                Some("/vaults/finance.ffen"),
                "XChaCha20-Poly1305",
                12,
            ),
            sample_vault("사진백업", Some("/vaults/photos.ffen"), "AES-256-GCM", 3),
            sample_vault("Notes.txt", None, "AES-256-GCM", 0),
        ]);
        assert_eq!(app.filtered_vault_indices, vec![0, 1, 2]);

        app.vault_search = "  FINANCE  ".to_string();
        app.rebuild_filtered_vaults();
        assert_eq!(app.filtered_vault_indices, vec![0]);

        app.vault_search = "사진".to_string();
        app.rebuild_filtered_vaults();
        assert_eq!(app.filtered_vault_indices, vec![1]);

        app.vault_search = "photos.ffen".to_string();
        app.rebuild_filtered_vaults();
        assert_eq!(app.filtered_vault_indices, vec![1]);

        app.vault_search = "   ".to_string();
        app.rebuild_filtered_vaults();
        assert_eq!(app.filtered_vault_indices, vec![0, 1, 2]);

        app.clear_vaults();
        assert!(app.vault_cache.is_empty());
        assert!(app.filtered_vault_indices.is_empty());
    }

    #[test]
    fn auto_lock_repaint_and_password_input_zeroize() {
        let dir = std::env::temp_dir().join(format!("ffen_app_lock_{}", Uuid::new_v4()));
        let mut app = make_test_app(&dir);

        // Locked -> no auto-lock repaint scheduled.
        assert!(app.next_auto_lock_repaint().is_none());

        app.unlocked = true;
        app.auto_lock = AutoLockTimeout::Disabled;
        assert!(app.next_auto_lock_repaint().is_none());

        app.auto_lock = AutoLockTimeout::FiveMinutes;
        app.last_activity = Instant::now();
        let next = app
            .next_auto_lock_repaint()
            .expect("should schedule repaint");
        assert!(next <= Duration::from_secs(300));

        app.pw_current = "current-secret".to_string();
        app.pw_new = "new-secret-123".to_string();
        app.pw_confirm = "new-secret-123".to_string();
        app.rk_rotate_password = "rotate-secret".to_string();
        app.clear_password_change_inputs();
        assert!(app.pw_current.is_empty());
        assert!(app.pw_new.is_empty());
        assert!(app.pw_confirm.is_empty());
        assert!(app.rk_rotate_password.is_empty());
        // Background work must not suppress the idle deadline or leave secrets visible.
        app.busy = true;
        app.unlocked = true;
        app.last_activity = Instant::now() - Duration::from_secs(301);
        app.pw_current = "temporary-secret".into();
        app.check_auto_lock(&egui::Context::default());
        assert!(!app.unlocked);
        assert!(app.pw_current.is_empty());
    }

    #[test]
    fn headless_render_tabs_and_modals_across_languages() {
        use crate::pipeline::VaultEntryInfo;

        let dir = std::env::temp_dir().join(format!("ffen_app_render_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let ctx = egui::Context::default();

        for lang in [Language::Korean, Language::English, Language::Japanese] {
            let mut app = make_test_app(&dir);
            app.language = lang;
            app.unlocked = true;
            app.set_vaults(vec![
                sample_vault(
                    "ProjectA",
                    Some(&dir.join("project_a.ffen").display().to_string()),
                    "XChaCha20-Poly1305",
                    5,
                ),
                sample_vault("secret.pdf", None, "AES-256-GCM", 0),
            ]);
            app.push_log(LogLevel::Success, "Encrypted successfully");
            app.push_log(LogLevel::Warning, "Sample warning");
            app.push_log(LogLevel::Error, "Sample error");

            for tab in [
                AppTab::Workspace,
                AppTab::Settings,
                AppTab::Manual,
                AppTab::Language,
            ] {
                app.active_tab = tab;
                let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                    app.render_header(ui);
                    app.render_tab_bar(ui);
                    app.render_activity_log_panel(ui);
                    app.render_main_workspace(ui);
                });
                out.textures_delta.clear();
                assert!(!out.shapes.is_empty());
            }

            // Delete original modal (Step 1 & Step 2)
            for step in [
                DeleteOriginalStep::ConfirmDelete,
                DeleteOriginalStep::ChooseMethod,
            ] {
                app.pending_original_delete = Some(PendingOriginalDelete {
                    paths: vec![dir.join("a.txt"), dir.clone()],
                    is_dirs: vec![false, true],
                    step,
                });
                let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                    let ctx = &ui.ctx().clone();
                    app.render_delete_original_modal(ctx);
                });
                out.textures_delta.clear();
                assert!(!out.shapes.is_empty());
            }
            app.pending_original_delete = None;

            // Vault delete modal
            app.pending_vault_delete = Some(PendingVaultDelete {
                vault_id: Uuid::new_v4(),
                original_name: "ProjectA".to_string(),
                vault_path: Some(dir.join("project_a.ffen")),
                file_exists: true,
            });
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                let ctx = &ui.ctx().clone();
                app.render_vault_delete_modal(ctx);
            });
            out.textures_delta.clear();
            assert!(!out.shapes.is_empty());
            app.pending_vault_delete = None;

            // Vault preview modal
            let mut selected = HashSet::new();
            selected.insert("sub/doc.txt".to_string());
            app.vault_preview = Some(VaultPreviewState {
                vault_path: dir.join("project_a.ffen"),
                inspection: VaultInspection {
                    vault_id: Uuid::new_v4(),
                    root_name: "ProjectA".to_string(),
                    is_single_file: false,
                    layer_count: 3,
                    entries: vec![
                        VaultEntryInfo {
                            rel_path: "sub/doc.txt".to_string(),
                            plaintext_size: 1024,
                        },
                        VaultEntryInfo {
                            rel_path: "readme.md".to_string(),
                            plaintext_size: 1024,
                        },
                    ],
                    empty_dirs: vec!["empty_sub".to_string()],
                },
                rel_paths_lower: vec!["sub/doc.txt".to_string(), "readme.md".to_string()],
                total_bytes: 2048,
                selected,
                search: String::new(),
            });
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                let ctx = &ui.ctx().clone();
                app.render_vault_preview_modal(ctx);
            });
            out.textures_delta.clear();
            assert!(!out.shapes.is_empty());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
