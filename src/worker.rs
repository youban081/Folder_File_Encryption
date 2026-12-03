//! Background encryption/decryption worker and watch-folder automation thread.

use std::collections::HashMap;
use std::fs;
#[cfg(not(windows))]
use std::fs::File;
#[cfg(any(windows, test))]
use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crossbeam_channel::{self, after, never, select, Receiver, Sender};
use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroize;

pub use crate::config::OriginalDeleteMode;
use crate::error::{FfenError, Result};
use crate::keystore::{Keystore, VaultSummary};
use crate::pipeline::{
    self, DecryptResult, EncryptOptions, EncryptResult, PipelineProgress, VaultInspection,
};

/// Minimum quiet period between consecutive stability checks for a watched item.
const WATCH_DEBOUNCE: Duration = Duration::from_millis(500);

/// Number of consecutive unchanged stability checks required before auto-encrypting.
/// (3 * 500ms = 1.5s of quiet stability for both files and folders.)
const WATCH_REQUIRED_STABLE_CHECKS: u8 = 3;

/// Polling interval floor used only while there are already-due pending watch items.
const WATCH_TICK: Duration = Duration::from_millis(50);

/// Minimum interval between intermediate `WorkerEvent::Progress` emissions (~20/s)
/// to avoid channel flooding and UI repaint storms on folders with many small files.
const PROGRESS_THROTTLE: Duration = Duration::from_millis(50);

/// Cooldown window to avoid re-processing the same watched path from trailing OS events.
const WATCH_RECENT_COOLDOWN: Duration = Duration::from_secs(5);

/// Maximum number of unstable re-checks if a watched file or folder is still being written or locked.
const WATCH_MAX_STABILITY_RETRIES: u8 = 60;

/// File extensions ignored by the watch-folder engine (lowercase, without leading dot).
const IGNORED_EXTENSIONS: &[&str] = &["ffen", "evault", "enc", "tmp", "part", "crdownload"];

/// Temporary/in-progress transfer extensions that indicate a folder is still being populated.
const IN_PROGRESS_EXTENSIONS: &[&str] = &["tmp", "part", "crdownload"];

/// Severity level for structured worker log messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Success,
    Warning,
    Error,
}

/// Commands sent from the UI/caller to the background worker thread.
#[derive(Clone)]
pub enum WorkerCommand {
    InitializeKeystore {
        path: PathBuf,
        master_password: String,
    },
    UnlockKeystore {
        path: PathBuf,
        master_password: String,
    },
    RecoverKeystore {
        path: PathBuf,
        recovery_key: String,
        new_master_password: String,
    },
    LockKeystore,
    EncryptPaths {
        paths: Vec<PathBuf>,
        output_dir: PathBuf,
        options: EncryptOptions,
    },
    DeleteOriginalPaths {
        paths: Vec<PathBuf>,
        mode: OriginalDeleteMode,
    },
    InspectVault {
        vault_path: PathBuf,
    },
    DecryptVault {
        vault_path: PathBuf,
        output_dir: PathBuf,
    },
    DecryptVaultSelected {
        vault_path: PathBuf,
        output_dir: PathBuf,
        selected_rel_paths: Vec<String>,
    },
    RefreshVaults,
    ChangeMasterPassword {
        current_password: String,
        new_password: String,
    },
    RotateRecoveryKey {
        current_password: String,
    },
    RelinkVault {
        vault_id: Uuid,
        new_path: PathBuf,
    },
    DeleteVaultRecord {
        vault_id: Uuid,
    },
    DeleteVaultWithFile {
        vault_id: Uuid,
        vault_path: Option<PathBuf>,
        delete_file_mode: Option<OriginalDeleteMode>,
    },
    ExportKeystoreBackup {
        dest_path: PathBuf,
    },
    ImportKeystoreBackup {
        src_path: PathBuf,
        dest_path: PathBuf,
    },
    SetAutoBackupDir {
        dir: Option<PathBuf>,
    },
    StartWatchFolder {
        watch_dir: PathBuf,
        output_dir: PathBuf,
        delete_original: bool,
    },
    StartWatchFolderWithOptions {
        watch_dir: PathBuf,
        output_dir: PathBuf,
        delete_mode: Option<OriginalDeleteMode>,
        recursive: bool,
        encrypt_existing: bool,
    },
    StopWatchFolder,
    Shutdown,
}

impl std::fmt::Debug for WorkerCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InitializeKeystore { path, .. } => f
                .debug_struct("InitializeKeystore")
                .field("path", path)
                .field("master_password", &"[REDACTED]")
                .finish(),
            Self::UnlockKeystore { path, .. } => f
                .debug_struct("UnlockKeystore")
                .field("path", path)
                .field("master_password", &"[REDACTED]")
                .finish(),
            Self::RecoverKeystore { path, .. } => f
                .debug_struct("RecoverKeystore")
                .field("path", path)
                .field("recovery_key", &"[REDACTED]")
                .field("new_master_password", &"[REDACTED]")
                .finish(),
            Self::LockKeystore => f.write_str("LockKeystore"),
            Self::EncryptPaths {
                paths,
                output_dir,
                options,
            } => f
                .debug_struct("EncryptPaths")
                .field("paths", paths)
                .field("output_dir", output_dir)
                .field("options", options)
                .finish(),
            Self::DeleteOriginalPaths { paths, mode } => f
                .debug_struct("DeleteOriginalPaths")
                .field("paths", paths)
                .field("mode", mode)
                .finish(),
            Self::InspectVault { vault_path } => f
                .debug_struct("InspectVault")
                .field("vault_path", vault_path)
                .finish(),
            Self::DecryptVault {
                vault_path,
                output_dir,
            } => f
                .debug_struct("DecryptVault")
                .field("vault_path", vault_path)
                .field("output_dir", output_dir)
                .finish(),
            Self::DecryptVaultSelected {
                vault_path,
                output_dir,
                selected_rel_paths,
            } => f
                .debug_struct("DecryptVaultSelected")
                .field("vault_path", vault_path)
                .field("output_dir", output_dir)
                .field("selected_rel_paths", selected_rel_paths)
                .finish(),
            Self::RefreshVaults => f.write_str("RefreshVaults"),
            Self::ChangeMasterPassword { .. } => f
                .debug_struct("ChangeMasterPassword")
                .field("current_password", &"[REDACTED]")
                .field("new_password", &"[REDACTED]")
                .finish(),
            Self::RotateRecoveryKey { .. } => f
                .debug_struct("RotateRecoveryKey")
                .field("current_password", &"[REDACTED]")
                .finish(),
            Self::RelinkVault { vault_id, new_path } => f
                .debug_struct("RelinkVault")
                .field("vault_id", vault_id)
                .field("new_path", new_path)
                .finish(),
            Self::DeleteVaultRecord { vault_id } => f
                .debug_struct("DeleteVaultRecord")
                .field("vault_id", vault_id)
                .finish(),
            Self::DeleteVaultWithFile {
                vault_id,
                vault_path,
                delete_file_mode,
            } => f
                .debug_struct("DeleteVaultWithFile")
                .field("vault_id", vault_id)
                .field("vault_path", vault_path)
                .field("delete_file_mode", delete_file_mode)
                .finish(),
            Self::ExportKeystoreBackup { dest_path } => f
                .debug_struct("ExportKeystoreBackup")
                .field("dest_path", dest_path)
                .finish(),
            Self::ImportKeystoreBackup {
                src_path,
                dest_path,
            } => f
                .debug_struct("ImportKeystoreBackup")
                .field("src_path", src_path)
                .field("dest_path", dest_path)
                .finish(),
            Self::SetAutoBackupDir { dir } => f
                .debug_struct("SetAutoBackupDir")
                .field("dir", dir)
                .finish(),
            Self::StartWatchFolder {
                watch_dir,
                output_dir,
                delete_original,
            } => f
                .debug_struct("StartWatchFolder")
                .field("watch_dir", watch_dir)
                .field("output_dir", output_dir)
                .field("delete_original", delete_original)
                .finish(),
            Self::StartWatchFolderWithOptions {
                watch_dir,
                output_dir,
                delete_mode,
                recursive,
                encrypt_existing,
            } => f
                .debug_struct("StartWatchFolderWithOptions")
                .field("watch_dir", watch_dir)
                .field("output_dir", output_dir)
                .field("delete_mode", delete_mode)
                .field("recursive", recursive)
                .field("encrypt_existing", encrypt_existing)
                .finish(),
            Self::StopWatchFolder => f.write_str("StopWatchFolder"),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}

/// Events emitted from the background worker thread to the UI/caller.
#[derive(Clone)]
pub enum WorkerEvent {
    KeystoreInitialized {
        recovery_key: String,
        vaults: Vec<VaultSummary>,
    },
    Unlocked {
        vaults: Vec<VaultSummary>,
    },
    Locked,
    PasswordChanged,
    RecoveryKeyRotated {
        recovery_key: String,
    },
    KeystoreImported,
    VaultList(Vec<VaultSummary>),
    VaultInspected {
        vault_path: PathBuf,
        inspection: VaultInspection,
    },
    Busy {
        active: bool,
        label: String,
    },
    Progress(PipelineProgress),
    EncryptCompleted(EncryptResult),
    /// Emitted after a manual `EncryptPaths` batch finishes with one or more original
    /// paths that were preserved (`original_deleted == false`), so the UI can ask the
    /// user whether and how to delete them.
    PromptDeleteOriginals {
        paths: Vec<PathBuf>,
    },
    DecryptCompleted(DecryptResult),
    WatchStatus {
        active: bool,
        watch_dir: Option<PathBuf>,
        output_dir: Option<PathBuf>,
    },
    Log {
        level: LogLevel,
        message: String,
    },
    Error(String),
}

impl std::fmt::Debug for WorkerEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KeystoreInitialized { vaults, .. } => f
                .debug_struct("KeystoreInitialized")
                .field("recovery_key", &"[REDACTED]")
                .field("vaults", vaults)
                .finish(),
            Self::Unlocked { vaults } => {
                f.debug_struct("Unlocked").field("vaults", vaults).finish()
            }
            Self::Locked => f.write_str("Locked"),
            Self::PasswordChanged => f.write_str("PasswordChanged"),
            Self::RecoveryKeyRotated { .. } => f
                .debug_struct("RecoveryKeyRotated")
                .field("recovery_key", &"[REDACTED]")
                .finish(),
            Self::KeystoreImported => f.write_str("KeystoreImported"),
            Self::VaultList(vaults) => f.debug_tuple("VaultList").field(vaults).finish(),
            Self::VaultInspected {
                vault_path,
                inspection,
            } => f
                .debug_struct("VaultInspected")
                .field("vault_path", vault_path)
                .field("inspection", inspection)
                .finish(),
            Self::Busy { active, label } => f
                .debug_struct("Busy")
                .field("active", active)
                .field("label", label)
                .finish(),
            Self::Progress(p) => f.debug_tuple("Progress").field(p).finish(),
            Self::EncryptCompleted(r) => f.debug_tuple("EncryptCompleted").field(r).finish(),
            Self::PromptDeleteOriginals { paths } => f
                .debug_struct("PromptDeleteOriginals")
                .field("paths", paths)
                .finish(),
            Self::DecryptCompleted(r) => f.debug_tuple("DecryptCompleted").field(r).finish(),
            Self::WatchStatus {
                active,
                watch_dir,
                output_dir,
            } => f
                .debug_struct("WatchStatus")
                .field("active", active)
                .field("watch_dir", watch_dir)
                .field("output_dir", output_dir)
                .finish(),
            Self::Log { level, message } => f
                .debug_struct("Log")
                .field("level", level)
                .field("message", message)
                .finish(),
            Self::Error(msg) => f.debug_tuple("Error").field(msg).finish(),
        }
    }
}

/// Handle to the background worker thread.
///
/// The [`Keystore`] instance lives strictly inside the worker thread so raw key material
/// is never exposed to the GUI layer.
pub struct WorkerHandle {
    cmd_tx: Sender<WorkerCommand>,
    evt_rx: Receiver<WorkerEvent>,
    cancel_flag: Arc<AtomicBool>,
    lock_requested: Arc<AtomicBool>,
    join_handle: Mutex<Option<JoinHandle<()>>>,
}

impl WorkerHandle {
    /// Spawns the background worker thread.
    ///
    /// If `on_event` is provided, it is invoked whenever a [`WorkerEvent`] is pushed to the
    /// event channel (e.g. to call `egui::Context::request_repaint()`).
    pub fn spawn(on_event: Option<Arc<dyn Fn() + Send + Sync>>) -> Self {
        let (cmd_tx, cmd_rx) = crossbeam_channel::unbounded::<WorkerCommand>();
        let (evt_tx, evt_rx) = crossbeam_channel::unbounded::<WorkerEvent>();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let worker_cancel_flag = Arc::clone(&cancel_flag);
        let lock_requested = Arc::new(AtomicBool::new(false));
        let worker_lock_requested = Arc::clone(&lock_requested);

        let handle = thread::Builder::new()
            .name("ffen-worker".to_string())
            .spawn(move || {
                let mut state =
                    WorkerState::new(evt_tx, on_event, worker_cancel_flag, worker_lock_requested);
                state.run(cmd_rx);
            })
            .expect("failed to spawn ffen-worker thread");

        Self {
            cmd_tx,
            evt_rx,
            cancel_flag,
            lock_requested,
            join_handle: Mutex::new(Some(handle)),
        }
    }

    /// Requests cooperative cancellation of the currently running encryption or decryption task.
    pub fn request_cancel(&self) {
        self.cancel_flag.store(true, Ordering::SeqCst);
    }

    /// Sends a [`WorkerCommand`] to the background worker thread.
    pub fn send(&self, cmd: WorkerCommand) -> Result<()> {
        if matches!(cmd, WorkerCommand::LockKeystore | WorkerCommand::Shutdown) {
            self.lock_requested.store(true, Ordering::SeqCst);
            self.request_cancel();
        }
        self.cmd_tx
            .send(cmd)
            .map_err(|e| FfenError::Channel(format!("Failed to send worker command: {e}")))
    }

    /// Attempts to receive the next [`WorkerEvent`] without blocking.
    pub fn try_recv(&self) -> Option<WorkerEvent> {
        self.evt_rx.try_recv().ok()
    }

    /// Returns a reference to the underlying [`WorkerEvent`] receiver.
    pub fn receiver(&self) -> &Receiver<WorkerEvent> {
        &self.evt_rx
    }

    /// Gracefully shuts down the background worker thread and waits for it to exit.
    pub fn shutdown(&self) {
        let join_handle = {
            let mut guard = self
                .join_handle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.take()
        };

        if let Some(handle) = join_handle {
            self.lock_requested.store(true, Ordering::SeqCst);
            self.request_cancel();
            let _ = self.cmd_tx.send(WorkerCommand::Shutdown);
            let _ = handle.join();
        }
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Internal worker thread state and watch-folder engine
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct EventEmitter {
    evt_tx: Sender<WorkerEvent>,
    on_event: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl EventEmitter {
    fn emit(&self, event: WorkerEvent) {
        let _ = self.evt_tx.send(event);
        if let Some(cb) = &self.on_event {
            cb();
        }
    }

    fn log(&self, level: LogLevel, message: impl Into<String>) {
        self.emit(WorkerEvent::Log {
            level,
            message: message.into(),
        });
    }

    fn busy(&self, active: bool, label: impl Into<String>) {
        self.emit(WorkerEvent::Busy {
            active,
            label: label.into(),
        });
    }

    fn error(&self, message: impl Into<String>) {
        let msg = message.into();
        self.log(LogLevel::Error, msg.clone());
        self.emit(WorkerEvent::Error(msg));
    }

    /// Creates a throttled progress callback (at most ~20/s, always emitting first & final updates).
    fn progress_callback(&self) -> Arc<dyn Fn(PipelineProgress) + Send + Sync> {
        let emitter = self.clone();
        let last_emit = Mutex::new(None::<Instant>);
        Arc::new(move |progress: PipelineProgress| {
            let is_terminal = progress.total > 0 && progress.current >= progress.total;
            let now = Instant::now();
            let should_emit = {
                let mut guard = last_emit.lock().unwrap_or_else(|e| e.into_inner());
                match *guard {
                    None => {
                        *guard = Some(now);
                        true
                    }
                    Some(_) if is_terminal => {
                        *guard = Some(now);
                        true
                    }
                    Some(prev) if now.duration_since(prev) >= PROGRESS_THROTTLE => {
                        *guard = Some(now);
                        true
                    }
                    Some(_) => false,
                }
            };
            if should_emit {
                emitter.emit(WorkerEvent::Progress(progress));
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum WatchStabilitySnapshot {
    File {
        size: u64,
        modified: Option<SystemTime>,
    },
    Dir {
        entry_count: usize,
        total_bytes: u64,
        digest: [u8; 32],
    },
}

#[derive(Debug, Clone)]
struct PendingWatchItem {
    last_event: Instant,
    last_snapshot: Option<WatchStabilitySnapshot>,
    stable_checks: u8,
    retries: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    size: u64,
    modified: Option<SystemTime>,
    processed_at: Instant,
}

struct ActiveWatcher {
    _watcher: RecommendedWatcher,
    watch_dir: PathBuf,
    watch_dir_canon: Option<PathBuf>,
    output_dir: PathBuf,
    output_dir_canon: Option<PathBuf>,
    delete_mode: Option<OriginalDeleteMode>,
    pending: HashMap<PathBuf, PendingWatchItem>,
    recently_processed: HashMap<PathBuf, FileFingerprint>,
}

struct WorkerState {
    emitter: EventEmitter,
    keystore: Option<Keystore>,
    auto_backup_dir: Option<PathBuf>,
    watcher: Option<ActiveWatcher>,
    watch_rx: Receiver<notify::Result<Event>>,
    cancel_flag: Arc<AtomicBool>,
    lock_requested: Arc<AtomicBool>,
    pending_deletions: HashMap<PathBuf, (pipeline::SourceSnapshot, PathBuf, [u8; 32])>,
}

impl WorkerState {
    fn new(
        evt_tx: Sender<WorkerEvent>,
        on_event: Option<Arc<dyn Fn() + Send + Sync>>,
        cancel_flag: Arc<AtomicBool>,
        lock_requested: Arc<AtomicBool>,
    ) -> Self {
        Self {
            emitter: EventEmitter { evt_tx, on_event },
            keystore: None,
            auto_backup_dir: None,
            watcher: None,
            watch_rx: never(),
            cancel_flag,
            lock_requested,
            pending_deletions: HashMap::new(),
        }
    }

    fn next_watch_delay(&self) -> Option<Duration> {
        let active = self.watcher.as_ref()?;
        if active.pending.is_empty() {
            return None;
        }
        let now = Instant::now();
        let min_remaining = active
            .pending
            .values()
            .map(|item| WATCH_DEBOUNCE.saturating_sub(now.duration_since(item.last_event)))
            .min()
            .unwrap_or(Duration::ZERO);
        Some(min_remaining.max(WATCH_TICK))
    }

    fn reset_cancellation(&self) {
        self.cancel_flag.store(false, Ordering::SeqCst);
        // Lock requests publish the priority flag before cancellation. Recheck it after
        // resetting so a request arriving between dispatch and task startup is not lost.
        if self.lock_requested.load(Ordering::SeqCst) {
            self.cancel_flag.store(true, Ordering::SeqCst);
        }
    }

    fn run(&mut self, cmd_rx: Receiver<WorkerCommand>) {
        loop {
            if let Some(delay) = self.next_watch_delay() {
                let tick = after(delay);
                select! {
                    recv(cmd_rx) -> msg => {
                        match msg {
                            Ok(cmd) => {
                                if self.handle_command(cmd) {
                                    break;
                                }
                            }
                            Err(_) => {
                                self.handle_shutdown();
                                break;
                            }
                        }
                    }
                    recv(self.watch_rx) -> msg => {
                        match msg {
                            Ok(res) => self.handle_watch_event(res),
                            Err(_) => {
                                self.stop_watcher(true);
                            }
                        }
                    }
                    recv(tick) -> _ => {
                        self.process_ready_watch_items();
                    }
                }
            } else {
                select! {
                    recv(cmd_rx) -> msg => {
                        match msg {
                            Ok(cmd) => {
                                if self.handle_command(cmd) {
                                    break;
                                }
                            }
                            Err(_) => {
                                self.handle_shutdown();
                                break;
                            }
                        }
                    }
                    recv(self.watch_rx) -> msg => {
                        match msg {
                            Ok(res) => self.handle_watch_event(res),
                            Err(_) => {
                                self.stop_watcher(true);
                            }
                        }
                    }
                }
            }
        }
    }

    /// Handles a single [`WorkerCommand`]. Returns `true` when the worker loop should exit.
    fn handle_command(&mut self, mut cmd: WorkerCommand) -> bool {
        // A queued operation must not reset cancellation while an urgent lock is pending.
        if self.lock_requested.load(Ordering::SeqCst)
            && !matches!(cmd, WorkerCommand::LockKeystore | WorkerCommand::Shutdown)
        {
            self.lock_keystore(false);
            match &mut cmd {
                WorkerCommand::InitializeKeystore {
                    master_password, ..
                }
                | WorkerCommand::UnlockKeystore {
                    master_password, ..
                } => master_password.zeroize(),
                WorkerCommand::RecoverKeystore {
                    recovery_key,
                    new_master_password,
                    ..
                } => {
                    recovery_key.zeroize();
                    new_master_password.zeroize();
                }
                WorkerCommand::ChangeMasterPassword {
                    current_password,
                    new_password,
                } => {
                    current_password.zeroize();
                    new_password.zeroize();
                }
                WorkerCommand::RotateRecoveryKey { current_password } => current_password.zeroize(),
                _ => {}
            }
            self.emitter.log(
                LogLevel::Warning,
                "Queued operation cancelled because a lock is pending",
            );
            return false;
        }
        match cmd {
            WorkerCommand::InitializeKeystore {
                path,
                mut master_password,
            } => {
                self.handle_initialize_keystore(path, &master_password);
                master_password.zeroize();
                false
            }
            WorkerCommand::UnlockKeystore {
                path,
                mut master_password,
            } => {
                self.handle_unlock_keystore(path, &master_password);
                master_password.zeroize();
                false
            }
            WorkerCommand::RecoverKeystore {
                path,
                mut recovery_key,
                mut new_master_password,
            } => {
                self.handle_recover_keystore(path, &recovery_key, &new_master_password);
                recovery_key.zeroize();
                new_master_password.zeroize();
                false
            }
            WorkerCommand::LockKeystore => {
                self.lock_requested.store(false, Ordering::SeqCst);
                self.lock_keystore(true);
                false
            }
            WorkerCommand::EncryptPaths {
                paths,
                output_dir,
                options,
            } => {
                self.handle_encrypt_paths(paths, output_dir, options);
                false
            }
            WorkerCommand::DeleteOriginalPaths { paths, mode } => {
                self.handle_delete_original_paths(paths, mode);
                false
            }
            WorkerCommand::InspectVault { vault_path } => {
                self.handle_inspect_vault(vault_path);
                false
            }
            WorkerCommand::DecryptVault {
                vault_path,
                output_dir,
            } => {
                self.handle_decrypt_vault(vault_path, output_dir);
                false
            }
            WorkerCommand::DecryptVaultSelected {
                vault_path,
                output_dir,
                selected_rel_paths,
            } => {
                self.handle_decrypt_vault_selected(vault_path, output_dir, selected_rel_paths);
                false
            }
            WorkerCommand::RefreshVaults => {
                self.handle_refresh_vaults();
                false
            }
            WorkerCommand::ChangeMasterPassword {
                mut current_password,
                mut new_password,
            } => {
                self.handle_change_master_password(&current_password, &new_password);
                current_password.zeroize();
                new_password.zeroize();
                false
            }
            WorkerCommand::RotateRecoveryKey {
                mut current_password,
            } => {
                self.handle_rotate_recovery_key(&current_password);
                current_password.zeroize();
                false
            }
            WorkerCommand::RelinkVault { vault_id, new_path } => {
                self.handle_relink_vault(vault_id, new_path);
                false
            }
            WorkerCommand::DeleteVaultRecord { vault_id } => {
                self.handle_delete_vault_record(vault_id, None, None);
                false
            }
            WorkerCommand::DeleteVaultWithFile {
                vault_id,
                vault_path,
                delete_file_mode,
            } => {
                self.handle_delete_vault_record(vault_id, vault_path, delete_file_mode);
                false
            }
            WorkerCommand::ExportKeystoreBackup { dest_path } => {
                self.handle_export_keystore_backup(dest_path);
                false
            }
            WorkerCommand::ImportKeystoreBackup {
                src_path,
                dest_path,
            } => {
                self.handle_import_keystore_backup(src_path, dest_path);
                false
            }
            WorkerCommand::SetAutoBackupDir { dir } => {
                self.auto_backup_dir = dir;
                false
            }
            WorkerCommand::StartWatchFolder {
                watch_dir,
                output_dir,
                delete_original,
            } => {
                let delete_mode = if delete_original {
                    Some(OriginalDeleteMode::Permanent)
                } else {
                    None
                };
                self.handle_start_watch_folder_with_options(
                    watch_dir,
                    output_dir,
                    delete_mode,
                    false,
                    false,
                );
                false
            }
            WorkerCommand::StartWatchFolderWithOptions {
                watch_dir,
                output_dir,
                delete_mode,
                recursive,
                encrypt_existing,
            } => {
                self.handle_start_watch_folder_with_options(
                    watch_dir,
                    output_dir,
                    delete_mode,
                    recursive,
                    encrypt_existing,
                );
                false
            }
            WorkerCommand::StopWatchFolder => {
                self.stop_watcher(true);
                false
            }
            WorkerCommand::Shutdown => {
                self.handle_shutdown();
                true
            }
        }
    }

    fn handle_shutdown(&mut self) {
        self.lock_keystore(false);
    }

    fn lock_keystore(&mut self, log_action: bool) {
        self.pending_deletions.clear();
        if self.watcher.is_some() {
            self.stop_watcher(log_action);
        }

        if let Some(mut ks) = self.keystore.take() {
            ks.lock();
            drop(ks);
        }

        if log_action {
            self.emitter.log(LogLevel::Info, "Keystore locked");
        }
        self.emitter.emit(WorkerEvent::Locked);
    }

    fn handle_initialize_keystore(&mut self, path: PathBuf, master_password: &str) {
        if self.watcher.is_some() {
            self.stop_watcher(false);
        }
        if let Some(mut ks) = self.keystore.take() {
            ks.lock();
        }

        self.emitter.busy(true, "Initializing keystore...");
        let res = Keystore::initialize(&path, master_password);
        self.emitter.busy(false, "");

        match res {
            Ok((ks, recovery_key)) => {
                let vaults = ks.list_vaults().unwrap_or_default();
                self.keystore = Some(ks);
                self.emitter.log(
                    LogLevel::Success,
                    format!("Initialized keystore at {}", path.display()),
                );
                self.emitter.emit(WorkerEvent::KeystoreInitialized {
                    recovery_key,
                    vaults,
                });
            }
            Err(e) => {
                self.emitter
                    .error(format!("Failed to initialize keystore: {e}"));
            }
        }
    }

    fn handle_unlock_keystore(&mut self, path: PathBuf, master_password: &str) {
        if self.watcher.is_some() {
            self.stop_watcher(false);
        }
        if let Some(mut ks) = self.keystore.take() {
            ks.lock();
        }

        self.emitter.busy(true, "Unlocking keystore...");
        let res = Keystore::unlock(&path, master_password);
        self.emitter.busy(false, "");

        match res {
            Ok(ks) => {
                let vaults = ks.list_vaults().unwrap_or_default();
                let count = vaults.len();
                self.keystore = Some(ks);
                self.emitter.log(
                    LogLevel::Success,
                    format!("Unlocked keystore ({count} vault(s))"),
                );
                self.emitter.emit(WorkerEvent::Unlocked { vaults });
            }
            Err(e) => {
                self.emitter
                    .error(format!("Failed to unlock keystore: {e}"));
            }
        }
    }

    fn handle_recover_keystore(
        &mut self,
        path: PathBuf,
        recovery_key: &str,
        new_master_password: &str,
    ) {
        if self.watcher.is_some() {
            self.stop_watcher(false);
        }
        if let Some(mut ks) = self.keystore.take() {
            ks.lock();
        }

        self.emitter.busy(true, "Recovering keystore...");
        let res = Keystore::unlock_with_recovery_key(&path, recovery_key, new_master_password);
        self.emitter.busy(false, "");

        match res {
            Ok(ks) => {
                let vaults = ks.list_vaults().unwrap_or_default();
                let count = vaults.len();
                self.keystore = Some(ks);
                self.emitter.log(
                    LogLevel::Success,
                    format!("Recovered keystore with new master password ({count} vault(s))"),
                );
                self.emitter.emit(WorkerEvent::Unlocked { vaults });
            }
            Err(e) => {
                self.emitter
                    .error(format!("Failed to recover keystore: {e}"));
            }
        }
    }

    fn handle_refresh_vaults(&mut self) {
        let Some(ks) = self.keystore.as_ref() else {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        };

        match ks.list_vaults() {
            Ok(vaults) => self.emitter.emit(WorkerEvent::VaultList(vaults)),
            Err(e) => self.emitter.error(format!("Failed to list vaults: {e}")),
        }
    }

    fn handle_change_master_password(&mut self, current_password: &str, new_password: &str) {
        let Some(ks) = self.keystore.as_mut() else {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        };

        self.emitter.busy(true, "Changing master password...");
        let res = ks.change_master_password(current_password, new_password);
        self.emitter.busy(false, "");

        match res {
            Ok(()) => {
                self.emitter
                    .log(LogLevel::Success, "Master password changed successfully");
                self.maybe_auto_backup_keystore();
                self.emitter.emit(WorkerEvent::PasswordChanged);
            }
            Err(e) => {
                self.emitter
                    .error(format!("Failed to change master password: {e}"));
            }
        }
    }

    fn handle_rotate_recovery_key(&mut self, current_password: &str) {
        let Some(ks) = self.keystore.as_mut() else {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        };

        self.emitter.busy(true, "새 복구 키 생성 중...");
        let res = ks.rotate_recovery_key(current_password);
        self.emitter.busy(false, "");

        match res {
            Ok(recovery_key) => {
                self.emitter.log(
                    LogLevel::Success,
                    "새 복구 키가 재발급되었습니다. 이전 복구 키는 더 이상 사용할 수 없습니다.",
                );
                self.maybe_auto_backup_keystore();
                self.emitter
                    .emit(WorkerEvent::RecoveryKeyRotated { recovery_key });
            }
            Err(e) => {
                self.emitter.error(format!("복구 키 재발급 실패: {e}"));
            }
        }
    }

    fn maybe_auto_backup_keystore(&self) {
        let (Some(dir), Some(ks)) = (&self.auto_backup_dir, &self.keystore) else {
            return;
        };
        if let Err(e) = fs::create_dir_all(dir) {
            self.emitter.log(
                LogLevel::Warning,
                format!("Keystore 자동 백업 폴더 생성 실패 '{}': {e}", dir.display()),
            );
            return;
        }
        let dest = dir.join("keystore_auto_backup.ffen.db");
        match ks.export_backup(&dest) {
            Ok(()) => {
                self.emitter.log(
                    LogLevel::Info,
                    format!("Keystore 자동 백업 갱신 완료: {}", dest.display()),
                );
            }
            Err(e) => {
                self.emitter.log(
                    LogLevel::Warning,
                    format!("Keystore 자동 백업 실패 '{}': {e}", dest.display()),
                );
            }
        }
    }

    fn handle_relink_vault(&mut self, vault_id: Uuid, new_path: PathBuf) {
        let Some(ks) = self.keystore.as_mut() else {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        };

        if !new_path.is_file() {
            self.emitter.error(format!(
                "Relink target is not a valid file: {}",
                new_path.display()
            ));
            return;
        }

        match crate::crypto::read_evault_header(&new_path) {
            Ok(header) => {
                if header.entry_id != vault_id {
                    self.emitter.error(format!(
                        "Vault ID mismatch: file header has {}, expected {vault_id}",
                        header.entry_id
                    ));
                    return;
                }
            }
            Err(e) => {
                self.emitter.error(format!(
                    "Failed to read vault header '{}': {e}",
                    new_path.display()
                ));
                return;
            }
        }

        let new_path_str = new_path.to_string_lossy().into_owned();
        match ks.update_vault_path(vault_id, new_path_str) {
            Ok(()) => {
                if let Ok(vaults) = ks.list_vaults() {
                    self.emitter.emit(WorkerEvent::VaultList(vaults));
                }
                self.emitter.log(
                    LogLevel::Success,
                    format!("Relinked vault {vault_id} -> {}", new_path.display()),
                );
                self.maybe_auto_backup_keystore();
            }
            Err(e) => {
                self.emitter
                    .error(format!("Failed to relink vault {vault_id}: {e}"));
            }
        }
    }

    fn handle_delete_vault_record(
        &mut self,
        vault_id: Uuid,
        vault_path: Option<PathBuf>,
        delete_file_mode: Option<OriginalDeleteMode>,
    ) {
        let Some(ks) = self.keystore.as_mut() else {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        };

        match ks.delete_vault_record(vault_id) {
            Ok(removed) => {
                if let Ok(vaults) = ks.list_vaults() {
                    self.emitter.emit(WorkerEvent::VaultList(vaults));
                }
                self.emitter.log(
                    LogLevel::Info,
                    format!("Deleted vault record {vault_id} ({removed} record(s) removed)"),
                );
                self.maybe_auto_backup_keystore();

                if let (Some(path), Some(mode)) = (vault_path, delete_file_mode) {
                    if path.exists() {
                        match pipeline::delete_original_path(&path, mode) {
                            Ok(()) => {
                                self.emitter.log(
                                    LogLevel::Success,
                                    format!(
                                        "볼트 파일({}) 삭제 완료: {}",
                                        mode.label(),
                                        path.display()
                                    ),
                                );
                            }
                            Err(e) => {
                                self.emitter.error(format!(
                                    "볼트 파일 삭제 실패 '{}': {e}",
                                    path.display()
                                ));
                            }
                        }
                    }
                }
            }
            Err(e) => {
                self.emitter
                    .error(format!("Failed to delete vault record {vault_id}: {e}"));
            }
        }
    }

    fn handle_export_keystore_backup(&mut self, dest_path: PathBuf) {
        let Some(ks) = self.keystore.as_ref() else {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        };

        match ks.export_backup(&dest_path) {
            Ok(()) => {
                self.emitter.log(
                    LogLevel::Success,
                    format!("Exported keystore backup to {}", dest_path.display()),
                );
            }
            Err(e) => {
                self.emitter
                    .error(format!("Failed to export keystore backup: {e}"));
            }
        }
    }

    fn handle_import_keystore_backup(&mut self, src_path: PathBuf, dest_path: PathBuf) {
        match Keystore::import_backup(&src_path, &dest_path) {
            Ok(()) => {
                self.emitter.log(
                    LogLevel::Success,
                    format!(
                        "Imported keystore backup from {} to {}",
                        src_path.display(),
                        dest_path.display()
                    ),
                );
                self.emitter.emit(WorkerEvent::KeystoreImported);
            }
            Err(e) => {
                self.emitter
                    .error(format!("Failed to import keystore backup: {e}"));
            }
        }
    }

    fn handle_encrypt_paths(
        &mut self,
        paths: Vec<PathBuf>,
        output_dir: PathBuf,
        mut options: EncryptOptions,
    ) {
        if self.keystore.is_none() {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        }

        if paths.is_empty() {
            return;
        }

        self.reset_cancellation();
        options.cancel = Some(Arc::clone(&self.cancel_flag));

        let total_paths = paths.len();
        let progress_cb = self.emitter.progress_callback();
        let mut prompt_delete_paths: Vec<PathBuf> = Vec::new();

        for (idx, path) in paths.into_iter().enumerate() {
            self.pending_deletions.remove(&path);
            let label = format!(
                "Encrypting ({}/{}): {}",
                idx + 1,
                total_paths,
                display_name(&path)
            );
            self.emitter.busy(true, label);

            let result = {
                let Some(ks) = self.keystore.as_mut() else {
                    self.emitter.busy(false, "");
                    self.emitter.error(FfenError::KeystoreLocked.to_string());
                    return;
                };
                pipeline::encrypt_path(&path, &output_dir, ks, &options, Some(progress_cb.clone()))
            };

            match result {
                Ok(enc_res) => {
                    let deletion_snapshot: Result<_> = Ok(enc_res.deletion_snapshot.clone());
                    let should_prompt =
                        !enc_res.original_deleted && enc_res.original_delete_warning.is_none();
                    self.emitter.log(
                        LogLevel::Success,
                        format!(
                            "Encrypted '{}' -> {} ({}-layer, {} file(s))",
                            display_name(&path),
                            enc_res.vault_path.display(),
                            enc_res.layer_count,
                            enc_res.file_count
                        ),
                    );
                    if let Some(warning) = &enc_res.original_delete_warning {
                        self.emitter.log(LogLevel::Warning, warning.clone());
                    }
                    let vault_path_for_delete = enc_res.vault_path.clone();
                    self.emitter.emit(WorkerEvent::EncryptCompleted(enc_res));
                    if should_prompt {
                        match deletion_snapshot.and_then(|snapshot| {
                            snapshot.verify(&path, Some(&self.cancel_flag))?;
                            let digest = pipeline::hash_file_with_cancel(
                                &vault_path_for_delete,
                                Some(&self.cancel_flag),
                            )?;
                            Ok((snapshot, digest))
                        }) {
                            Ok((snapshot, digest)) => {
                                self.pending_deletions.insert(
                                    path.clone(),
                                    (snapshot, vault_path_for_delete, digest),
                                );
                                prompt_delete_paths.push(path);
                            }
                            Err(e) => self
                                .emitter
                                .log(LogLevel::Warning, format!("Original retained: {e}")),
                        }
                    }
                    if let Some(ks) = self.keystore.as_ref() {
                        if let Ok(vaults) = ks.list_vaults() {
                            self.emitter.emit(WorkerEvent::VaultList(vaults));
                        }
                    }
                }
                Err(FfenError::Cancelled) => {
                    self.emitter
                        .log(LogLevel::Warning, "작업이 사용자에 의해 취소되었습니다.");
                    break;
                }
                Err(e) => {
                    self.emitter
                        .error(format!("Failed to encrypt '{}': {e}", path.display()));
                }
            }
        }

        self.emitter.busy(false, "");

        if !prompt_delete_paths.is_empty() {
            self.emitter.emit(WorkerEvent::PromptDeleteOriginals {
                paths: prompt_delete_paths,
            });
        }
        self.maybe_auto_backup_keystore();
    }

    fn handle_delete_original_paths(&mut self, paths: Vec<PathBuf>, mode: OriginalDeleteMode) {
        if self.keystore.is_none() {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        }

        if paths.is_empty() {
            return;
        }

        let busy_label = match mode {
            OriginalDeleteMode::Trash => "원본을 휴지통으로 이동 중...",
            OriginalDeleteMode::Permanent => "원본을 완전히 삭제 중...",
            OriginalDeleteMode::SecureWipe => "원본을 보안 삭제(덮어쓰기) 중...",
        };
        self.emitter.busy(true, busy_label);

        for path in paths {
            let Some((snapshot, vault_path, digest)) = self.pending_deletions.remove(&path) else {
                self.emitter.error(format!(
                    "No verified encryption is pending for '{}'",
                    path.display()
                ));
                continue;
            };
            if let Err(e) = snapshot
                .verify(&path, Some(&self.cancel_flag))
                .and_then(|()| {
                    if pipeline::hash_file_with_cancel(&vault_path, Some(&self.cancel_flag))?
                        != digest
                    {
                        return Err(FfenError::IntegrityCheckFailed(
                            "Vault changed after encryption; original retained".into(),
                        ));
                    }
                    Ok(())
                })
            {
                self.emitter
                    .error(format!("Original retained '{}': {e}", path.display()));
                continue;
            }
            match fs::symlink_metadata(&path) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.emitter.log(
                        LogLevel::Warning,
                        format!("원본 항목을 찾을 수 없어 건너뜁니다: {}", path.display()),
                    );
                    continue;
                }
                Err(e) => {
                    self.emitter
                        .error(format!("원본 정보 확인 실패 '{}': {e}", path.display()));
                    continue;
                }
            }

            match pipeline::delete_original_path(&path, mode) {
                Ok(()) => {
                    let msg = match mode {
                        OriginalDeleteMode::Trash => {
                            format!("원본을 휴지통으로 이동했습니다: {}", path.display())
                        }
                        OriginalDeleteMode::Permanent => {
                            format!("원본을 완전히 삭제했습니다: {}", path.display())
                        }
                        OriginalDeleteMode::SecureWipe => {
                            format!("원본을 보안 삭제(덮어쓰기)했습니다: {}", path.display())
                        }
                    };
                    self.emitter.log(LogLevel::Success, msg);
                }
                Err(err) => {
                    self.emitter
                        .error(format!("원본 삭제 실패 '{}': {err}", path.display()));
                }
            }
        }

        self.emitter.busy(false, "");
    }

    fn handle_inspect_vault(&mut self, vault_path: PathBuf) {
        let Some(ks) = self.keystore.as_ref() else {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        };

        self.emitter.busy(
            true,
            format!("볼트 내용 읽는 중: {}", display_name(&vault_path)),
        );
        self.reset_cancellation();
        let res = pipeline::inspect_vault_with_cancel(&vault_path, ks, Some(&self.cancel_flag));
        self.emitter.busy(false, "");

        match res {
            Ok(inspection) => {
                self.emitter.emit(WorkerEvent::VaultInspected {
                    vault_path,
                    inspection,
                });
            }
            Err(e) => {
                self.emitter.error(format!(
                    "볼트 미리보기 실패 '{}': {e}",
                    vault_path.display()
                ));
            }
        }
    }

    fn handle_decrypt_vault_selected(
        &mut self,
        vault_path: PathBuf,
        output_dir: PathBuf,
        selected_rel_paths: Vec<String>,
    ) {
        let Some(ks) = self.keystore.as_ref() else {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        };

        self.reset_cancellation();
        self.emitter.busy(
            true,
            format!(
                "선택 항목 복호화 중 ({}개): {}",
                selected_rel_paths.len(),
                display_name(&vault_path)
            ),
        );

        let progress_cb = self.emitter.progress_callback();
        let result = pipeline::decrypt_vault_selected(
            &vault_path,
            &output_dir,
            ks,
            &selected_rel_paths,
            Some(progress_cb),
            Some(Arc::clone(&self.cancel_flag)),
        );
        self.emitter.busy(false, "");

        match result {
            Ok(dec_res) => {
                self.emitter.log(
                    LogLevel::Success,
                    format!(
                        "선택 복호화 완료 '{}' -> {} ({} file(s))",
                        display_name(&vault_path),
                        dec_res.output_path.display(),
                        dec_res.file_count
                    ),
                );
                self.emitter.emit(WorkerEvent::DecryptCompleted(dec_res));
            }
            Err(FfenError::Cancelled) => {
                self.emitter
                    .log(LogLevel::Warning, "작업이 사용자에 의해 취소되었습니다.");
            }
            Err(e) => {
                self.emitter
                    .error(format!("선택 복호화 실패 '{}': {e}", vault_path.display()));
            }
        }
    }

    fn handle_decrypt_vault(&mut self, vault_path: PathBuf, output_dir: PathBuf) {
        let Some(ks) = self.keystore.as_ref() else {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        };

        self.reset_cancellation();

        self.emitter
            .busy(true, format!("Decrypting: {}", display_name(&vault_path)));

        let progress_cb = self.emitter.progress_callback();

        let result = pipeline::decrypt_vault_with_cancel(
            &vault_path,
            &output_dir,
            ks,
            Some(progress_cb),
            Some(Arc::clone(&self.cancel_flag)),
        );
        self.emitter.busy(false, "");

        match result {
            Ok(dec_res) => {
                self.emitter.log(
                    LogLevel::Success,
                    format!(
                        "Decrypted '{}' -> {} ({} file(s))",
                        display_name(&vault_path),
                        dec_res.output_path.display(),
                        dec_res.file_count
                    ),
                );
                self.emitter.emit(WorkerEvent::DecryptCompleted(dec_res));
            }
            Err(FfenError::Cancelled) => {
                self.emitter
                    .log(LogLevel::Warning, "작업이 사용자에 의해 취소되었습니다.");
            }
            Err(e) => {
                self.emitter
                    .error(format!("Failed to decrypt '{}': {e}", vault_path.display()));
            }
        }
    }

    fn handle_start_watch_folder_with_options(
        &mut self,
        watch_dir: PathBuf,
        output_dir: PathBuf,
        delete_mode: Option<OriginalDeleteMode>,
        recursive: bool,
        encrypt_existing: bool,
    ) {
        if self.keystore.is_none() {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        }

        if !watch_dir.is_dir() {
            self.emitter.error(format!(
                "Watch directory does not exist or is not a directory: {}",
                watch_dir.display()
            ));
            return;
        }

        if let Err(e) = fs::create_dir_all(&output_dir) {
            self.emitter.error(format!(
                "Failed to create watch output directory '{}': {e}",
                output_dir.display()
            ));
            return;
        }

        // Stop any previously active watcher cleanly.
        if self.watcher.is_some() {
            self.stop_watcher(false);
        }

        let (watch_tx, watch_rx) = crossbeam_channel::unbounded::<notify::Result<Event>>();
        let mut watcher = match notify::recommended_watcher(move |res| {
            let _ = watch_tx.send(res);
        }) {
            Ok(w) => w,
            Err(e) => {
                self.emitter
                    .error(format!("Failed to initialize file watcher: {e}"));
                return;
            }
        };

        let watch_mode = if recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };
        if let Err(e) = watcher.watch(&watch_dir, watch_mode) {
            self.emitter.error(format!(
                "Failed to watch directory '{}': {e}",
                watch_dir.display()
            ));
            return;
        }

        let watch_dir_canon = fs::canonicalize(&watch_dir).ok();
        let output_dir_canon = fs::canonicalize(&output_dir).ok();

        let mut active = ActiveWatcher {
            _watcher: watcher,
            watch_dir: watch_dir.clone(),
            watch_dir_canon,
            output_dir: output_dir.clone(),
            output_dir_canon,
            delete_mode,
            pending: HashMap::new(),
            recently_processed: HashMap::new(),
        };

        let mut queued_existing = 0usize;
        if encrypt_existing {
            let due_time = Instant::now()
                .checked_sub(WATCH_DEBOUNCE)
                .unwrap_or_else(Instant::now);

            if recursive {
                for entry in walkdir::WalkDir::new(&watch_dir)
                    .min_depth(1)
                    .into_iter()
                    .flatten()
                {
                    let p = entry.path().to_path_buf();
                    if entry.file_type().is_file() && !should_ignore_watch_path(&p, &active) {
                        let snap = entry
                            .metadata()
                            .ok()
                            .map(|m| capture_watch_file_snapshot(&m));
                        active.pending.insert(
                            p,
                            PendingWatchItem {
                                last_event: due_time,
                                last_snapshot: snap,
                                stable_checks: 0,
                                retries: 0,
                            },
                        );
                        queued_existing += 1;
                    }
                }
            } else if let Ok(rd) = fs::read_dir(&watch_dir) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if !should_ignore_watch_path(&p, &active) {
                        let snap = entry.metadata().ok().and_then(|m| {
                            if m.is_file() {
                                Some(capture_watch_file_snapshot(&m))
                            } else if m.is_dir() {
                                capture_watch_dir_snapshot(&p).map(|(s, _)| s)
                            } else {
                                None
                            }
                        });
                        active.pending.insert(
                            p,
                            PendingWatchItem {
                                last_event: due_time,
                                last_snapshot: snap,
                                stable_checks: 0,
                                retries: 0,
                            },
                        );
                        queued_existing += 1;
                    }
                }
            }
        }

        self.watcher = Some(active);
        self.watch_rx = watch_rx;

        let mode_note = if recursive {
            "하위 폴더 포함"
        } else {
            "최상위 폴더"
        };
        self.emitter.log(
            LogLevel::Info,
            format!(
                "Watch folder started ({mode_note}): '{}' -> '{}'{}",
                watch_dir.display(),
                output_dir.display(),
                if queued_existing > 0 {
                    format!(" (기존 항목 {queued_existing}개 예약)")
                } else {
                    String::new()
                }
            ),
        );
        self.emitter.emit(WorkerEvent::WatchStatus {
            active: true,
            watch_dir: Some(watch_dir),
            output_dir: Some(output_dir),
        });
    }

    fn stop_watcher(&mut self, log_action: bool) {
        let was_active = self.watcher.take().is_some();
        self.watch_rx = never();

        if was_active {
            if log_action {
                self.emitter.log(LogLevel::Info, "Watch folder stopped");
            }
            self.emitter.emit(WorkerEvent::WatchStatus {
                active: false,
                watch_dir: None,
                output_dir: None,
            });
        }
    }

    fn handle_watch_event(&mut self, event_res: notify::Result<Event>) {
        let event = match event_res {
            Ok(ev) => ev,
            Err(e) => {
                self.emitter
                    .log(LogLevel::Warning, format!("File watcher error: {e}"));
                return;
            }
        };

        if !is_relevant_watch_event(&event.kind) {
            return;
        }

        let Some(active) = self.watcher.as_mut() else {
            return;
        };

        let now = Instant::now();
        if !active.recently_processed.is_empty() {
            active
                .recently_processed
                .retain(|_, fp| now.duration_since(fp.processed_at) < WATCH_RECENT_COOLDOWN);
        }
        for raw_path in event.paths {
            let already_pending = active.pending.contains_key(&raw_path);
            if !already_pending && should_ignore_watch_path(&raw_path, active) {
                continue;
            }

            let Ok(meta) = fs::metadata(&raw_path) else {
                continue;
            };

            if is_recently_processed(&raw_path, &meta, active, now) {
                continue;
            }

            let snapshot = if meta.is_file() {
                Some(capture_watch_file_snapshot(&meta))
            } else {
                None
            };

            active
                .pending
                .entry(raw_path)
                .and_modify(|item| {
                    item.last_event = now;
                    item.last_snapshot = snapshot.clone();
                    item.stable_checks = 0;
                    item.retries = 0;
                })
                .or_insert(PendingWatchItem {
                    last_event: now,
                    last_snapshot: snapshot,
                    stable_checks: 0,
                    retries: 0,
                });
        }
    }

    fn process_ready_watch_items(&mut self) {
        if self.lock_requested.load(Ordering::SeqCst) {
            return;
        }
        self.reset_cancellation();
        let now = Instant::now();
        let mut ready_items: Vec<(PathBuf, FileFingerprint)> = Vec::new();
        let mut drop_paths: Vec<PathBuf> = Vec::new();
        let mut timeout_warnings: Vec<PathBuf> = Vec::new();
        let mut defer_updates: Vec<(PathBuf, Option<WatchStabilitySnapshot>, u8, bool)> =
            Vec::new();

        if let Some(active) = self.watcher.as_mut() {
            // Prune expired cooldown entries.
            active
                .recently_processed
                .retain(|_, fp| now.duration_since(fp.processed_at) < WATCH_RECENT_COOLDOWN);

            for (path, item) in &active.pending {
                if now.duration_since(item.last_event) < WATCH_DEBOUNCE {
                    continue;
                }

                if has_ignored_extension(path) {
                    drop_paths.push(path.clone());
                    continue;
                }

                let meta = match fs::metadata(path) {
                    Ok(m) => m,
                    Err(_) => {
                        // File disappeared (temporary file or renamed away).
                        drop_paths.push(path.clone());
                        continue;
                    }
                };

                if meta.is_file() {
                    let current_snapshot = capture_watch_file_snapshot(&meta);
                    let unlocked = is_file_unlocked_for_read(path);
                    let unchanged = item.last_snapshot.as_ref() == Some(&current_snapshot);

                    if unlocked && unchanged {
                        let next_stable = item.stable_checks.saturating_add(1);
                        if next_stable >= WATCH_REQUIRED_STABLE_CHECKS {
                            ready_items.push((
                                path.clone(),
                                FileFingerprint {
                                    size: meta.len(),
                                    modified: meta.modified().ok(),
                                    processed_at: now,
                                },
                            ));
                        } else {
                            defer_updates.push((
                                path.clone(),
                                Some(current_snapshot),
                                next_stable,
                                false,
                            ));
                        }
                    } else if item.retries >= WATCH_MAX_STABILITY_RETRIES {
                        drop_paths.push(path.clone());
                        timeout_warnings.push(path.clone());
                    } else {
                        defer_updates.push((path.clone(), Some(current_snapshot), 0, true));
                    }
                } else if meta.is_dir() {
                    match capture_watch_dir_snapshot(path) {
                        Some((current_snapshot, true))
                            if item.last_snapshot.as_ref() == Some(&current_snapshot) =>
                        {
                            let next_stable = item.stable_checks.saturating_add(1);
                            if next_stable >= WATCH_REQUIRED_STABLE_CHECKS {
                                ready_items.push((
                                    path.clone(),
                                    FileFingerprint {
                                        size: 0,
                                        modified: meta.modified().ok(),
                                        processed_at: now,
                                    },
                                ));
                            } else {
                                defer_updates.push((
                                    path.clone(),
                                    Some(current_snapshot),
                                    next_stable,
                                    false,
                                ));
                            }
                        }
                        Some((current_snapshot, _)) => {
                            if item.retries >= WATCH_MAX_STABILITY_RETRIES {
                                drop_paths.push(path.clone());
                                timeout_warnings.push(path.clone());
                            } else {
                                defer_updates.push((path.clone(), Some(current_snapshot), 0, true));
                            }
                        }
                        None => {
                            if item.retries >= WATCH_MAX_STABILITY_RETRIES {
                                drop_paths.push(path.clone());
                                timeout_warnings.push(path.clone());
                            } else {
                                defer_updates.push((path.clone(), None, 0, true));
                            }
                        }
                    }
                } else {
                    drop_paths.push(path.clone());
                }
            }

            for p in drop_paths {
                active.pending.remove(&p);
            }
            for (p, new_snapshot, next_stable, inc_retry) in defer_updates {
                if let Some(item) = active.pending.get_mut(&p) {
                    item.last_event = now;
                    item.last_snapshot = new_snapshot;
                    item.stable_checks = next_stable;
                    if inc_retry {
                        item.retries = item.retries.saturating_add(1);
                    }
                }
            }
            for (p, _) in &ready_items {
                active.pending.remove(p);
            }
        }

        for timed_out in timeout_warnings {
            self.emitter.log(
                LogLevel::Warning,
                format!(
                    "감시 폴더 항목 '{}'이(가) 계속 변경되거나 잠겨 있어 자동 암호화를 보류했습니다.",
                    display_name(&timed_out)
                ),
            );
        }

        if ready_items.is_empty() {
            return;
        }

        ready_items.sort_unstable_by(|a, b| a.0.cmp(&b.0));

        for (path, mut pre_fingerprint) in ready_items {
            if self.lock_requested.load(Ordering::SeqCst) || self.cancel_flag.load(Ordering::SeqCst)
            {
                break;
            }
            let (output_dir, delete_mode) = match self.watcher.as_ref() {
                Some(active) => (active.output_dir.clone(), active.delete_mode),
                None => return,
            };

            if self.keystore.is_none() {
                self.stop_watcher(false);
                return;
            }

            self.emitter.log(
                LogLevel::Info,
                format!(
                    "Watch folder detected '{}'; encrypting...",
                    display_name(&path)
                ),
            );
            self.emitter
                .busy(true, format!("Auto-encrypting: {}", display_name(&path)));

            let progress_cb = self.emitter.progress_callback();

            let options = EncryptOptions {
                delete_original: false,
                delete_mode,
                cancel: Some(Arc::clone(&self.cancel_flag)),
            };
            let result = {
                let Some(ks) = self.keystore.as_mut() else {
                    self.emitter.busy(false, "");
                    return;
                };
                pipeline::encrypt_path(&path, &output_dir, ks, &options, Some(progress_cb))
            };

            self.emitter.busy(false, "");

            if let Some(active) = self.watcher.as_mut() {
                pre_fingerprint.processed_at = Instant::now();
                active
                    .recently_processed
                    .insert(path.clone(), pre_fingerprint);
            }

            match result {
                Ok(enc_res) => {
                    let msg = format!(
                        "Auto-encrypted '{}' -> {} ({}-layer, {} file(s))",
                        display_name(&path),
                        enc_res.vault_path.display(),
                        enc_res.layer_count,
                        enc_res.file_count
                    );
                    self.emitter.log(LogLevel::Success, msg.clone());
                    let delete_warning = enc_res.original_delete_warning.clone();
                    if let Some(warning) = &delete_warning {
                        self.emitter.log(LogLevel::Warning, warning.clone());
                    }
                    self.emitter.emit(WorkerEvent::EncryptCompleted(enc_res));

                    if let Some(ks) = self.keystore.as_ref() {
                        if let Ok(vaults) = ks.list_vaults() {
                            self.emitter.emit(WorkerEvent::VaultList(vaults));
                        }
                    }
                    self.maybe_auto_backup_keystore();

                    if let Some(warning) = delete_warning {
                        send_os_notification("ffen — Original Kept (Changed)", &warning);
                    } else {
                        send_os_notification("ffen — Auto-Encryption Complete", &msg);
                    }
                }
                Err(e) => {
                    self.emitter.error(format!(
                        "Watch folder failed to encrypt '{}': {e}",
                        path.display()
                    ));
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Watch-folder filtering & OS notification helpers
// ---------------------------------------------------------------------------

fn is_relevant_watch_event(kind: &EventKind) -> bool {
    matches!(
        kind,
        EventKind::Create(_)
            | EventKind::Modify(
                ModifyKind::Data(_)
                    | ModifyKind::Name(RenameMode::To | RenameMode::Both | RenameMode::Any)
                    | ModifyKind::Any
            )
    )
}

fn should_ignore_watch_path(path: &Path, active: &ActiveWatcher) -> bool {
    if has_ignored_extension(path) {
        return true;
    }

    if path == active.watch_dir {
        return true;
    }

    if path == active.output_dir || path.starts_with(&active.output_dir) {
        return true;
    }

    if let Ok(canon) = fs::canonicalize(path) {
        if let Some(watch_canon) = &active.watch_dir_canon {
            if &canon == watch_canon {
                return true;
            }
        }
        if let Some(out_canon) = &active.output_dir_canon {
            if &canon == out_canon || canon.starts_with(out_canon) {
                return true;
            }
        }
    }

    false
}

fn has_ignored_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    IGNORED_EXTENSIONS
        .iter()
        .any(|ignored| ext.eq_ignore_ascii_case(ignored))
}

fn has_in_progress_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    IN_PROGRESS_EXTENSIONS
        .iter()
        .any(|ignored| ext.eq_ignore_ascii_case(ignored))
}

fn is_file_unlocked_for_read(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(path)
            .is_ok()
    }
    #[cfg(not(windows))]
    {
        File::open(path).is_ok()
    }
}

fn capture_watch_file_snapshot(meta: &fs::Metadata) -> WatchStabilitySnapshot {
    WatchStabilitySnapshot::File {
        size: meta.len(),
        modified: meta.modified().ok(),
    }
}

/// Captures a deterministic recursive snapshot of a watched directory without following symlinks.
/// Returns `Some((snapshot, all_files_ready))`, where `all_files_ready` is `false` if any file
/// inside is still locked by another process or has an in-progress temporary extension.
fn capture_watch_dir_snapshot(dir: &Path) -> Option<(WatchStabilitySnapshot, bool)> {
    let mut hasher = Sha256::new();
    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut all_ready = true;

    for entry in walkdir::WalkDir::new(dir).sort_by_file_name() {
        let entry = entry.ok()?;
        let entry_path = entry.path();
        let rel = entry_path.strip_prefix(dir).ok()?;
        if rel.as_os_str().is_empty() {
            continue;
        }

        entry_count += 1;
        let rel_bytes = rel.to_string_lossy();
        hasher.update((rel_bytes.len() as u64).to_le_bytes());
        hasher.update(rel_bytes.as_bytes());

        let ft = entry.file_type();
        if ft.is_file() {
            let meta = entry.metadata().ok()?;
            let size = meta.len();
            total_bytes = total_bytes.saturating_add(size);
            let mtime_nanos = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            hasher.update([1u8]);
            hasher.update(size.to_le_bytes());
            hasher.update(mtime_nanos.to_le_bytes());

            if has_in_progress_extension(entry_path) || !is_file_unlocked_for_read(entry_path) {
                all_ready = false;
            }
        } else if ft.is_dir() {
            hasher.update([2u8]);
        } else {
            hasher.update([3u8]);
        }
    }

    let digest: [u8; 32] = hasher.finalize().into();
    Some((
        WatchStabilitySnapshot::Dir {
            entry_count,
            total_bytes,
            digest,
        },
        all_ready,
    ))
}

fn is_recently_processed(
    path: &Path,
    meta: &fs::Metadata,
    active: &ActiveWatcher,
    now: Instant,
) -> bool {
    let Some(fp) = active.recently_processed.get(path) else {
        return false;
    };

    if now.duration_since(fp.processed_at) >= WATCH_RECENT_COOLDOWN {
        return false;
    }

    let size = if meta.is_file() { meta.len() } else { 0 };
    let modified = meta.modified().ok();
    size == fp.size && modified == fp.modified
}

fn display_name(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| path.display().to_string())
}

#[cfg(not(test))]
fn send_os_notification(summary: &str, body: &str) {
    let _ = notify_rust::Notification::new()
        .summary(summary)
        .body(body)
        .show();
}

#[cfg(test)]
fn send_os_notification(_summary: &str, _body: &str) {}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_lock_discards_queued_work_without_resetting_cancellation() {
        let tmp = TempDirGuard::new("lock_priority");
        let (tx, _rx) = crossbeam_channel::unbounded();
        let cancel = Arc::new(AtomicBool::new(true));
        let urgent_lock = Arc::new(AtomicBool::new(true));
        let mut state = WorkerState::new(tx, None, Arc::clone(&cancel), Arc::clone(&urgent_lock));
        let (ks, _) = Keystore::initialize_with_params(
            &tmp.path().join("keystore.ffen.db"),
            "pass",
            crate::keystore::KdfParams::fast_for_test(),
        )
        .unwrap();
        state.keystore = Some(ks);
        let source = tmp.path().join("plain.txt");
        fs::write(&source, b"keep me").unwrap();
        let out = tmp.path().join("vaults");
        assert!(!state.handle_command(WorkerCommand::EncryptPaths {
            paths: vec![source.clone()],
            output_dir: out.clone(),
            options: EncryptOptions::default()
        }));
        assert!(state.keystore.is_none());
        assert!(cancel.load(Ordering::SeqCst));
        assert!(source.exists());
        assert!(!out.exists());
        state.handle_command(WorkerCommand::LockKeystore);
        assert!(!urgent_lock.load(Ordering::SeqCst));
    }

    #[test]
    fn delayed_delete_refuses_modified_sources_changed_vault_and_unverified_paths() {
        let tmp = TempDirGuard::new("delayed_delete_guard");
        let (tx, _rx) = crossbeam_channel::unbounded();
        let mut state = WorkerState::new(
            tx,
            None,
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let (ks, _) = Keystore::initialize_with_params(
            &tmp.path().join("keystore.ffen.db"),
            "pass",
            crate::keystore::KdfParams::fast_for_test(),
        )
        .unwrap();
        state.keystore = Some(ks);
        let changed = tmp.path().join("changed.txt");
        let vault_changed = tmp.path().join("vault_changed.txt");
        let folder = tmp.path().join("folder");
        let unrelated = tmp.path().join("unrelated.txt");
        fs::write(&changed, b"before").unwrap();
        fs::write(&vault_changed, b"keep me").unwrap();
        fs::write(&unrelated, b"not encrypted").unwrap();
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("old.txt"), b"old").unwrap();
        let modified = fs::metadata(&changed).unwrap().modified().unwrap();
        state.handle_encrypt_paths(
            vec![changed.clone(), vault_changed.clone(), folder.clone()],
            tmp.path().join("vaults"),
            EncryptOptions::default(),
        );
        assert_eq!(state.pending_deletions.len(), 3);
        // Same length and timestamp: content hashing must still catch this change.
        fs::write(&changed, b"after!").unwrap();
        OpenOptions::new()
            .write(true)
            .open(&changed)
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(modified))
            .unwrap();
        fs::write(folder.join("new.txt"), b"not yet encrypted").unwrap();
        let vault_path = state
            .pending_deletions
            .get(&vault_changed)
            .unwrap()
            .1
            .clone();
        use std::io::Write;
        OpenOptions::new()
            .append(true)
            .open(vault_path)
            .unwrap()
            .write_all(b"tampered")
            .unwrap();
        state.handle_delete_original_paths(
            vec![
                changed.clone(),
                vault_changed.clone(),
                folder.clone(),
                unrelated.clone(),
            ],
            OriginalDeleteMode::Permanent,
        );
        assert_eq!(fs::read(changed).unwrap(), b"after!");
        assert!(vault_changed.exists());
        assert!(folder.join("old.txt").exists());
        assert!(folder.join("new.txt").exists());
        assert!(unrelated.exists());
    }
    use std::sync::atomic::AtomicUsize;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("ffen_worker_{prefix}_{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn wait_for_event<F>(handle: &WorkerHandle, timeout: Duration, mut predicate: F) -> WorkerEvent
    where
        F: FnMut(&WorkerEvent) -> bool,
    {
        let deadline = Instant::now() + timeout;
        let mut seen = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                panic!("Timed out waiting for worker event. Seen events: {seen:?}");
            }
            match handle.receiver().recv_timeout(remaining) {
                Ok(ev) => {
                    if predicate(&ev) {
                        return ev;
                    }
                    seen.push(ev);
                }
                Err(e) => {
                    panic!("Channel error ({e}) while waiting for worker event. Seen: {seen:?}");
                }
            }
        }
    }

    #[test]
    fn worker_full_lifecycle_encrypt_lock_unlock_decrypt() {
        let tmp = TempDirGuard::new("lifecycle");
        let db_path = tmp.path().join("keystore.ffen.db");
        let src_file = tmp.path().join("secret_note.txt");
        let vaults_dir = tmp.path().join("vaults");
        let restore_dir = tmp.path().join("restored");

        let original_bytes = b"Top-secret payload for ffen worker lifecycle test!\nLine 2.";
        fs::write(&src_file, original_bytes).expect("write source file");

        let wakeup_count = Arc::new(AtomicUsize::new(0));
        let wakeup_clone = Arc::clone(&wakeup_count);
        let worker = WorkerHandle::spawn(Some(Arc::new(move || {
            wakeup_clone.fetch_add(1, Ordering::Relaxed);
        })));

        // 1. Initialize keystore
        worker
            .send(WorkerCommand::InitializeKeystore {
                path: db_path.clone(),
                master_password: "master-password-123".to_string(),
            })
            .expect("send InitializeKeystore");

        let init_ev = wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::KeystoreInitialized { .. })
        });
        match init_ev {
            WorkerEvent::KeystoreInitialized {
                recovery_key,
                vaults,
            } => {
                assert!(!recovery_key.is_empty());
                assert!(vaults.is_empty());
            }
            other => panic!("Unexpected event: {other:?}"),
        }

        // 2. Encrypt single file
        worker
            .send(WorkerCommand::EncryptPaths {
                paths: vec![src_file.clone()],
                output_dir: vaults_dir.clone(),
                options: EncryptOptions {
                    delete_original: false,
                    delete_mode: None,
                    cancel: None,
                },
            })
            .expect("send EncryptPaths");

        let enc_ev = wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::EncryptCompleted(_))
        });
        let vault_path = match enc_ev {
            WorkerEvent::EncryptCompleted(res) => {
                assert_eq!(res.layer_count, 2);
                assert_eq!(res.file_count, 1);
                assert_eq!(res.total_plaintext_bytes, original_bytes.len() as u64);
                assert!(res.vault_path.is_file());
                res.vault_path
            }
            other => panic!("Unexpected event: {other:?}"),
        };

        // 3. Lock keystore
        worker
            .send(WorkerCommand::LockKeystore)
            .expect("send LockKeystore");
        wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(e, WorkerEvent::Locked)
        });

        // 4. Unlock keystore
        worker
            .send(WorkerCommand::UnlockKeystore {
                path: db_path.clone(),
                master_password: "master-password-123".to_string(),
            })
            .expect("send UnlockKeystore");

        let unlock_ev = wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::Unlocked { .. })
        });
        match unlock_ev {
            WorkerEvent::Unlocked { vaults } => {
                assert_eq!(vaults.len(), 1);
                assert_eq!(vaults[0].original_name, "secret_note.txt");
            }
            other => panic!("Unexpected event: {other:?}"),
        }

        // 5. Decrypt vault and verify restored bytes
        worker
            .send(WorkerCommand::DecryptVault {
                vault_path,
                output_dir: restore_dir.clone(),
            })
            .expect("send DecryptVault");

        let dec_ev = wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::DecryptCompleted(_))
        });
        match dec_ev {
            WorkerEvent::DecryptCompleted(res) => {
                assert_eq!(res.layer_count, 2);
                assert_eq!(res.file_count, 1);
                let restored = fs::read(&res.output_path).expect("read restored file");
                assert_eq!(restored.as_slice(), original_bytes);
            }
            other => panic!("Unexpected event: {other:?}"),
        }

        // Verify on_event callback was invoked
        assert!(wakeup_count.load(Ordering::Relaxed) > 0);

        // 6. Clean shutdown
        worker.shutdown();
    }

    #[test]
    fn watch_folder_auto_encrypts_dropped_file() {
        let tmp = TempDirGuard::new("watch");
        let db_path = tmp.path().join("keystore.ffen.db");
        let watch_dir = tmp.path().join("inbox");
        let output_dir = tmp.path().join("vaults");
        fs::create_dir_all(&watch_dir).expect("create watch_dir");
        fs::create_dir_all(&output_dir).expect("create output_dir");

        let worker = WorkerHandle::spawn(None);

        // Initialize keystore
        worker
            .send(WorkerCommand::InitializeKeystore {
                path: db_path,
                master_password: "watch-password-456".to_string(),
            })
            .expect("send InitializeKeystore");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::KeystoreInitialized { .. })
        });

        // Start watch folder
        worker
            .send(WorkerCommand::StartWatchFolder {
                watch_dir: watch_dir.clone(),
                output_dir: output_dir.clone(),
                delete_original: false,
            })
            .expect("send StartWatchFolder");

        let status_ev = wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(e, WorkerEvent::WatchStatus { active: true, .. })
        });
        match status_ev {
            WorkerEvent::WatchStatus {
                active,
                watch_dir: wd,
                output_dir: od,
            } => {
                assert!(active);
                assert_eq!(wd.as_deref(), Some(watch_dir.as_path()));
                assert_eq!(od.as_deref(), Some(output_dir.as_path()));
            }
            other => panic!("Unexpected event: {other:?}"),
        }

        // Drop an ignored temp file first to confirm it is skipped, plus a real file to auto-encrypt.
        let ignored_file = watch_dir.join("downloading.crdownload");
        fs::write(&ignored_file, b"partial download").expect("write ignored file");

        let dropped_file = watch_dir.join("auto_report.txt");
        let payload = b"Automatically encrypted via ffen watch folder!";
        fs::write(&dropped_file, payload).expect("write dropped file");

        // Wait for EncryptCompleted event
        let enc_ev = wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::EncryptCompleted(_))
        });

        match enc_ev {
            WorkerEvent::EncryptCompleted(res) => {
                assert_eq!(res.layer_count, 2);
                assert_eq!(res.file_count, 1);
                assert_eq!(res.total_plaintext_bytes, payload.len() as u64);
                assert!(res.vault_path.is_file());
                assert_eq!(res.vault_path.parent(), Some(output_dir.as_path()));
                assert_eq!(
                    res.vault_path.extension().and_then(|e| e.to_str()),
                    Some("ffen")
                );
            }
            other => panic!("Unexpected event: {other:?}"),
        }

        // Stop watch folder
        worker
            .send(WorkerCommand::StopWatchFolder)
            .expect("send StopWatchFolder");
        wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(e, WorkerEvent::WatchStatus { active: false, .. })
        });

        // Clean shutdown
        worker.shutdown();
    }

    #[test]
    fn change_master_password_via_worker() {
        let tmp = TempDirGuard::new("change_pw");
        let db_path = tmp.path().join("keystore.ffen.db");
        let worker = WorkerHandle::spawn(None);

        worker
            .send(WorkerCommand::InitializeKeystore {
                path: db_path.clone(),
                master_password: "old-password-111".to_string(),
            })
            .expect("send InitializeKeystore");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::KeystoreInitialized { .. })
        });

        // Wrong current password should emit Error
        worker
            .send(WorkerCommand::ChangeMasterPassword {
                current_password: "wrong-password".to_string(),
                new_password: "new-password-222".to_string(),
            })
            .expect("send ChangeMasterPassword (wrong)");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::Error(_))
        });

        // Valid change should emit PasswordChanged
        worker
            .send(WorkerCommand::ChangeMasterPassword {
                current_password: "old-password-111".to_string(),
                new_password: "new-password-222".to_string(),
            })
            .expect("send ChangeMasterPassword");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::PasswordChanged)
        });

        // Lock and verify old password fails, new password succeeds
        worker
            .send(WorkerCommand::LockKeystore)
            .expect("send LockKeystore");
        wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(e, WorkerEvent::Locked)
        });

        worker
            .send(WorkerCommand::UnlockKeystore {
                path: db_path.clone(),
                master_password: "old-password-111".to_string(),
            })
            .expect("send UnlockKeystore (old)");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::Error(_))
        });

        worker
            .send(WorkerCommand::UnlockKeystore {
                path: db_path,
                master_password: "new-password-222".to_string(),
            })
            .expect("send UnlockKeystore (new)");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::Unlocked { .. })
        });

        worker.shutdown();
    }

    #[test]
    fn relink_vault_and_delete_vault_record_via_worker() {
        let tmp = TempDirGuard::new("relink_delete");
        let db_path = tmp.path().join("keystore.ffen.db");
        let src_file = tmp.path().join("doc.txt");
        let vaults_dir = tmp.path().join("vaults");
        let moved_dir = tmp.path().join("moved_vaults");
        fs::create_dir_all(&moved_dir).expect("create moved_dir");
        fs::write(&src_file, b"relink and delete payload").expect("write source file");

        let worker = WorkerHandle::spawn(None);

        worker
            .send(WorkerCommand::InitializeKeystore {
                path: db_path,
                master_password: "relink-password-333".to_string(),
            })
            .expect("send InitializeKeystore");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::KeystoreInitialized { .. })
        });

        worker
            .send(WorkerCommand::EncryptPaths {
                paths: vec![src_file],
                output_dir: vaults_dir,
                options: EncryptOptions {
                    delete_original: false,
                    delete_mode: None,
                    cancel: None,
                },
            })
            .expect("send EncryptPaths");

        let enc_res = match wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::EncryptCompleted(_))
        }) {
            WorkerEvent::EncryptCompleted(res) => res,
            other => panic!("Unexpected event: {other:?}"),
        };

        let vault_id = enc_res.vault_id;
        let moved_path = moved_dir.join(enc_res.vault_path.file_name().expect("vault file name"));
        fs::rename(&enc_res.vault_path, &moved_path).expect("move vault file");

        // Mismatched UUID should emit Error
        worker
            .send(WorkerCommand::RelinkVault {
                vault_id: Uuid::new_v4(),
                new_path: moved_path.clone(),
            })
            .expect("send RelinkVault (wrong id)");
        wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(e, WorkerEvent::Error(_))
        });

        // Non-existent path should emit Error
        worker
            .send(WorkerCommand::RelinkVault {
                vault_id,
                new_path: moved_dir.join("does_not_exist.ffen"),
            })
            .expect("send RelinkVault (missing file)");
        wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(e, WorkerEvent::Error(_))
        });

        // Valid relink should emit refreshed VaultList with updated vault_path
        worker
            .send(WorkerCommand::RelinkVault {
                vault_id,
                new_path: moved_path.clone(),
            })
            .expect("send RelinkVault");

        let expected_path = moved_path.to_string_lossy().into_owned();
        let vaults = match wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(
                e,
                WorkerEvent::VaultList(list)
                    if list
                        .iter()
                        .any(|v| v.id == vault_id && v.vault_path.as_deref() == Some(expected_path.as_str()))
            )
        }) {
            WorkerEvent::VaultList(list) => list,
            other => panic!("Unexpected event: {other:?}"),
        };
        assert_eq!(vaults.len(), 1);
        assert_eq!(
            vaults[0].vault_path.as_deref(),
            Some(expected_path.as_str())
        );

        // Delete vault record should emit refreshed empty VaultList
        worker
            .send(WorkerCommand::DeleteVaultRecord { vault_id })
            .expect("send DeleteVaultRecord");
        let after_delete = match wait_for_event(
            &worker,
            Duration::from_secs(5),
            |e| matches!(e, WorkerEvent::VaultList(list) if list.is_empty()),
        ) {
            WorkerEvent::VaultList(list) => list,
            other => panic!("Unexpected event: {other:?}"),
        };
        assert!(after_delete.is_empty());

        // Deleting a non-existent record should emit Error
        worker
            .send(WorkerCommand::DeleteVaultRecord { vault_id })
            .expect("send DeleteVaultRecord (missing)");
        wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(e, WorkerEvent::Error(_))
        });

        worker.shutdown();
    }

    #[test]
    fn export_and_import_keystore_backup_via_worker() {
        let tmp = TempDirGuard::new("backup");
        let db_path = tmp.path().join("keystore.ffen.db");
        let backup_path = tmp.path().join("keystore_backup.ffen.db");
        let imported_path = tmp
            .path()
            .join("restored")
            .join("keystore_imported.ffen.db");
        let src_file = tmp.path().join("note.txt");
        let vaults_dir = tmp.path().join("vaults");
        fs::write(&src_file, b"backup test payload").expect("write source file");

        let worker = WorkerHandle::spawn(None);

        worker
            .send(WorkerCommand::InitializeKeystore {
                path: db_path,
                master_password: "backup-password-444".to_string(),
            })
            .expect("send InitializeKeystore");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::KeystoreInitialized { .. })
        });

        worker
            .send(WorkerCommand::EncryptPaths {
                paths: vec![src_file],
                output_dir: vaults_dir,
                options: EncryptOptions {
                    delete_original: false,
                    delete_mode: None,
                    cancel: None,
                },
            })
            .expect("send EncryptPaths");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::EncryptCompleted(_))
        });

        // Export backup while unlocked
        worker
            .send(WorkerCommand::ExportKeystoreBackup {
                dest_path: backup_path.clone(),
            })
            .expect("send ExportKeystoreBackup");
        wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(
                e,
                WorkerEvent::Log {
                    level: LogLevel::Success,
                    message,
                } if message.contains("Exported keystore backup")
            )
        });
        assert!(backup_path.is_file());

        // Lock keystore, then import backup while locked
        worker
            .send(WorkerCommand::LockKeystore)
            .expect("send LockKeystore");
        wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(e, WorkerEvent::Locked)
        });

        worker
            .send(WorkerCommand::ImportKeystoreBackup {
                src_path: backup_path,
                dest_path: imported_path.clone(),
            })
            .expect("send ImportKeystoreBackup");
        wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(e, WorkerEvent::KeystoreImported)
        });
        assert!(imported_path.is_file());

        // Unlock imported keystore and verify vault record survived
        worker
            .send(WorkerCommand::UnlockKeystore {
                path: imported_path,
                master_password: "backup-password-444".to_string(),
            })
            .expect("send UnlockKeystore (imported)");
        match wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::Unlocked { .. })
        }) {
            WorkerEvent::Unlocked { vaults } => {
                assert_eq!(vaults.len(), 1);
                assert_eq!(vaults[0].original_name, "note.txt");
            }
            other => panic!("Unexpected event: {other:?}"),
        }

        worker.shutdown();
    }

    #[test]
    fn request_cancel_stops_encrypt_without_error_event() {
        let tmp = TempDirGuard::new("cancel");
        let db_path = tmp.path().join("keystore.ffen.db");
        let vaults_dir = tmp.path().join("vaults");

        // Create several moderately sized files so cancellation triggers mid-batch/mid-pipeline.
        let mut paths = Vec::new();
        let payload = vec![0xABu8; 256 * 1024];
        for i in 0..16 {
            let p = tmp.path().join(format!("batch_{i:02}.bin"));
            fs::write(&p, &payload).expect("write batch file");
            paths.push(p);
        }

        let worker = WorkerHandle::spawn(None);

        worker
            .send(WorkerCommand::InitializeKeystore {
                path: db_path,
                master_password: "cancel-password-555".to_string(),
            })
            .expect("send InitializeKeystore");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::KeystoreInitialized { .. })
        });

        worker
            .send(WorkerCommand::EncryptPaths {
                paths,
                output_dir: vaults_dir,
                options: EncryptOptions {
                    delete_original: false,
                    delete_mode: None,
                    cancel: None,
                },
            })
            .expect("send EncryptPaths");

        // Trigger cancellation as soon as encryption starts reporting progress.
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut cancelled_sent = false;
        let mut saw_cancel_warning = false;
        let mut completed_count = 0usize;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                panic!("Timed out waiting for cancelled encryption to finish");
            }
            match worker.receiver().recv_timeout(remaining) {
                Ok(ev) => match ev {
                    WorkerEvent::Progress(_) | WorkerEvent::Busy { active: true, .. }
                        if !cancelled_sent =>
                    {
                        worker.request_cancel();
                        cancelled_sent = true;
                    }
                    WorkerEvent::EncryptCompleted(_) => {
                        completed_count += 1;
                    }
                    WorkerEvent::Log {
                        level: LogLevel::Warning,
                        message,
                    } if message == "작업이 사용자에 의해 취소되었습니다." => {
                        saw_cancel_warning = true;
                    }
                    WorkerEvent::Error(err) => {
                        panic!("Unexpected WorkerEvent::Error during cancellation: {err}");
                    }
                    WorkerEvent::Busy { active: false, .. } if cancelled_sent => {
                        break;
                    }
                    _ => {}
                },
                Err(e) => panic!("Channel error while waiting for cancellation: {e}"),
            }
        }

        assert!(cancelled_sent, "request_cancel should have been called");
        assert!(
            saw_cancel_warning,
            "Expected Korean cancellation warning log"
        );
        assert!(
            completed_count < 16,
            "Batch should have stopped early after cancel (completed {completed_count}/16)"
        );

        worker.shutdown();
    }

    #[test]
    fn progress_callback_throttles_bursts_and_keeps_first_and_final() {
        let (tx, rx) = crossbeam_channel::unbounded();
        let emitter = EventEmitter {
            evt_tx: tx,
            on_event: None,
        };
        let cb = emitter.progress_callback();

        for i in 1..=1000 {
            cb(PipelineProgress {
                stage: "encrypt".into(),
                current: i,
                total: 1000,
                message: format!("file_{i}"),
            });
        }

        let events: Vec<PipelineProgress> = rx
            .try_iter()
            .filter_map(|e| match e {
                WorkerEvent::Progress(p) => Some(p),
                _ => None,
            })
            .collect();

        assert!(
            events.len() >= 2 && events.len() < 20,
            "Expected throttled progress count (got {})",
            events.len()
        );
        assert_eq!(events.first().unwrap().current, 1);
        assert_eq!(events.last().unwrap().current, 1000);
    }

    #[test]
    fn encrypt_paths_emits_prompt_delete_originals_and_permanent_delete_removes_them() {
        let tmp = TempDirGuard::new("prompt_delete");
        let db_path = tmp.path().join("keystore.ffen.db");
        let vaults_dir = tmp.path().join("vaults");

        let src_file = tmp.path().join("secret.txt");
        fs::write(&src_file, b"sensitive payload").expect("write src file");
        let src_dir = tmp.path().join("secret_dir");
        fs::create_dir_all(&src_dir).expect("create src dir");
        fs::write(src_dir.join("inner.txt"), b"nested payload").expect("write nested file");

        let worker = WorkerHandle::spawn(None);

        worker
            .send(WorkerCommand::InitializeKeystore {
                path: db_path,
                master_password: "prompt-delete-pass-123".to_string(),
            })
            .expect("send InitializeKeystore");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::KeystoreInitialized { .. })
        });

        worker
            .send(WorkerCommand::EncryptPaths {
                paths: vec![src_file.clone(), src_dir.clone()],
                output_dir: vaults_dir,
                options: EncryptOptions {
                    delete_original: false,
                    delete_mode: None,
                    cancel: None,
                },
            })
            .expect("send EncryptPaths");

        let prompted_paths = match wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::PromptDeleteOriginals { .. })
        }) {
            WorkerEvent::PromptDeleteOriginals { paths } => paths,
            _ => unreachable!(),
        };

        assert_eq!(prompted_paths, vec![src_file.clone(), src_dir.clone()]);
        assert!(
            src_file.exists(),
            "original file should still exist before user confirms"
        );
        assert!(
            src_dir.exists(),
            "original dir should still exist before user confirms"
        );

        worker
            .send(WorkerCommand::DeleteOriginalPaths {
                paths: prompted_paths,
                mode: OriginalDeleteMode::Permanent,
            })
            .expect("send DeleteOriginalPaths");

        wait_for_event(&worker, Duration::from_secs(10), |e| {
            matches!(e, WorkerEvent::Busy { active: false, .. })
        });

        assert!(
            !src_file.exists(),
            "original file should be permanently deleted"
        );
        assert!(
            !src_dir.exists(),
            "original dir should be permanently deleted"
        );

        worker.shutdown();
    }

    #[test]
    fn encrypt_paths_with_delete_original_true_skips_prompt() {
        let tmp = TempDirGuard::new("skip_prompt_delete");
        let db_path = tmp.path().join("keystore.ffen.db");
        let vaults_dir = tmp.path().join("vaults");

        let src_file = tmp.path().join("auto_del.txt");
        fs::write(&src_file, b"auto delete payload").expect("write src file");

        let worker = WorkerHandle::spawn(None);

        worker
            .send(WorkerCommand::InitializeKeystore {
                path: db_path,
                master_password: "skip-prompt-pass-123".to_string(),
            })
            .expect("send InitializeKeystore");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::KeystoreInitialized { .. })
        });

        worker
            .send(WorkerCommand::EncryptPaths {
                paths: vec![src_file.clone()],
                output_dir: vaults_dir,
                options: EncryptOptions {
                    delete_original: true,
                    delete_mode: None,
                    cancel: None,
                },
            })
            .expect("send EncryptPaths");

        // Wait for encryption batch to complete and ensure no PromptDeleteOriginals arrives.
        let mut saw_completed = false;
        let mut saw_prompt = false;
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            match worker.receiver().recv_timeout(Duration::from_millis(200)) {
                Ok(WorkerEvent::EncryptCompleted(res)) => {
                    assert!(res.original_deleted);
                    saw_completed = true;
                }
                Ok(WorkerEvent::PromptDeleteOriginals { .. }) => {
                    saw_prompt = true;
                }
                Ok(WorkerEvent::Busy { active: false, .. }) if saw_completed => {
                    // Drain any immediately queued events briefly before exiting.
                    for ev in worker.receiver().try_iter() {
                        if matches!(ev, WorkerEvent::PromptDeleteOriginals { .. }) {
                            saw_prompt = true;
                        }
                    }
                    break;
                }
                Ok(_) => {}
                Err(_) if saw_completed => break,
                Err(_) => {}
            }
        }

        assert!(saw_completed, "expected EncryptCompleted");
        assert!(
            !saw_prompt,
            "should not emit PromptDeleteOriginals when delete_original is already true"
        );
        assert!(
            !src_file.exists(),
            "original should have been deleted by pipeline"
        );

        worker.shutdown();
    }

    #[test]
    fn worker_auto_backup_rotate_rk_delete_vault_with_file_and_watch_existing() {
        let tmp = TempDirGuard::new("worker_new_features");
        let db_path = tmp.path().join("keystore.ffen.db");
        let backup_dir = tmp.path().join("auto_backup");
        let vaults_dir = tmp.path().join("vaults");
        let watch_dir = tmp.path().join("watch");
        fs::create_dir_all(&watch_dir).expect("create watch dir");

        let existing_file = watch_dir.join("preexisting.txt");
        fs::write(&existing_file, b"existing watch payload").expect("write existing");

        let worker = WorkerHandle::spawn(None);

        worker
            .send(WorkerCommand::SetAutoBackupDir {
                dir: Some(backup_dir.clone()),
            })
            .expect("send SetAutoBackupDir");

        worker
            .send(WorkerCommand::InitializeKeystore {
                path: db_path,
                master_password: "new-features-pass-123".to_string(),
            })
            .expect("send InitializeKeystore");
        wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::KeystoreInitialized { .. })
        });

        // 1. Rotate recovery key -> should emit RecoveryKeyRotated and refresh auto-backup.
        worker
            .send(WorkerCommand::RotateRecoveryKey {
                current_password: "new-features-pass-123".to_string(),
            })
            .expect("send RotateRecoveryKey");
        let rotated_rk = match wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::RecoveryKeyRotated { .. })
        }) {
            WorkerEvent::RecoveryKeyRotated { recovery_key } => recovery_key,
            _ => unreachable!(),
        };
        assert!(!rotated_rk.is_empty());
        assert!(
            backup_dir.join("keystore_auto_backup.ffen.db").is_file(),
            "auto backup file should be written after keystore mutation"
        );

        // 2. Start watch folder with encrypt_existing=true and SecureWipe -> encrypts preexisting.txt.
        worker
            .send(WorkerCommand::StartWatchFolderWithOptions {
                watch_dir: watch_dir.clone(),
                output_dir: vaults_dir.clone(),
                delete_mode: Some(OriginalDeleteMode::SecureWipe),
                recursive: false,
                encrypt_existing: true,
            })
            .expect("send StartWatchFolderWithOptions");

        let enc_res = match wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::EncryptCompleted(_))
        }) {
            WorkerEvent::EncryptCompleted(r) => r,
            _ => unreachable!(),
        };
        assert!(enc_res.vault_path.is_file());
        assert!(
            !existing_file.exists(),
            "existing file should be wiped after watch encrypt"
        );

        worker
            .send(WorkerCommand::StopWatchFolder)
            .expect("send StopWatchFolder");

        // 3. Delete vault record AND its .ffen file permanently.
        worker
            .send(WorkerCommand::DeleteVaultWithFile {
                vault_id: enc_res.vault_id,
                vault_path: Some(enc_res.vault_path.clone()),
                delete_file_mode: Some(OriginalDeleteMode::Permanent),
            })
            .expect("send DeleteVaultWithFile");

        wait_for_event(
            &worker,
            Duration::from_secs(10),
            |e| matches!(e, WorkerEvent::VaultList(v) if v.is_empty()),
        );
        // Give the file deletion right after VaultList a moment to complete (same worker turn,
        // so sending RefreshVaults acts as a barrier).
        worker
            .send(WorkerCommand::RefreshVaults)
            .expect("send RefreshVaults");
        wait_for_event(&worker, Duration::from_secs(10), |e| {
            matches!(e, WorkerEvent::VaultList(_))
        });

        assert!(
            !enc_res.vault_path.exists(),
            ".ffen vault file should be removed by DeleteVaultWithFile"
        );

        worker.shutdown();
    }

    #[test]
    fn watch_folder_waits_for_folder_stability_before_encrypting() {
        let tmp = TempDirGuard::new("watch_folder_stability");
        let db_path = tmp.path().join("keystore.ffen.db");
        let watch_dir = tmp.path().join("inbox");
        let output_dir = tmp.path().join("vaults");
        fs::create_dir_all(&watch_dir).expect("create watch_dir");
        fs::create_dir_all(&output_dir).expect("create output_dir");

        let worker = WorkerHandle::spawn(None);

        worker
            .send(WorkerCommand::InitializeKeystore {
                path: db_path,
                master_password: "watch-folder-pass-123".to_string(),
            })
            .expect("send InitializeKeystore");
        wait_for_event(&worker, Duration::from_secs(10), |e| {
            matches!(e, WorkerEvent::KeystoreInitialized { .. })
        });

        worker
            .send(WorkerCommand::StartWatchFolderWithOptions {
                watch_dir: watch_dir.clone(),
                output_dir: output_dir.clone(),
                delete_mode: Some(OriginalDeleteMode::Permanent),
                recursive: false,
                encrypt_existing: false,
            })
            .expect("send StartWatchFolderWithOptions");
        wait_for_event(&worker, Duration::from_secs(5), |e| {
            matches!(e, WorkerEvent::WatchStatus { active: true, .. })
        });

        // Simulate a folder being populated gradually over ~900ms.
        let incoming = watch_dir.join("gradual_folder");
        fs::create_dir_all(&incoming).expect("create incoming folder");
        fs::write(incoming.join("part1.txt"), b"first file").expect("write part1");
        thread::sleep(Duration::from_millis(350));
        fs::write(incoming.join("part2.txt"), b"second file").expect("write part2");
        thread::sleep(Duration::from_millis(350));
        fs::write(incoming.join("part3.txt"), b"third file").expect("write part3");

        let enc_ev = wait_for_event(&worker, Duration::from_secs(15), |e| {
            matches!(e, WorkerEvent::EncryptCompleted(_))
        });

        match enc_ev {
            WorkerEvent::EncryptCompleted(res) => {
                assert_eq!(res.layer_count, 3);
                assert_eq!(
                    res.file_count, 3,
                    "watcher must wait for folder stability so all 3 files are encrypted"
                );
                assert!(res.original_deleted);
                assert!(res.original_delete_warning.is_none());
            }
            other => panic!("Unexpected event: {other:?}"),
        }

        worker.shutdown();
    }

    #[test]
    fn debug_output_redacts_worker_secrets() {
        let s_pw = "SENTINEL_MASTER_PW_9911";
        let s_rk = "SENTINEL_RECOVERY_KEY_8822";
        let s_new = "SENTINEL_NEW_PW_7733";

        let cmds = [
            WorkerCommand::InitializeKeystore {
                path: PathBuf::from("ks.db"),
                master_password: s_pw.to_string(),
            },
            WorkerCommand::UnlockKeystore {
                path: PathBuf::from("ks.db"),
                master_password: s_pw.to_string(),
            },
            WorkerCommand::RecoverKeystore {
                path: PathBuf::from("ks.db"),
                recovery_key: s_rk.to_string(),
                new_master_password: s_new.to_string(),
            },
            WorkerCommand::ChangeMasterPassword {
                current_password: s_pw.to_string(),
                new_password: s_new.to_string(),
            },
            WorkerCommand::RotateRecoveryKey {
                current_password: s_pw.to_string(),
            },
        ];
        for cmd in &cmds {
            let dbg = format!("{cmd:?}");
            assert!(!dbg.contains(s_pw), "command Debug leaked master password");
            assert!(!dbg.contains(s_rk), "command Debug leaked recovery key");
            assert!(!dbg.contains(s_new), "command Debug leaked new password");
            assert!(dbg.contains("[REDACTED]"));
        }

        let evts = [
            WorkerEvent::KeystoreInitialized {
                recovery_key: s_rk.to_string(),
                vaults: Vec::new(),
            },
            WorkerEvent::RecoveryKeyRotated {
                recovery_key: s_rk.to_string(),
            },
        ];
        for evt in &evts {
            let dbg = format!("{evt:?}");
            assert!(!dbg.contains(s_rk), "event Debug leaked recovery key");
            assert!(dbg.contains("[REDACTED]"));
        }
    }
}
