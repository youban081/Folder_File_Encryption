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
const IGNORED_EXTENSIONS: &[&str] = &[
    "ffen",
    "ffenp",
    "enc",
    "tmp",
    "part",
    "crdownload",
    "db",
    "lock",
];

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
    ImportAuthenticatedKeystoreBackup {
        src_path: PathBuf,
        dest_path: PathBuf,
        master_password: String,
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
        compress: bool,
    },
    StopWatchFolder,
    /// Verifies complete restoration of every registered vault in private temporary storage.
    VerifyAllVaults,
    /// Rotates all data keys of an existing vault by re-encrypting it into `output_dir`.
    ReencryptVault {
        vault_path: PathBuf,
        output_dir: PathBuf,
    },
    /// Encrypts a single file into a keystore-independent `.ffenp` passphrase vault.
    EncryptStandaloneFile {
        src_path: PathBuf,
        output_path: PathBuf,
        passphrase: String,
    },
    /// Decrypts a keystore-independent `.ffenp` passphrase vault.
    DecryptStandaloneFile {
        vault_path: PathBuf,
        output_path: PathBuf,
        passphrase: String,
    },
    Shutdown,
}

impl WorkerCommand {
    fn clear_secrets(&mut self) {
        match self {
            Self::InitializeKeystore {
                master_password, ..
            }
            | Self::UnlockKeystore {
                master_password, ..
            }
            | Self::ImportAuthenticatedKeystoreBackup {
                master_password, ..
            } => master_password.zeroize(),
            Self::RecoverKeystore {
                recovery_key,
                new_master_password,
                ..
            } => {
                recovery_key.zeroize();
                new_master_password.zeroize();
            }
            Self::ChangeMasterPassword {
                current_password,
                new_password,
            } => {
                current_password.zeroize();
                new_password.zeroize();
            }
            Self::RotateRecoveryKey { current_password } => current_password.zeroize(),
            Self::EncryptStandaloneFile { passphrase, .. }
            | Self::DecryptStandaloneFile { passphrase, .. } => passphrase.zeroize(),
            _ => {}
        }
    }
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
            Self::ImportAuthenticatedKeystoreBackup {
                src_path,
                dest_path,
                ..
            } => f
                .debug_struct("ImportAuthenticatedKeystoreBackup")
                .field("src_path", src_path)
                .field("dest_path", dest_path)
                .field("master_password", &"[REDACTED]")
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
                compress,
            } => f
                .debug_struct("StartWatchFolderWithOptions")
                .field("watch_dir", watch_dir)
                .field("output_dir", output_dir)
                .field("delete_mode", delete_mode)
                .field("recursive", recursive)
                .field("encrypt_existing", encrypt_existing)
                .field("compress", compress)
                .finish(),
            Self::StopWatchFolder => f.write_str("StopWatchFolder"),
            Self::VerifyAllVaults => f.write_str("VerifyAllVaults"),
            Self::ReencryptVault {
                vault_path,
                output_dir,
            } => f
                .debug_struct("ReencryptVault")
                .field("vault_path", vault_path)
                .field("output_dir", output_dir)
                .finish(),
            Self::EncryptStandaloneFile {
                src_path,
                output_path,
                ..
            } => f
                .debug_struct("EncryptStandaloneFile")
                .field("src_path", src_path)
                .field("output_path", output_path)
                .field("passphrase", &"[REDACTED]")
                .finish(),
            Self::DecryptStandaloneFile {
                vault_path,
                output_path,
                ..
            } => f
                .debug_struct("DecryptStandaloneFile")
                .field("vault_path", vault_path)
                .field("output_path", output_path)
                .field("passphrase", &"[REDACTED]")
                .finish(),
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
    VaultHealthChecked(pipeline::VaultHealthReport),
    ReencryptCompleted(pipeline::ReencryptResult),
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
            Self::VaultHealthChecked(r) => f.debug_tuple("VaultHealthChecked").field(r).finish(),
            Self::ReencryptCompleted(r) => f.debug_tuple("ReencryptCompleted").field(r).finish(),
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
        let (cmd_tx, cmd_rx) = crossbeam_channel::bounded::<WorkerCommand>(256);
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
        self.cmd_tx.try_send(cmd).map_err(|e| {
            let mut rejected = e.into_inner();
            rejected.clear_secrets();
            FfenError::Channel(
                "Worker queue is full or closed; retry after pending work completes".into(),
            )
        })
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
        if self.evt_tx.len() >= 1024
            && matches!(event, WorkerEvent::Progress(_) | WorkerEvent::Log { .. })
        {
            return;
        }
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

mod watch;

use watch::*;
struct WorkerState {
    emitter: EventEmitter,
    keystore: Option<Keystore>,
    auto_backup_dir: Option<PathBuf>,
    watcher: Option<ActiveWatcher>,
    watch_rx: Receiver<notify::Result<Event>>,
    cancel_flag: Arc<AtomicBool>,
    lock_requested: Arc<AtomicBool>,
    pending_deletions: HashMap<PathBuf, (pipeline::SourceSnapshot, PathBuf, [u8; 32])>,
    watch_overflow: Arc<AtomicBool>,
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
            watch_overflow: Arc::new(AtomicBool::new(false)),
        }
    }

    fn next_watch_deadline(&self) -> Option<Instant> {
        let active = self.watcher.as_ref()?;
        let now = Instant::now();
        if self.watch_overflow.load(Ordering::Relaxed) {
            return Some(now);
        }
        if active.pending.is_empty() {
            return None;
        }
        let earliest = active
            .pending
            .values()
            .map(|item| item.last_event + WATCH_DEBOUNCE)
            .min()
            .unwrap_or(now);
        Some(earliest)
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
        let mut next_deadline: Option<Instant> = None;
        loop {
            if self.finish_pending_lock(&cmd_rx) {
                return;
            }
            // Handle watch overflow immediately without waiting for timer ticks.
            if self.watcher.is_some() && self.watch_overflow.load(Ordering::Relaxed) {
                self.process_ready_watch_items();
                next_deadline = None;
                continue;
            }
            // Keep a persistent deadline across watch_rx wakeups so continuous event traffic
            // cannot starve `process_ready_watch_items()`.
            let computed = self.next_watch_deadline();
            next_deadline = match (next_deadline, computed) {
                (Some(prev), Some(curr)) => Some(prev.min(curr)),
                (None, Some(curr)) => Some(curr),
                (_, None) => None,
            };
            if let Some(deadline) = next_deadline {
                let now = Instant::now();
                if now >= deadline {
                    next_deadline = None;
                    self.process_ready_watch_items();
                    continue;
                }
                let tick = after(deadline.saturating_duration_since(now).max(WATCH_TICK));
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
                                next_deadline = None;
                            }
                        }
                    }
                    recv(tick) -> _ => {
                        next_deadline = None;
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

    /// Acknowledge a lock only after cancelled commands have been discarded.
    /// Returns true when shutdown was requested while draining the queue.
    fn finish_pending_lock(&mut self, cmd_rx: &Receiver<WorkerCommand>) -> bool {
        if self.lock_requested.swap(false, Ordering::SeqCst) {
            while let Ok(mut queued) = cmd_rx.try_recv() {
                if matches!(queued, WorkerCommand::Shutdown) {
                    self.handle_shutdown();
                    return true;
                }
                queued.clear_secrets();
            }
            self.lock_keystore(true);
        }
        false
    }

    /// Handles a single [`WorkerCommand`]. Returns `true` when the worker loop should exit.
    fn handle_command(&mut self, mut cmd: WorkerCommand) -> bool {
        // A queued operation must not reset cancellation while an urgent lock is pending.
        if self.lock_requested.load(Ordering::SeqCst)
            && !matches!(cmd, WorkerCommand::LockKeystore | WorkerCommand::Shutdown)
        {
            // Drop keys immediately, but acknowledge only after the run loop has
            // drained the cancelled queue. A premature Locked event could invite
            // a new unlock command which that drain would then discard.
            self.clear_keystore(false);
            cmd.clear_secrets();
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
                // Wake the run loop; only its priority path drains and acknowledges.
                // A delayed token is harmless after the urgent path has completed.
                if self.lock_requested.load(Ordering::SeqCst) {
                    self.clear_keystore(false);
                }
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
            WorkerCommand::ImportAuthenticatedKeystoreBackup {
                src_path,
                dest_path,
                mut master_password,
            } => {
                match Keystore::import_backup_with_password(&src_path, &dest_path, &master_password)
                {
                    Ok(()) => self.emitter.emit(WorkerEvent::KeystoreImported),
                    Err(e) => self
                        .emitter
                        .error(format!("Authenticated backup import failed: {e}")),
                }
                master_password.zeroize();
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
                compress,
            } => {
                self.handle_start_watch_folder_with_options(
                    watch_dir,
                    output_dir,
                    delete_mode,
                    recursive,
                    encrypt_existing,
                    compress,
                );
                false
            }
            WorkerCommand::StopWatchFolder => {
                self.stop_watcher(true);
                false
            }
            WorkerCommand::VerifyAllVaults => {
                self.handle_verify_all_vaults();
                false
            }
            WorkerCommand::ReencryptVault {
                vault_path,
                output_dir,
            } => {
                self.handle_reencrypt_vault(vault_path, output_dir);
                false
            }
            WorkerCommand::EncryptStandaloneFile {
                src_path,
                output_path,
                mut passphrase,
            } => {
                self.handle_encrypt_standalone_file(src_path, output_path, &passphrase);
                passphrase.zeroize();
                false
            }
            WorkerCommand::DecryptStandaloneFile {
                vault_path,
                output_path,
                mut passphrase,
            } => {
                self.handle_decrypt_standalone_file(vault_path, output_path, &passphrase);
                passphrase.zeroize();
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

    fn handle_verify_all_vaults(&mut self) {
        let Some(ks) = self.keystore.as_ref() else {
            self.emitter
                .error("Keystore is locked; unlock before verifying vaults");
            return;
        };

        self.reset_cancellation();
        self.emitter.busy(true, "Verifying all vaults...");
        let cb = self.emitter.progress_callback();
        let res = pipeline::verify_all_vaults(ks, Some(Arc::clone(&self.cancel_flag)), Some(cb));
        self.emitter.busy(false, "");

        match res {
            Ok(report) => {
                let level = if report.corrupted > 0 {
                    LogLevel::Error
                } else if report.missing > 0 {
                    LogLevel::Warning
                } else {
                    LogLevel::Success
                };
                self.emitter.log(
                    level,
                    format!(
                        "Vault health check: {}/{} healthy ({} missing, {} corrupted)",
                        report.healthy, report.total, report.missing, report.corrupted
                    ),
                );
                self.emitter.emit(WorkerEvent::VaultHealthChecked(report));
            }
            Err(FfenError::Cancelled) => {
                self.emitter
                    .log(LogLevel::Warning, "Vault health check cancelled by user");
            }
            Err(e) => {
                self.emitter
                    .error(format!("Vault health check failed: {e}"));
            }
        }
    }

    fn handle_reencrypt_vault(&mut self, vault_path: PathBuf, output_dir: PathBuf) {
        if self.keystore.is_none() {
            self.emitter
                .error("Keystore is locked; unlock before rotating vault keys");
            return;
        }

        self.reset_cancellation();
        self.emitter.busy(
            true,
            format!("Re-encrypting {}...", display_name(&vault_path)),
        );
        let cb = self.emitter.progress_callback();
        let res = {
            let ks = self.keystore.as_mut().expect("checked above");
            pipeline::reencrypt_vault(
                &vault_path,
                &output_dir,
                ks,
                Some(Arc::clone(&self.cancel_flag)),
                Some(cb),
            )
        };
        self.emitter.busy(false, "");

        match res {
            Ok(rotated) => {
                self.emitter.log(
                    LogLevel::Success,
                    format!(
                        "Rotated keys for '{}' -> {}",
                        display_name(&vault_path),
                        rotated.new_vault_path.display()
                    ),
                );
                self.handle_refresh_vaults();
                self.maybe_auto_backup_keystore();
                self.emitter.emit(WorkerEvent::ReencryptCompleted(rotated));
            }
            Err(FfenError::Cancelled) => {
                self.emitter
                    .log(LogLevel::Warning, "Vault key rotation cancelled by user");
            }
            Err(e) => {
                self.emitter
                    .error(format!("Vault key rotation failed: {e}"));
            }
        }
    }

    fn handle_encrypt_standalone_file(
        &mut self,
        src_path: PathBuf,
        output_path: PathBuf,
        passphrase: &str,
    ) {
        self.reset_cancellation();
        self.emitter.busy(
            true,
            format!("Encrypting standalone: {}", display_name(&src_path)),
        );
        let res = pipeline::encrypt_standalone_file(
            &src_path,
            &output_path,
            passphrase,
            crate::keystore::KdfParams::default(),
            Some(&self.cancel_flag),
        );
        self.emitter.busy(false, "");
        match res {
            Ok(out) => {
                self.emitter.log(
                    LogLevel::Success,
                    format!("Encrypted standalone .ffenp -> {}", out.display()),
                );
            }
            Err(FfenError::Cancelled) => {
                self.emitter
                    .log(LogLevel::Warning, "Standalone encryption cancelled by user");
            }
            Err(e) => {
                self.emitter
                    .error(format!("Standalone encryption failed: {e}"));
            }
        }
    }

    fn handle_decrypt_standalone_file(
        &mut self,
        vault_path: PathBuf,
        output_path: PathBuf,
        passphrase: &str,
    ) {
        self.reset_cancellation();
        self.emitter.busy(
            true,
            format!("Decrypting standalone: {}", display_name(&vault_path)),
        );
        let res = pipeline::decrypt_standalone_file(
            &vault_path,
            &output_path,
            passphrase,
            Some(&self.cancel_flag),
        );
        self.emitter.busy(false, "");
        match res {
            Ok(out) => {
                self.emitter.log(
                    LogLevel::Success,
                    format!("Decrypted standalone .ffenp -> {}", out.display()),
                );
            }
            Err(FfenError::Cancelled) => {
                self.emitter
                    .log(LogLevel::Warning, "Standalone decryption cancelled by user");
            }
            Err(e) => {
                self.emitter
                    .error(format!("Standalone decryption failed: {e}"));
            }
        }
    }

    fn clear_keystore(&mut self, log_action: bool) {
        self.pending_deletions.clear();
        if self.watcher.is_some() {
            self.stop_watcher(log_action);
        }

        if let Some(mut ks) = self.keystore.take() {
            ks.lock();
            drop(ks);
        }
    }

    fn lock_keystore(&mut self, log_action: bool) {
        self.clear_keystore(log_action);
        if log_action {
            self.emitter.log(LogLevel::Info, "Keystore locked");
        }
        self.emitter.emit(WorkerEvent::Locked);
    }

    fn handle_initialize_keystore(&mut self, path: PathBuf, master_password: &str) {
        if self.watcher.is_some() {
            self.stop_watcher(false);
        }
        self.pending_deletions.clear();
        if let Some(mut ks) = self.keystore.take() {
            ks.lock();
        }

        self.emitter.busy(true, "Initializing keystore...");
        #[cfg(test)]
        let res = Keystore::initialize(&path, master_password);
        #[cfg(not(test))]
        let res = Keystore::initialize_calibrated(&path, master_password);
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
        self.pending_deletions.clear();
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
        self.pending_deletions.clear();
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
        let dest = dir.join(format!(
            "keystore_backup_{}_{}.ffen.db",
            jiff::Timestamp::now().as_millisecond(),
            Uuid::new_v4()
        ));
        match ks.export_backup(&dest) {
            Ok(()) => {
                // Keep independent generations so mistakes do not replace the last good backup.
                if let Err(e) = ks.export_backup(&dir.join("keystore_auto_backup.ffen.db")) {
                    self.emitter.log(
                        LogLevel::Warning,
                        format!(
                            "Latest backup alias update failed; independent backup retained: {e}"
                        ),
                    );
                }
                let mut backups: Vec<_> = fs::read_dir(dir)
                    .into_iter()
                    .flatten()
                    .flatten()
                    .filter(|entry| {
                        entry
                            .file_name()
                            .to_string_lossy()
                            .starts_with("keystore_backup_")
                            && entry.path().extension().is_some_and(|e| e == "db")
                    })
                    .collect();
                backups.sort_by_key(|entry| entry.file_name());
                let excess = backups.len().saturating_sub(20);
                for entry in backups.into_iter().take(excess) {
                    let _ = fs::remove_file(entry.path());
                }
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

        match crate::crypto::read_vault_header(&new_path) {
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
        if self.keystore.is_none() {
            self.emitter.error(FfenError::KeystoreLocked.to_string());
            return;
        }

        // Delete the vault file BEFORE removing its key from the keystore so a failed file
        // deletion (e.g., locked file or permission error) never permanently destroys the key.
        // Verify the target is a regular `.ffen` file matching `vault_id` so a stale or
        // mismatched path can never delete an unrelated file or directory.
        if let (Some(path), Some(mode)) = (&vault_path, delete_file_mode) {
            if let Ok(meta) = fs::symlink_metadata(path) {
                if !meta.is_file() || meta.file_type().is_symlink() {
                    self.emitter.error(format!(
                        "Refused to delete non-regular vault path '{}' (keystore record preserved)",
                        path.display()
                    ));
                    return;
                }
                match crate::crypto::read_vault_header(path) {
                    Ok(header) if header.entry_id == vault_id => {}
                    Ok(header) => {
                        self.emitter.error(format!(
                            "Refused to delete '{}': vault ID mismatch (expected {vault_id}, got {}); keystore record preserved",
                            path.display(),
                            header.entry_id
                        ));
                        return;
                    }
                    Err(e) => {
                        self.emitter.error(format!(
                            "Refused to delete '{}': could not verify vault header ({e}); keystore record preserved",
                            path.display()
                        ));
                        return;
                    }
                }
                match pipeline::delete_original_path(path, mode) {
                    Ok(()) => {
                        self.emitter.log(
                            LogLevel::Success,
                            format!("Vault file deleted ({}): {}", mode.label(), path.display()),
                        );
                    }
                    Err(e) => {
                        self.emitter.error(format!(
                            "Failed to delete vault file '{}' (keystore record preserved): {e}",
                            path.display()
                        ));
                        return;
                    }
                }
            }
        }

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
            if self.emitter.evt_tx.len() >= 1024 {
                self.emitter.error("Event queue capacity reached; remaining originals retained. Resume after reading results.");
                break;
            }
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

        self.reset_cancellation();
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
            // Verify vault digest, persisted keystore, and deep vault integrity FIRST, then
            // verify the original source snapshot immediately before deletion to minimize the
            // TOCTOU race window.
            let verify_res = (|| -> crate::error::Result<()> {
                if pipeline::hash_file_with_cancel(&vault_path, Some(&self.cancel_flag))? != digest
                {
                    return Err(FfenError::IntegrityCheckFailed(
                        "Vault changed after encryption; original retained".into(),
                    ));
                }
                let ks = self.keystore.as_ref().ok_or(FfenError::KeystoreLocked)?;
                ks.verify_persisted()?;
                pipeline::verify_vault_deep(&vault_path, ks, Some(Arc::clone(&self.cancel_flag)))?;
                snapshot.verify(&path, Some(&self.cancel_flag))?;
                Ok(())
            })();
            if let Err(e) = verify_res {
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
        compress: bool,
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

        self.watch_overflow.store(false, Ordering::Relaxed);
        let overflow = Arc::clone(&self.watch_overflow);
        let (watch_tx, watch_rx) = crossbeam_channel::bounded::<notify::Result<Event>>(4096);
        let mut watcher = match notify::recommended_watcher(move |res| {
            if watch_tx.try_send(res).is_err() {
                overflow.store(true, Ordering::Relaxed);
            }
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
            compress,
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
                        if active.pending.len() >= 10_000 {
                            self.watch_overflow.store(true, Ordering::Relaxed);
                            break;
                        }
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
                                capture_watch_dir_snapshot(&p, Some(&self.cancel_flag))
                                    .map(|(s, _)| s)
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
                        if active.pending.len() >= 10_000 {
                            self.watch_overflow.store(true, Ordering::Relaxed);
                            break;
                        }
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
            if active.pending.len() >= 10_000 && !active.pending.contains_key(&raw_path) {
                self.watch_overflow.store(true, Ordering::Relaxed);
                break;
            }
            let already_pending = active.pending.contains_key(&raw_path);
            if !already_pending && should_ignore_watch_path(&raw_path, active) {
                continue;
            }

            let Ok(meta) = fs::symlink_metadata(&raw_path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }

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
        if self.watch_overflow.swap(false, Ordering::Relaxed) || self.emitter.evt_tx.len() >= 1024 {
            self.stop_watcher(false);
            self.emitter.error("Watch queue capacity reached. Originals retained. Restart with 'encrypt existing files' after reducing activity.");
            return;
        }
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

                let meta = match fs::symlink_metadata(path) {
                    Ok(m) if !m.file_type().is_symlink() => m,
                    _ => {
                        // File disappeared (temporary file or renamed away) or is a symlink.
                        drop_paths.push(path.clone());
                        continue;
                    }
                };

                if meta.is_file() {
                    // In recursive watch mode, defer promoting a descendant file while any
                    // ancestor directory is still pending so the parent directory is encrypted
                    // as a single 3-layer vault rather than racing child files ahead of it.
                    let has_pending_ancestor = path
                        .ancestors()
                        .skip(1)
                        .any(|anc| anc != active.watch_dir && active.pending.contains_key(anc));
                    let current_snapshot = capture_watch_file_snapshot(&meta);
                    let unlocked = is_file_unlocked_for_read(path);
                    let unchanged = item.last_snapshot.as_ref() == Some(&current_snapshot);

                    if unlocked && unchanged {
                        let next_stable = item.stable_checks.saturating_add(1);
                        if next_stable >= WATCH_REQUIRED_STABLE_CHECKS && !has_pending_ancestor {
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
                                next_stable.min(WATCH_REQUIRED_STABLE_CHECKS),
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
                    match capture_watch_dir_snapshot(path, Some(&self.cancel_flag)) {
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

        // Deduplicate parent + child entries in recursive watch mode: if a directory is ready
        // to be encrypted as a 3-layer vault, skip its descendants so they are not double-encrypted
        // or reported as missing after the parent is deleted.
        let mut covered_dirs: Vec<PathBuf> = Vec::new();
        ready_items.retain(|(path, _)| {
            if covered_dirs.iter().any(|dir| path.starts_with(dir)) {
                return false;
            }
            if path.is_dir() {
                covered_dirs.push(path.clone());
            }
            true
        });

        for (path, mut pre_fingerprint) in ready_items {
            if self.lock_requested.load(Ordering::SeqCst) || self.cancel_flag.load(Ordering::SeqCst)
            {
                break;
            }
            let (output_dir, delete_mode, compress) = match self.watcher.as_ref() {
                Some(active) => (
                    active.output_dir.clone(),
                    active.delete_mode,
                    active.compress,
                ),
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
                compress,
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

            match result {
                Ok(enc_res) => {
                    if let Some(active) = self.watcher.as_mut() {
                        pre_fingerprint.processed_at = Instant::now();
                        active
                            .recently_processed
                            .insert(path.clone(), pre_fingerprint);
                    }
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
                Err(FfenError::Cancelled) => {
                    self.emitter.log(
                        LogLevel::Warning,
                        format!(
                            "Watch folder encryption cancelled for '{}'",
                            display_name(&path)
                        ),
                    );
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

#[cfg(test)]
mod tests;
