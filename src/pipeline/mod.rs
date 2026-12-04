//! Nested folder/file encryption and decryption pipeline with container packaging.
//!
//! - **Single-file 2-layer vault:**
//!   1. Layer 1 (`File`, `AES-256-GCM`): Encrypts the original file with a unique `FEK` into `<file_uuid>.enc`.
//!   2. Layer 2 (`FolderContainer`, `AES-256-GCM`): Packs `manifest.json` + `<file_uuid>.enc` into a `tar` archive
//!      and encrypts it with `DEK_1` into `<output_dir>/<safe_stem>_<short_uuid>.ffen`.
//!
//! - **Folder 3-layer vault:**
//!   1. Layer 1 (`File`, `AES-256-GCM`): Parallel-encrypts every file with its own `FEK_i` into `<file_uuid>.enc`.
//!   2. Layer 2 (`FolderContainer`, `AES-256-GCM`): Packs `manifest.json` + all `<file_uuid>.enc` into `folder.tar`
//!      and encrypts it with `DEK_1` into `<folder_uuid>.ffen`.
//!   3. Layer 3 (`OuterWrapper`, `XChaCha20-Poly1305`): Packs `outer_manifest.json` + `<folder_uuid>.ffen` into
//!      `outer.tar` and encrypts it with `DEK_outer` into `<output_dir>/<safe_folder_name>_<short_uuid>.ffen`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Instant, SystemTime};

use rand::RngCore;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use walkdir::WalkDir;

use crate::config::OriginalDeleteMode;
use crate::crypto::{self, CipherSuite, Key256, LayerKind};
use crate::error::{FfenError, Result};
use crate::keystore::{KeyEntryKind, Keystore};

const MANIFEST_VERSION: u32 = 1;
const FOLDER_MANIFEST_FILENAME: &str = "manifest.json";
const OUTER_MANIFEST_FILENAME: &str = "outer_manifest.json";
const MAX_SAFE_STEM_CHARS: usize = 64;
const STREAM_PIPE_CAPACITY: usize = 512 * 1024;
const PROGRESS_THROTTLE_MS: u64 = 50;
const SMALL_FILE_INMEM_LIMIT: u64 = 64 * 1024;
const INMEM_BUDGET_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 1_000_000;
const MAX_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;
const MAX_VAULT_BYTES: u64 = 1024 * 1024 * 1024 * 1024; // 1 TiB logical content per vault.
const MAX_PATH_DEPTH: usize = 128;

mod archive;
mod decrypt;
mod encrypt;
mod maintenance;
mod standalone;
mod wipe;

use archive::*;
use wipe::*;

pub(crate) use decrypt::inspect_vault_with_cancel;
pub use decrypt::{
    decrypt_vault, decrypt_vault_selected, decrypt_vault_with_cancel, inspect_vault,
};
use encrypt::ensure_sufficient_disk_space;
pub use encrypt::{encrypt_folder, encrypt_path, encrypt_single_file};
pub use maintenance::{
    reencrypt_vault, verify_all_vaults, verify_vault_deep, verify_vault_health, ReencryptResult,
    VaultHealthEntry, VaultHealthReport, VaultHealthStatus,
};
pub use standalone::{decrypt_standalone_file, encrypt_standalone_file, STANDALONE_EXTENSION};
pub use wipe::{delete_original_path, secure_wipe_path};
pub(crate) use wipe::{hash_file_with_cancel, SourceSnapshot};
/// RAII temporary file guard that removes an unpublished temp file on drop unless disarmed.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("TempFileGuard path missing")
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Creates a new file with restrictive permissions (`0o600` on Unix) so temporary or vault files
/// are not world-readable on multi-user systems.
fn create_private_file(path: &Path) -> io::Result<File> {
    crate::secure_fs::create_private_file(path)
}

/// Options controlling encryption pipeline behavior.
#[derive(Debug, Clone, Default)]
pub struct EncryptOptions {
    /// Legacy boolean flag: when `true` and `delete_mode` is `None`, permanently deletes the
    /// original source file or directory ONLY after 100% AEAD and SHA-256 integrity verification.
    pub delete_original: bool,
    /// Explicit post-verification deletion mode (Trash, Permanent, or SecureWipe).
    /// Takes precedence over `delete_original` when `Some`.
    pub delete_mode: Option<OriginalDeleteMode>,
    /// Optional gzip compression of container archives before AEAD encryption (default `false`).
    pub compress: bool,
    /// Optional cooperative cancellation flag checked across pipeline stages and loops.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl EncryptOptions {
    /// Resolves the effective post-verification deletion mode, if any.
    pub fn effective_delete_mode(&self) -> Option<OriginalDeleteMode> {
        self.delete_mode.or(if self.delete_original {
            Some(OriginalDeleteMode::Permanent)
        } else {
            None
        })
    }
}

/// Summary of a single file stored inside a `.ffen` vault manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEntryInfo {
    pub rel_path: String,
    pub plaintext_size: u64,
}

/// Metadata preview of a `.ffen` vault obtained without decrypting individual Layer 1 files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultInspection {
    pub vault_id: Uuid,
    pub root_name: String,
    pub is_single_file: bool,
    pub layer_count: u8,
    pub entries: Vec<VaultEntryInfo>,
    pub empty_dirs: Vec<String>,
}

/// Progress update emitted during encryption and decryption pipelines.
#[derive(Debug, Clone)]
pub struct PipelineProgress {
    pub stage: String,
    pub current: u64,
    pub total: u64,
    pub message: String,
}

/// Thread-safe callback for receiving [`PipelineProgress`] updates.
pub type ProgressCallback = Arc<dyn Fn(PipelineProgress) + Send + Sync>;

/// Returns a no-op [`ProgressCallback`].
pub fn noop_progress() -> ProgressCallback {
    Arc::new(|_| {})
}

/// Summary returned after encrypting a file or folder into a `.ffen` file.
#[derive(Debug, Clone)]
pub struct EncryptResult {
    pub vault_id: Uuid,
    pub vault_path: PathBuf,
    pub layer_count: u8,
    pub file_count: usize,
    pub total_plaintext_bytes: u64,
    pub original_deleted: bool,
    /// Present when original deletion was requested but skipped because the source changed
    /// between encryption start and deletion.
    pub original_delete_warning: Option<String>,
    pub(crate) deletion_snapshot: SourceSnapshot,
}

/// Summary returned after decrypting a `.ffen` file back to plaintext.
#[derive(Debug, Clone)]
pub struct DecryptResult {
    pub vault_id: Uuid,
    pub output_path: PathBuf,
    pub layer_count: u8,
    pub file_count: usize,
    pub total_plaintext_bytes: u64,
}

/// Manifest stored inside a Layer 2 `FolderContainer` tar archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FolderManifest {
    version: u32,
    root_name: String,
    is_single_file: bool,
    entries: Vec<ManifestFileEntry>,
    empty_dirs: Vec<String>,
}

/// Per-file entry recorded in [`FolderManifest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ManifestFileEntry {
    entry_id: Uuid,
    enc_filename: String,
    rel_path: String,
    plaintext_size: u64,
    plaintext_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    metadata: Option<FileMetadata>,
}

/// Portable metadata added without changing the v1 wire header; legacy readers ignore it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileMetadata {
    modified_secs: Option<u64>,
    modified_nanos: u32,
    owner_executable: bool,
}
impl FileMetadata {
    fn capture(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path)?;
        let modified = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok());
        #[cfg(unix)]
        let owner_executable = {
            use std::os::unix::fs::PermissionsExt;
            meta.permissions().mode() & 0o100 != 0
        };
        #[cfg(not(unix))]
        let owner_executable = false;
        Ok(Self {
            modified_secs: modified.map(|d| d.as_secs()),
            modified_nanos: modified.map_or(0, |d| d.subsec_nanos()),
            owner_executable,
        })
    }
    fn modified_time(&self) -> Result<Option<SystemTime>> {
        if self.modified_nanos >= 1_000_000_000 {
            return Err(FfenError::InvalidFormat(
                "Invalid modification timestamp".into(),
            ));
        }
        self.modified_secs
            .map(|seconds| {
                SystemTime::UNIX_EPOCH
                    .checked_add(std::time::Duration::new(seconds, self.modified_nanos))
                    .ok_or_else(|| {
                        FfenError::InvalidFormat("Modification timestamp overflow".into())
                    })
            })
            .transpose()
    }

    fn apply(&self, file: &File) -> Result<()> {
        if let Some(modified) = self.modified_time()? {
            file.set_times(fs::FileTimes::new().set_modified(modified))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(if self.owner_executable {
                0o700
            } else {
                0o600
            }))?;
        }
        Ok(())
    }
}

/// Manifest stored inside a Layer 3 `OuterWrapper` tar archive.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct OuterManifest {
    version: u32,
    inner_vault_id: Uuid,
    inner_vault_filename: String,
    root_name: String,
}

/// RAII temporary directory guard that removes the directory and all contents on drop.
struct TempDirGuard {
    workspace: crate::secure_fs::PrivateWorkspace,
}

/// Remove only an empty directory we created; never remove pre-existing user data.
struct CreatedOutputGuard(Option<PathBuf>);
impl Drop for CreatedOutputGuard {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_dir(path);
        }
    }
}

impl TempDirGuard {
    fn new(_prefix: &str) -> Result<Self> {
        let root = crate::secure_fs::workspace_root();
        Self::new_in(&root)
    }

    fn new_in(root: &Path) -> Result<Self> {
        Ok(Self {
            workspace: crate::secure_fs::PrivateWorkspace::new_in(root)?,
        })
    }

    fn path(&self) -> &Path {
        self.workspace.path()
    }
}

// Internal helpers
// ---------------------------------------------------------------------------

fn check_cancelled(cancel: &Option<Arc<AtomicBool>>) -> Result<()> {
    if let Some(flag) = cancel {
        if flag.load(Ordering::Relaxed) {
            return Err(FfenError::Cancelled);
        }
    }
    Ok(())
}

fn validate_vault_extension(path: &Path) -> Result<()> {
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("evault"))
    {
        return Err(FfenError::InvalidFormat(
            "Unsupported vault extension; open a .ffen file".into(),
        ));
    }
    Ok(())
}

fn emit_progress(
    callback: &Option<ProgressCallback>,
    stage: &str,
    current: u64,
    total: u64,
    message: impl Into<String>,
) {
    if let Some(cb) = callback {
        cb(PipelineProgress {
            stage: stage.to_string(),
            current,
            total,
            message: message.into(),
        });
    }
}

fn verify_encrypted_vault(
    vault_path: &Path,
    key: &Key256,
    expected_id: Uuid,
    enc_stats: &crypto::EncryptStats,
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let verify_stats = crypto::verify_file_with_cancel(vault_path, key, cancel)?;
    if verify_stats.header.entry_id != expected_id {
        return Err(FfenError::IntegrityCheckFailed(format!(
            "Verified vault ID mismatch: expected {expected_id}, got {}",
            verify_stats.header.entry_id
        )));
    }
    if verify_stats.plaintext_sha256 != enc_stats.plaintext_sha256 {
        return Err(FfenError::IntegrityCheckFailed(
            "Verified vault plaintext SHA-256 does not match encryption digest".to_string(),
        ));
    }
    if verify_stats.plaintext_bytes != enc_stats.plaintext_bytes {
        return Err(FfenError::IntegrityCheckFailed(format!(
            "Verified vault plaintext size mismatch: expected {}, got {}",
            enc_stats.plaintext_bytes, verify_stats.plaintext_bytes
        )));
    }
    Ok(())
}

struct ProgressThrottle {
    start: Instant,
    last_emit_ms: AtomicU64,
}

impl ProgressThrottle {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            last_emit_ms: AtomicU64::new(0),
        }
    }

    /// Returns `true` when `current == total` (always emit completion) or at least
    /// `PROGRESS_THROTTLE_MS` have elapsed since the previous emitted update.
    fn should_emit(&self, current: u64, total: u64) -> bool {
        if current >= total {
            return true;
        }
        let now_ms = self.start.elapsed().as_millis() as u64;
        let prev_ms = self.last_emit_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(prev_ms) < PROGRESS_THROTTLE_MS {
            return false;
        }
        self.last_emit_ms
            .compare_exchange(prev_ms, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
}

#[cfg(test)]
mod tests;
