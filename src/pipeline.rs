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
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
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

/// Returns `true` if `meta` (obtained via `symlink_metadata`) represents a symlink or
/// Windows NTFS reparse point / junction that must never be traversed during deletion.
fn is_reparse_point_or_symlink(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Deletes an original file or directory according to `mode`.
///
/// - `Trash`: moves the item to the OS Recycle Bin / Trash.
/// - `Permanent`: removes the file or directory directly from the filesystem (never traversing junctions/symlinks).
/// - `SecureWipe`: overwrites regular files with 1 random pass + 1 zero pass and syncs before removal;
///   fails without falling back to plain deletion if overwriting or syncing fails.
pub fn delete_original_path(path: &Path, mode: OriginalDeleteMode) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if is_reparse_point_or_symlink(&meta) {
        return match mode {
            OriginalDeleteMode::Trash => trash::delete(path).map_err(|e| {
                FfenError::Other(format!("Failed to move '{}' to Trash: {e}", path.display()))
            }),
            OriginalDeleteMode::Permanent | OriginalDeleteMode::SecureWipe => {
                // Remove only the link/junction itself without descending into its target.
                if meta.is_dir() {
                    fs::remove_dir(path)?;
                } else {
                    fs::remove_file(path)?;
                }
                Ok(())
            }
        };
    }

    match mode {
        OriginalDeleteMode::Trash => trash::delete(path).map_err(|e| {
            FfenError::Other(format!("Failed to move '{}' to Trash: {e}", path.display()))
        }),
        OriginalDeleteMode::Permanent => {
            if meta.is_dir() {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
            Ok(())
        }
        OriginalDeleteMode::SecureWipe => secure_wipe_path(path),
    }
}

/// Overwrites regular file contents (1 random pass + 1 zero pass) before removing `path`.
/// For directories, recursively wipes all regular files inside before removing the directory tree.
///
/// Never falls back to plain deletion if overwriting or syncing fails.
pub fn secure_wipe_path(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if is_reparse_point_or_symlink(&meta) {
        if meta.is_dir() {
            fs::remove_dir(path)?;
        } else {
            fs::remove_file(path)?;
        }
        return Ok(());
    }

    if meta.is_dir() {
        let mut wipe_buf = vec![0u8; 64 * 1024];
        for entry in WalkDir::new(path).contents_first(true) {
            let entry = entry.map_err(|e| FfenError::Other(format!("WalkDir error: {e}")))?;
            let p = entry.path();
            if p == path {
                continue;
            }
            let entry_meta = fs::symlink_metadata(p)?;
            if is_reparse_point_or_symlink(&entry_meta) {
                if entry_meta.is_dir() {
                    fs::remove_dir(p)?;
                } else {
                    fs::remove_file(p)?;
                }
            } else if entry_meta.is_file() {
                secure_wipe_regular_file(p, Some(&entry_meta), &mut wipe_buf)?;
            } else if entry_meta.is_dir() {
                fs::remove_dir(p)?;
            }
        }
        fs::remove_dir(path)?;
        Ok(())
    } else if meta.is_file() {
        let mut wipe_buf = vec![0u8; 64 * 1024];
        secure_wipe_regular_file(path, Some(&meta), &mut wipe_buf)
    } else {
        fs::remove_file(path)?;
        Ok(())
    }
}

fn secure_wipe_regular_file(
    path: &Path,
    known_meta: Option<&fs::Metadata>,
    buf: &mut [u8],
) -> Result<()> {
    let fetched_meta;
    let meta = match known_meta {
        Some(m) => m,
        None => {
            fetched_meta = fs::symlink_metadata(path)?;
            &fetched_meta
        }
    };
    let len = meta.len();
    if len > 0 {
        // Clear read-only attribute if present so overwriting can succeed.
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            fs::set_permissions(path, perms).map_err(|e| {
                FfenError::Other(format!(
                    "보안 삭제 실패 (읽기 전용 해제 불가, 일반 삭제로 전환하지 않음) '{}': {e}",
                    path.display()
                ))
            })?;
        }

        let mut file = OpenOptions::new().write(true).open(path).map_err(|e| {
            FfenError::Other(format!(
                "보안 삭제 실패 (덮어쓰기용 파일 열기 불가, 일반 삭제로 전환하지 않음) '{}': {e}",
                path.display()
            ))
        })?;

        let overwrite_res: io::Result<()> = (|| {
            let mut rng = rand::rngs::OsRng;

            // Pass 1: cryptographically random bytes
            let mut remaining = len;
            file.seek(SeekFrom::Start(0))?;
            while remaining > 0 {
                let chunk = (remaining as usize).min(buf.len());
                rng.fill_bytes(&mut buf[..chunk]);
                file.write_all(&buf[..chunk])?;
                remaining -= chunk as u64;
            }
            file.sync_all()?;

            // Pass 2: zeros
            buf.fill(0);
            let mut remaining = len;
            file.seek(SeekFrom::Start(0))?;
            while remaining > 0 {
                let chunk = (remaining as usize).min(buf.len());
                file.write_all(&buf[..chunk])?;
                remaining -= chunk as u64;
            }
            file.sync_all()?;
            Ok(())
        })();

        if let Err(e) = overwrite_res {
            return Err(FfenError::Other(format!(
                "보안 삭제 덮어쓰기 중 오류가 발생했습니다 (파일이 부분 덮어쓰기되었을 수 있으며 자동 삭제를 중단했습니다) '{}': {e}",
                path.display()
            )));
        }
    }

    fs::remove_file(path)?;
    Ok(())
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

/// Snapshot of a single regular file captured before encryption to detect concurrent modifications
/// prior to deleting the original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileSnapshot {
    size: u64,
    modified: Option<SystemTime>,
    sha256: [u8; 32],
}

/// Snapshot of a directory entry captured during initial scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DirEntrySnapshot {
    File {
        size: u64,
        modified: Option<SystemTime>,
        sha256: [u8; 32],
    },
    Dir,
    Other,
}

type FolderSnapshot = BTreeMap<PathBuf, DirEntrySnapshot>;

/// Captured before encryption and retained until the user answers the deletion prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SourceSnapshot {
    File(FileSnapshot),
    Folder(FolderSnapshot),
}

impl SourceSnapshot {
    pub(crate) fn capture_with_cancel(path: &Path, cancel: Option<&AtomicBool>) -> Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        if is_reparse_point_or_symlink(&meta) {
            return Err(FfenError::InvalidPath(
                "Source links cannot be deleted after encryption".into(),
            ));
        }
        if meta.is_file() {
            Ok(Self::File(snapshot_single_file_with_cancel(path, cancel)?))
        } else if meta.is_dir() {
            let snapshot = snapshot_folder_with_cancel(path, cancel)?;
            if snapshot
                .values()
                .any(|v| matches!(v, DirEntrySnapshot::Other))
            {
                return Err(FfenError::InvalidPath(
                    "Source contains unsupported entries".into(),
                ));
            }
            Ok(Self::Folder(snapshot))
        } else {
            Err(FfenError::InvalidPath("Unsupported source type".into()))
        }
    }

    pub(crate) fn verify(&self, path: &Path, cancel: Option<&AtomicBool>) -> Result<()> {
        if Self::capture_with_cancel(path, cancel)? != *self {
            return Err(FfenError::IntegrityCheckFailed(
                "Original changed after encryption; deletion was refused".into(),
            ));
        }
        Ok(())
    }
}

pub(crate) fn hash_file_with_cancel(path: &Path, cancel: Option<&AtomicBool>) -> Result<[u8; 32]> {
    let mut file = crypto::CancellableReader::new(File::open(path)?, cancel);
    let mut hash = Sha256::new();
    let mut buffer = zeroize::Zeroizing::new(vec![0u8; 256 * 1024]);
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hash.finalize().into())
}

fn snapshot_single_file_with_cancel(
    path: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<FileSnapshot> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || is_reparse_point_or_symlink(&meta) {
        return Err(FfenError::InvalidPath(format!(
            "Expected a regular file: {}",
            path.display()
        )));
    }
    Ok(FileSnapshot {
        size: meta.len(),
        modified: meta.modified().ok(),
        sha256: hash_file_with_cancel(path, cancel)?,
    })
}

fn verify_single_file_unchanged(
    path: &Path,
    expected: &FileSnapshot,
    encrypted_bytes: u64,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(), String> {
    let current = match snapshot_single_file_with_cancel(path, cancel) {
        Ok(s) => s,
        Err(e) => {
            return Err(format!(
                "원본 파일 '{}' 상태를 재확인할 수 없어 삭제를 건너뛰었습니다: {e}",
                path.display()
            ));
        }
    };

    if current.size != expected.size || current.size != encrypted_bytes {
        return Err(format!(
            "암호화 도중 원본 파일 '{}'의 크기가 변경되어({} -> {} bytes) 삭제를 건너뛰었습니다.",
            path.display(),
            expected.size,
            current.size
        ));
    }

    if current.modified != expected.modified || current.sha256 != expected.sha256 {
        return Err(format!(
            "암호화 도중 원본 파일 '{}'의 수정 시각이 변경되어 삭제를 건너뛰었습니다.",
            path.display()
        ));
    }

    Ok(())
}

fn snapshot_folder_with_cancel(root: &Path, cancel: Option<&AtomicBool>) -> Result<FolderSnapshot> {
    let mut snap = FolderSnapshot::new();
    for entry in WalkDir::new(root) {
        let entry = entry?;
        let entry_path = entry.path();
        let rel = entry_path
            .strip_prefix(root)
            .map_err(|e| FfenError::InvalidPath(format!("Failed to compute relative path: {e}")))?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let ft = entry.file_type();
        let item = if ft.is_file() {
            let meta = entry.metadata()?;
            DirEntrySnapshot::File {
                size: meta.len(),
                modified: meta.modified().ok(),
                sha256: hash_file_with_cancel(entry_path, cancel)?,
            }
        } else if ft.is_dir() {
            DirEntrySnapshot::Dir
        } else {
            DirEntrySnapshot::Other
        };
        snap.insert(rel.to_path_buf(), item);
    }
    Ok(snap)
}

fn verify_folder_unchanged(
    root: &Path,
    expected: &FolderSnapshot,
    cancel: Option<&AtomicBool>,
) -> std::result::Result<(), String> {
    let current = match snapshot_folder_with_cancel(root, cancel) {
        Ok(s) => s,
        Err(e) => {
            return Err(format!(
                "원본 폴더 '{}' 내용을 재확인할 수 없어 삭제를 건너뛰었습니다: {e}",
                root.display()
            ));
        }
    };

    if current == *expected {
        return Ok(());
    }

    let mut added = 0usize;
    let mut removed = 0usize;
    let mut modified = 0usize;

    for (rel, cur_entry) in &current {
        match expected.get(rel) {
            None => added += 1,
            Some(exp_entry) if exp_entry != cur_entry => modified += 1,
            Some(_) => {}
        }
    }
    for rel in expected.keys() {
        if !current.contains_key(rel) {
            removed += 1;
        }
    }

    Err(format!(
        "암호화 도중 원본 폴더 '{}'의 내용이 변경되어(추가 {}, 수정 {}, 삭제 {}) 데이터 손실 방지를 위해 원본 삭제를 건너뛰었습니다.",
        root.display(),
        added,
        modified,
        removed
    ))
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

/// Auto-dispatches encryption based on whether `src` is a file (2-layer) or directory (3-layer).
pub fn encrypt_path(
    src: &Path,
    output_dir: &Path,
    keystore: &mut Keystore,
    options: &EncryptOptions,
    progress: Option<ProgressCallback>,
) -> Result<EncryptResult> {
    check_cancelled(&options.cancel)?;

    let meta = fs::symlink_metadata(src).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            FfenError::InvalidPath(format!("Source path does not exist: {}", src.display()))
        } else {
            FfenError::Io(e)
        }
    })?;

    if is_reparse_point_or_symlink(&meta) {
        return Err(FfenError::InvalidPath(
            "Source links and junctions are unsupported".into(),
        ));
    }
    if meta.is_file() {
        encrypt_single_file(src, output_dir, keystore, options, progress)
    } else if meta.is_dir() {
        encrypt_folder(src, output_dir, keystore, options, progress)
    } else {
        Err(FfenError::InvalidPath(format!(
            "Source path is neither a regular file nor a directory: {}",
            src.display()
        )))
    }
}

/// Encrypts a single file into a 2-layer `.ffen` (`File` -> `FolderContainer`).
pub fn encrypt_single_file(
    src: &Path,
    output_dir: &Path,
    keystore: &mut Keystore,
    options: &EncryptOptions,
    progress: Option<ProgressCallback>,
) -> Result<EncryptResult> {
    check_cancelled(&options.cancel)?;

    if !src.is_file() {
        return Err(FfenError::InvalidPath(format!(
            "Expected a regular file: {}",
            src.display()
        )));
    }

    let initial_snapshot = snapshot_single_file_with_cancel(src, options.cancel.as_deref())?;

    let original_name = extract_utf8_file_name(src)?;
    validate_single_name(&original_name)?;

    let stem = src
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&original_name);
    let safe_stem = sanitize_filename_stem(stem);

    check_cancelled(&options.cancel)?;

    // Pre-create FolderContainer key (DEK_1) and File key (FEK_1) in Keystore and persist once
    // before any ciphertext is written.
    let (folder_id, dek_bytes) = keystore.generate_key_unsaved(
        KeyEntryKind::Folder,
        CipherSuite::Aes256Gcm.as_str(),
        original_name.clone(),
        None,
        None,
    )?;
    let dek_key = Key256::from_bytes(*dek_bytes);

    let (file_id, fek_bytes) = match keystore.generate_key_unsaved(
        KeyEntryKind::File,
        CipherSuite::Aes256Gcm.as_str(),
        original_name.clone(),
        Some(original_name.clone()),
        Some(folder_id),
    ) {
        Ok(pair) => pair,
        Err(e) => {
            keystore.remove_records_unsaved(&[folder_id]);
            return Err(e);
        }
    };
    let fek_key = Key256::from_bytes(*fek_bytes);

    if let Err(e) = keystore.save() {
        keystore.remove_records_unsaved(&[folder_id, file_id]);
        return Err(e);
    }

    let temp_dir = TempDirGuard::new("enc_file")?;

    // Layer 1: Streaming-encrypt original file into <temp_dir>/<file_uuid>.enc.
    check_cancelled(&options.cancel)?;
    emit_progress(
        &progress,
        "layer1_file",
        0,
        1,
        format!("Encrypting file: {original_name}"),
    );

    let enc_filename = format!("{file_id}.enc");
    let enc_file_path = temp_dir.path().join(&enc_filename);
    let file_stats = crypto::encrypt_file_with_cancel(
        src,
        &enc_file_path,
        &fek_key,
        CipherSuite::Aes256Gcm,
        LayerKind::File,
        file_id,
        options.cancel.as_deref(),
    )?;
    let file_sha256_hex = hex::encode(file_stats.plaintext_sha256);
    if initial_snapshot.sha256 != file_stats.plaintext_sha256 {
        return Err(FfenError::IntegrityCheckFailed(
            "Source changed during encryption; original retained".into(),
        ));
    }

    emit_progress(
        &progress,
        "layer1_file",
        1,
        1,
        format!("Encrypted file: {original_name}"),
    );

    // Pack manifest.json + <file_uuid>.enc into tar container.
    check_cancelled(&options.cancel)?;
    emit_progress(
        &progress,
        "layer2_container",
        0,
        1,
        "Packaging and encrypting folder container",
    );

    let manifest = FolderManifest {
        version: MANIFEST_VERSION,
        root_name: original_name.clone(),
        is_single_file: true,
        entries: vec![ManifestFileEntry {
            entry_id: file_id,
            enc_filename: enc_filename.clone(),
            rel_path: original_name.clone(),
            plaintext_size: file_stats.plaintext_bytes,
            plaintext_sha256: file_sha256_hex.clone(),
        }],
        empty_dirs: Vec::new(),
    };

    // Layer 2: Stream tar container (manifest.json + <file_uuid>.enc) directly into AES-256-GCM
    // encryptor writing to a same-directory temp file, then atomically rename after verification
    // and Keystore persistence.
    check_cancelled(&options.cancel)?;
    create_output_dir(output_dir)?;
    let short_uuid = short_uuid(folder_id);
    let vault_path = output_dir.join(format!("{safe_stem}_{short_uuid}.ffen"));
    let mut tmp_vault = TempFileGuard::new(output_dir.join(format!(
        ".{safe_stem}_{short_uuid}.{}.ffen.tmp",
        Uuid::new_v4()
    )));

    let folder_stats = pack_and_encrypt_tar(
        tmp_vault.path(),
        FOLDER_MANIFEST_FILENAME,
        &manifest,
        &[TarInput::Disk(
            enc_file_path.as_path(),
            enc_filename.as_str(),
        )],
        &dek_key,
        CipherSuite::Aes256Gcm,
        LayerKind::FolderContainer,
        folder_id,
        options.cancel.as_deref(),
    )
    .map_err(|e| attach_output_path_context(e, &vault_path))?;

    emit_progress(
        &progress,
        "layer2_container",
        1,
        1,
        "Encrypted folder container",
    );

    // Integrity verification: AEAD + SHA-256 verification of the temp .ffen file before publishing.
    check_cancelled(&options.cancel)?;
    emit_progress(&progress, "verify", 0, 1, "Verifying vault integrity");

    verify_encrypted_vault(
        tmp_vault.path(),
        &dek_key,
        folder_id,
        &folder_stats,
        options.cancel.as_deref(),
    )?;

    emit_progress(&progress, "verify", 1, 1, "Vault integrity verified");

    // Check cancellation before updating keystore and publishing.
    check_cancelled(&options.cancel)?;

    // Update Keystore records in a single batch and persist durably before publishing & deleting original.
    keystore.update_record_unsaved(
        file_id,
        hex::encode(&file_stats.header.base_nonce),
        file_sha256_hex,
        None,
        Vec::new(),
    )?;
    keystore.update_record_unsaved(
        folder_id,
        hex::encode(&folder_stats.header.base_nonce),
        hex::encode(folder_stats.plaintext_sha256),
        Some(vault_path.to_string_lossy().into_owned()),
        vec![file_id],
    )?;
    keystore.save()?;

    check_cancelled(&options.cancel)?;
    crate::secure_fs::publish_new(tmp_vault.path(), &vault_path)
        .map_err(|e| attach_output_path_context(FfenError::Io(e), &vault_path))?;
    tmp_vault.disarm();

    // ONLY after 100% AEAD + SHA-256 verification, Keystore save, and atomic vault publish succeed,
    // delete original if requested.
    let (original_deleted, original_delete_warning) =
        if let Some(mode) = options.effective_delete_mode() {
            match verify_single_file_unchanged(
                src,
                &initial_snapshot,
                file_stats.plaintext_bytes,
                options.cancel.as_deref(),
            ) {
                Ok(()) => {
                    delete_original_path(src, mode)?;
                    (true, None)
                }
                Err(warning) => (false, Some(warning)),
            }
        } else {
            (false, None)
        };

    Ok(EncryptResult {
        vault_id: folder_id,
        vault_path,
        layer_count: 2,
        file_count: 1,
        total_plaintext_bytes: file_stats.plaintext_bytes,
        original_deleted,
        original_delete_warning,
        deletion_snapshot: SourceSnapshot::File(initial_snapshot),
    })
}

/// Encrypts a directory recursively into a 3-layer `.ffen` (`File` -> `FolderContainer` -> `OuterWrapper`).
pub fn encrypt_folder(
    src: &Path,
    output_dir: &Path,
    keystore: &mut Keystore,
    options: &EncryptOptions,
    progress: Option<ProgressCallback>,
) -> Result<EncryptResult> {
    check_cancelled(&options.cancel)?;

    if !src.is_dir() || is_reparse_point_or_symlink(&fs::symlink_metadata(src)?) {
        return Err(FfenError::InvalidPath(format!(
            "Expected a directory: {}",
            src.display()
        )));
    }

    let root_name = extract_utf8_file_name(src)?;
    validate_single_name(&root_name)?;
    let safe_folder_name = sanitize_filename_stem(&root_name);

    // Step 1: Recursively scan directory for files and empty subdirectories.
    emit_progress(
        &progress,
        "scan",
        0,
        1,
        format!("Scanning directory: {root_name}"),
    );

    let mut discovered_files: Vec<(PathBuf, String, String)> = Vec::new();
    let mut candidate_dirs: Vec<(PathBuf, String)> = Vec::new();
    let mut non_empty_dirs: HashSet<PathBuf> = HashSet::new();
    let mut initial_snapshot: FolderSnapshot = FolderSnapshot::new();

    for entry in WalkDir::new(src) {
        check_cancelled(&options.cancel)?;
        let entry = entry?;
        let entry_path = entry.path();
        let rel = entry_path
            .strip_prefix(src)
            .map_err(|e| FfenError::InvalidPath(format!("Failed to compute relative path: {e}")))?;

        if rel.as_os_str().is_empty() {
            continue;
        }

        if let Some(parent) = entry_path.parent() {
            if parent != src && !non_empty_dirs.contains(parent) {
                non_empty_dirs.insert(parent.to_path_buf());
            }
        }

        let ft = entry.file_type();
        if is_reparse_point_or_symlink(&fs::symlink_metadata(entry_path)?) {
            return Err(FfenError::InvalidPath(
                "Source contains a link or reparse point".into(),
            ));
        }
        if ft.is_file() {
            let meta = entry.metadata()?;
            initial_snapshot.insert(
                rel.to_path_buf(),
                DirEntrySnapshot::File {
                    size: meta.len(),
                    modified: meta.modified().ok(),
                    sha256: hash_file_with_cancel(entry_path, options.cancel.as_deref())?,
                },
            );
            let rel_norm = normalize_relative_path(rel)?;
            let file_name = extract_utf8_file_name(entry_path)?;
            discovered_files.push((entry_path.to_path_buf(), rel_norm, file_name));
        } else if ft.is_dir() {
            initial_snapshot.insert(rel.to_path_buf(), DirEntrySnapshot::Dir);
            let rel_norm = normalize_relative_path(rel)?;
            candidate_dirs.push((entry_path.to_path_buf(), rel_norm));
        } else {
            return Err(FfenError::InvalidPath(format!(
                "Unsupported source entry: {}",
                entry_path.display()
            )));
        }
    }

    let mut empty_dirs: Vec<String> = candidate_dirs
        .into_iter()
        .filter(|(path, _)| !non_empty_dirs.contains(path))
        .map(|(_, rel_norm)| rel_norm)
        .collect();

    discovered_files.sort_by(|a, b| a.1.cmp(&b.1));
    empty_dirs.sort();

    emit_progress(
        &progress,
        "scan",
        1,
        1,
        format!(
            "Found {} file(s) and {} empty dir(s)",
            discovered_files.len(),
            empty_dirs.len()
        ),
    );

    check_cancelled(&options.cancel)?;

    // Step 2: Pre-create OuterWrapper (DEK_outer), Folder (DEK_1), and per-file (FEK_i) keys
    // in a single batch and persist once BEFORE any ciphertext is written.
    keystore.reserve_records(discovered_files.len() + 2);
    let mut generated_ids: Vec<Uuid> = Vec::with_capacity(discovered_files.len() + 2);

    let (outer_id, dek_outer_bytes) = keystore.generate_key_unsaved(
        KeyEntryKind::OuterWrapper,
        CipherSuite::XChaCha20Poly1305.as_str(),
        root_name.clone(),
        None,
        None,
    )?;
    generated_ids.push(outer_id);
    let dek_outer_key = Key256::from_bytes(*dek_outer_bytes);

    let (folder_id, dek_folder_bytes) = match keystore.generate_key_unsaved(
        KeyEntryKind::Folder,
        CipherSuite::Aes256Gcm.as_str(),
        root_name.clone(),
        None,
        Some(outer_id),
    ) {
        Ok(pair) => pair,
        Err(e) => {
            keystore.remove_records_unsaved(&generated_ids);
            return Err(e);
        }
    };
    generated_ids.push(folder_id);
    let dek_folder_key = Key256::from_bytes(*dek_folder_bytes);

    struct FileEncryptTask {
        abs_path: PathBuf,
        rel_path: String,
        file_id: Uuid,
        fek_key: Key256,
    }

    let mut file_tasks = Vec::with_capacity(discovered_files.len());
    for (abs_path, rel_path, file_name) in discovered_files {
        if let Err(e) = check_cancelled(&options.cancel) {
            keystore.remove_records_unsaved(&generated_ids);
            return Err(e);
        }
        let (file_id, fek_bytes) = match keystore.generate_key_unsaved(
            KeyEntryKind::File,
            CipherSuite::Aes256Gcm.as_str(),
            file_name,
            Some(rel_path.clone()),
            Some(folder_id),
        ) {
            Ok(pair) => pair,
            Err(e) => {
                keystore.remove_records_unsaved(&generated_ids);
                return Err(e);
            }
        };
        generated_ids.push(file_id);
        file_tasks.push(FileEncryptTask {
            abs_path,
            rel_path,
            file_id,
            fek_key: Key256::from_bytes(*fek_bytes),
        });
    }

    if let Err(e) = keystore.save() {
        keystore.remove_records_unsaved(&generated_ids);
        return Err(e);
    }

    let temp_dir = TempDirGuard::new("enc_folder")?;
    let inner_dir = temp_dir.path().join("inner");
    let outer_dir = temp_dir.path().join("outer");
    fs::create_dir_all(&inner_dir)?;
    fs::create_dir_all(&outer_dir)?;

    // Step 3: Layer 1 — Encrypt all files in parallel with rayon.
    check_cancelled(&options.cancel)?;
    let total_files = file_tasks.len() as u64;
    emit_progress(
        &progress,
        "layer1_files",
        0,
        total_files,
        format!("Encrypting {total_files} file(s)"),
    );

    let completed = AtomicU64::new(0);
    let throttle = ProgressThrottle::new();
    let inmem_used = AtomicU64::new(0);

    enum EncryptedPayload {
        Disk(PathBuf),
        Memory(Vec<u8>),
    }

    struct EncryptedFileOutput {
        file_id: Uuid,
        rel_path: String,
        enc_filename: String,
        payload: EncryptedPayload,
        nonce_hex: String,
        plaintext_bytes: u64,
        plaintext_sha256_hex: String,
    }

    let mut encrypted_files: Vec<EncryptedFileOutput> = file_tasks
        .into_par_iter()
        .map(|task| -> Result<EncryptedFileOutput> {
            check_cancelled(&options.cancel)?;

            let enc_filename = format!("{}.enc", task.file_id);
            let src_file = File::open(&task.abs_path)?;
            let src_len = src_file.metadata()?.len();

            let (stats, payload) = if src_len <= SMALL_FILE_INMEM_LIMIT
                && inmem_used.fetch_add(src_len + 256, Ordering::Relaxed) < INMEM_BUDGET_BYTES
            {
                let mut reader =
                    BufReader::with_capacity((src_len as usize).clamp(4096, 64 * 1024), src_file);
                let mut enc_buf = Vec::with_capacity(src_len as usize + 128);
                let stats = crypto::encrypt_stream_with_cancel(
                    &mut reader,
                    &mut enc_buf,
                    &task.fek_key,
                    CipherSuite::Aes256Gcm,
                    LayerKind::File,
                    task.file_id,
                    crypto::DEFAULT_CHUNK_SIZE,
                    |_| {},
                    options.cancel.as_deref(),
                )?;
                (stats, EncryptedPayload::Memory(enc_buf))
            } else {
                let enc_path = inner_dir.join(&enc_filename);
                let buf_cap = (src_len.min(1024 * 1024) as usize).clamp(8 * 1024, 1024 * 1024);
                let mut reader = BufReader::with_capacity(buf_cap, src_file);
                let mut writer = BufWriter::with_capacity(buf_cap, File::create(&enc_path)?);
                let stats = crypto::encrypt_stream_with_cancel(
                    &mut reader,
                    &mut writer,
                    &task.fek_key,
                    CipherSuite::Aes256Gcm,
                    LayerKind::File,
                    task.file_id,
                    crypto::DEFAULT_CHUNK_SIZE,
                    |_| {},
                    options.cancel.as_deref(),
                )?;
                writer.flush()?;
                (stats, EncryptedPayload::Disk(enc_path))
            };

            check_cancelled(&options.cancel)?;

            if let Some(DirEntrySnapshot::File { sha256, .. }) =
                initial_snapshot.get(Path::new(&task.rel_path))
            {
                if stats.plaintext_sha256 != *sha256 {
                    return Err(FfenError::IntegrityCheckFailed(
                        "Source changed during encryption; original retained".into(),
                    ));
                }
            }
            let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
            if progress.is_some() && throttle.should_emit(done, total_files) {
                emit_progress(
                    &progress,
                    "layer1_files",
                    done,
                    total_files,
                    format!("Encrypted {done}/{total_files}: {}", task.rel_path),
                );
            }

            Ok(EncryptedFileOutput {
                file_id: task.file_id,
                rel_path: task.rel_path,
                enc_filename,
                payload,
                nonce_hex: hex::encode(&stats.header.base_nonce),
                plaintext_bytes: stats.plaintext_bytes,
                plaintext_sha256_hex: hex::encode(stats.plaintext_sha256),
            })
        })
        .collect::<Result<Vec<_>>>()?;

    // Step 4: Layer 2 — Pack manifest.json + <file_uuid>.enc into folder.tar and encrypt with DEK_1.
    check_cancelled(&options.cancel)?;
    emit_progress(
        &progress,
        "layer2_container",
        0,
        1,
        "Packaging and encrypting folder container",
    );

    let mut total_plaintext_bytes: u64 = 0;
    let mut manifest_entries = Vec::with_capacity(encrypted_files.len());
    let mut tar_items: Vec<TarInput<'_>> = Vec::with_capacity(encrypted_files.len());
    let mut file_ids = Vec::with_capacity(encrypted_files.len());

    for item in &encrypted_files {
        total_plaintext_bytes = total_plaintext_bytes
            .checked_add(item.plaintext_bytes)
            .ok_or_else(|| FfenError::Other("Total plaintext byte count overflow".to_string()))?;
        manifest_entries.push(ManifestFileEntry {
            entry_id: item.file_id,
            enc_filename: item.enc_filename.clone(),
            rel_path: item.rel_path.clone(),
            plaintext_size: item.plaintext_bytes,
            plaintext_sha256: item.plaintext_sha256_hex.clone(),
        });
        match &item.payload {
            EncryptedPayload::Disk(path) => {
                tar_items.push(TarInput::Disk(path.as_path(), item.enc_filename.as_str()));
            }
            EncryptedPayload::Memory(bytes) => {
                tar_items.push(TarInput::Memory(
                    bytes.as_slice(),
                    item.enc_filename.as_str(),
                ));
            }
        }
        file_ids.push(item.file_id);
    }

    let folder_manifest = FolderManifest {
        version: MANIFEST_VERSION,
        root_name: root_name.clone(),
        is_single_file: false,
        entries: manifest_entries,
        empty_dirs,
    };

    check_cancelled(&options.cancel)?;

    let inner_vault_filename = format!("{folder_id}.ffen");
    let inner_vault_path = outer_dir.join(&inner_vault_filename);
    let folder_stats = pack_and_encrypt_tar(
        &inner_vault_path,
        FOLDER_MANIFEST_FILENAME,
        &folder_manifest,
        &tar_items,
        &dek_folder_key,
        CipherSuite::Aes256Gcm,
        LayerKind::FolderContainer,
        folder_id,
        options.cancel.as_deref(),
    )?;
    // Release in-memory Layer 1 buffers promptly before Layer 3 and verification.
    drop(tar_items);
    for item in &mut encrypted_files {
        if let EncryptedPayload::Memory(buf) = &mut item.payload {
            *buf = Vec::new();
        }
    }

    emit_progress(
        &progress,
        "layer2_container",
        1,
        1,
        "Encrypted folder container",
    );

    // Step 5: Layer 3 — Stream outer_manifest.json + <folder_uuid>.ffen tar directly into DEK_outer.
    check_cancelled(&options.cancel)?;
    emit_progress(
        &progress,
        "layer3_outer",
        0,
        1,
        "Packaging and encrypting outer wrapper",
    );

    let outer_manifest = OuterManifest {
        version: MANIFEST_VERSION,
        inner_vault_id: folder_id,
        inner_vault_filename: inner_vault_filename.clone(),
        root_name: root_name.clone(),
    };

    check_cancelled(&options.cancel)?;
    create_output_dir(output_dir)?;
    let short_id = short_uuid(outer_id);
    let vault_path = output_dir.join(format!("{safe_folder_name}_{short_id}.ffen"));
    let mut tmp_vault = TempFileGuard::new(output_dir.join(format!(
        ".{safe_folder_name}_{short_id}.{}.ffen.tmp",
        Uuid::new_v4()
    )));

    let outer_stats = pack_and_encrypt_tar(
        tmp_vault.path(),
        OUTER_MANIFEST_FILENAME,
        &outer_manifest,
        &[TarInput::Disk(
            inner_vault_path.as_path(),
            inner_vault_filename.as_str(),
        )],
        &dek_outer_key,
        CipherSuite::XChaCha20Poly1305,
        LayerKind::OuterWrapper,
        outer_id,
        options.cancel.as_deref(),
    )
    .map_err(|e| attach_output_path_context(e, &vault_path))?;

    emit_progress(&progress, "layer3_outer", 1, 1, "Encrypted outer wrapper");

    // Step 6: Integrity verification of the temp .ffen file before publishing.
    check_cancelled(&options.cancel)?;
    emit_progress(&progress, "verify", 0, 1, "Verifying vault integrity");

    verify_encrypted_vault(
        tmp_vault.path(),
        &dek_outer_key,
        outer_id,
        &outer_stats,
        options.cancel.as_deref(),
    )?;

    emit_progress(&progress, "verify", 1, 1, "Vault integrity verified");

    // Check cancellation before updating keystore and publishing.
    check_cancelled(&options.cancel)?;

    // Step 7: Update all Keystore records in a single batch and persist durably before publishing & deleting original.
    let file_count = encrypted_files.len();
    for item in encrypted_files {
        keystore.update_record_unsaved(
            item.file_id,
            item.nonce_hex,
            item.plaintext_sha256_hex,
            None,
            Vec::new(),
        )?;
    }

    keystore.update_record_unsaved(
        folder_id,
        hex::encode(&folder_stats.header.base_nonce),
        hex::encode(folder_stats.plaintext_sha256),
        None,
        file_ids,
    )?;

    keystore.update_record_unsaved(
        outer_id,
        hex::encode(&outer_stats.header.base_nonce),
        hex::encode(outer_stats.plaintext_sha256),
        Some(vault_path.to_string_lossy().into_owned()),
        vec![folder_id],
    )?;

    keystore.save()?;

    check_cancelled(&options.cancel)?;
    crate::secure_fs::publish_new(tmp_vault.path(), &vault_path)
        .map_err(|e| attach_output_path_context(FfenError::Io(e), &vault_path))?;
    tmp_vault.disarm();

    // Step 8: ONLY after 100% AEAD + SHA-256 verification, Keystore save, and atomic vault publish succeed,
    // delete original if requested.
    let (original_deleted, original_delete_warning) =
        if let Some(mode) = options.effective_delete_mode() {
            match verify_folder_unchanged(src, &initial_snapshot, options.cancel.as_deref()) {
                Ok(()) => {
                    delete_original_path(src, mode)?;
                    (true, None)
                }
                Err(warning) => (false, Some(warning)),
            }
        } else {
            (false, None)
        };

    Ok(EncryptResult {
        vault_id: outer_id,
        vault_path,
        layer_count: 3,
        file_count,
        total_plaintext_bytes,
        original_deleted,
        original_delete_warning,
        deletion_snapshot: SourceSnapshot::Folder(initial_snapshot),
    })
}

/// Decrypts a `.ffen` file (either a 2-layer `FolderContainer` or a 3-layer `OuterWrapper`)
/// into `output_dir`, verifying all AEAD tags and per-file SHA-256 digests before committing output.
pub fn decrypt_vault(
    vault_path: &Path,
    output_dir: &Path,
    keystore: &Keystore,
    progress: Option<ProgressCallback>,
) -> Result<DecryptResult> {
    decrypt_vault_with_cancel(vault_path, output_dir, keystore, progress, None)
}

/// Inspects a `.ffen` vault's manifest and returns the list of contained files and metadata
/// without decrypting individual Layer 1 files.
pub fn inspect_vault(vault_path: &Path, keystore: &Keystore) -> Result<VaultInspection> {
    inspect_vault_with_cancel(vault_path, keystore, None)
}

pub(crate) fn inspect_vault_with_cancel(
    vault_path: &Path,
    keystore: &Keystore,
    cancel: Option<&AtomicBool>,
) -> Result<VaultInspection> {
    if !vault_path.is_file() {
        return Err(FfenError::InvalidPath(format!(
            "Vault file does not exist: {}",
            vault_path.display()
        )));
    }

    let header = crypto::read_evault_header(vault_path)?;
    let temp_dir = TempDirGuard::new("inspect")?;

    let (container_path, layer_count) = match header.layer_kind {
        LayerKind::OuterWrapper => {
            let dek_outer_bytes = keystore.get_key(header.entry_id)?;
            let dek_outer_key = Key256::from_bytes(*dek_outer_bytes);

            let outer_unpacked_dir = temp_dir.path().join("outer_unpacked");
            let _ = decrypt_and_unpack_tar_flat(
                vault_path,
                &outer_unpacked_dir,
                &dek_outer_key,
                false,
                cancel,
            )?;

            let outer_manifest_bytes = fs::read(outer_unpacked_dir.join(OUTER_MANIFEST_FILENAME))
                .map_err(|e| {
                FfenError::InvalidFormat(format!(
                    "Missing or unreadable {OUTER_MANIFEST_FILENAME}: {e}"
                ))
            })?;
            let outer_manifest: OuterManifest = serde_json::from_slice(&outer_manifest_bytes)?;
            if outer_manifest.version != MANIFEST_VERSION {
                return Err(FfenError::InvalidFormat(format!(
                    "Unsupported outer manifest version: {}",
                    outer_manifest.version
                )));
            }
            validate_single_name(&outer_manifest.root_name)?;
            validate_single_name(&outer_manifest.inner_vault_filename)?;

            let inner_vault_path = outer_unpacked_dir.join(&outer_manifest.inner_vault_filename);
            if !inner_vault_path.is_file() {
                return Err(FfenError::InvalidFormat(format!(
                    "Inner vault file '{}' missing from outer wrapper",
                    outer_manifest.inner_vault_filename
                )));
            }
            (inner_vault_path, 3u8)
        }
        LayerKind::FolderContainer => (vault_path.to_path_buf(), 2u8),
        LayerKind::File => {
            return Err(FfenError::InvalidFormat(
                "Cannot inspect a raw File layer directly as a vault".to_string(),
            ));
        }
    };

    let container_header = crypto::read_evault_header(&container_path)?;
    let dek_bytes = keystore.get_key(container_header.entry_id)?;
    let dek_key = Key256::from_bytes(*dek_bytes);

    let inner_unpacked_dir = temp_dir.path().join("inner_unpacked");
    let mut unpacked_inmem =
        decrypt_and_unpack_tar_flat(&container_path, &inner_unpacked_dir, &dek_key, true, cancel)?;

    let manifest_bytes = if let Some(bytes) = unpacked_inmem.remove(FOLDER_MANIFEST_FILENAME) {
        bytes
    } else {
        fs::read(inner_unpacked_dir.join(FOLDER_MANIFEST_FILENAME)).map_err(|e| {
            FfenError::InvalidFormat(format!(
                "Missing or unreadable {FOLDER_MANIFEST_FILENAME}: {e}"
            ))
        })?
    };
    let manifest: FolderManifest = serde_json::from_slice(&manifest_bytes)?;
    if manifest.version != MANIFEST_VERSION {
        return Err(FfenError::InvalidFormat(format!(
            "Unsupported folder manifest version: {}",
            manifest.version
        )));
    }
    validate_single_name(&manifest.root_name)?;

    let entries = manifest
        .entries
        .into_iter()
        .map(|e| VaultEntryInfo {
            rel_path: e.rel_path,
            plaintext_size: e.plaintext_size,
        })
        .collect();

    Ok(VaultInspection {
        vault_id: header.entry_id,
        root_name: manifest.root_name,
        is_single_file: manifest.is_single_file,
        layer_count,
        entries,
        empty_dirs: manifest.empty_dirs,
    })
}

/// Decrypts only the specified `selected_rel_paths` from a `.ffen` vault into `output_dir`.
pub fn decrypt_vault_selected(
    vault_path: &Path,
    output_dir: &Path,
    keystore: &Keystore,
    selected_rel_paths: &[String],
    progress: Option<ProgressCallback>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<DecryptResult> {
    if selected_rel_paths.is_empty() {
        return Err(FfenError::InvalidPath(
            "No files selected for partial decryption".to_string(),
        ));
    }
    let filter: HashSet<&str> = selected_rel_paths.iter().map(String::as_str).collect();
    decrypt_vault_internal(
        vault_path,
        output_dir,
        keystore,
        Some(&filter),
        progress,
        cancel,
    )
}

/// Decrypts a `.ffen` file with optional cooperative cancellation support.
///
/// If cancelled at any stage before final output commit, the temporary staging directory is
/// cleaned up automatically by `TempDirGuard` and `output_dir` remains untouched.
pub fn decrypt_vault_with_cancel(
    vault_path: &Path,
    output_dir: &Path,
    keystore: &Keystore,
    progress: Option<ProgressCallback>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<DecryptResult> {
    decrypt_vault_internal(vault_path, output_dir, keystore, None, progress, cancel)
}

fn decrypt_vault_internal(
    vault_path: &Path,
    output_dir: &Path,
    keystore: &Keystore,
    selected_rel_paths: Option<&HashSet<&str>>,
    progress: Option<ProgressCallback>,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<DecryptResult> {
    check_cancelled(&cancel)?;

    if !vault_path.is_file() {
        return Err(FfenError::InvalidPath(format!(
            "Vault file does not exist: {}",
            vault_path.display()
        )));
    }

    let header = crypto::read_evault_header(vault_path)?;
    let _output_guard = CreatedOutputGuard(if output_dir.exists() {
        None
    } else {
        Some(output_dir.to_path_buf())
    });
    create_output_dir(output_dir)?;
    let temp_dir = TempDirGuard::new_in(output_dir)?;

    match header.layer_kind {
        LayerKind::OuterWrapper => {
            check_cancelled(&cancel)?;
            emit_progress(
                &progress,
                "decrypt_outer",
                0,
                1,
                "Decrypting outer wrapper layer",
            );

            let dek_outer_bytes = keystore.get_key(header.entry_id)?;
            let dek_outer_key = Key256::from_bytes(*dek_outer_bytes);

            let outer_unpacked_dir = temp_dir.path().join("outer_unpacked");
            let _outer_inmem = decrypt_and_unpack_tar_flat(
                vault_path,
                &outer_unpacked_dir,
                &dek_outer_key,
                false,
             cancel.as_deref())?;

            check_cancelled(&cancel)?;

            let outer_manifest_path = outer_unpacked_dir.join(OUTER_MANIFEST_FILENAME);
            let outer_manifest_bytes = fs::read(&outer_manifest_path).map_err(|e| {
                FfenError::InvalidFormat(format!(
                    "Missing or unreadable {OUTER_MANIFEST_FILENAME}: {e}"
                ))
            })?;
            let outer_manifest: OuterManifest = serde_json::from_slice(&outer_manifest_bytes)?;

            if outer_manifest.version != MANIFEST_VERSION {
                return Err(FfenError::InvalidFormat(format!(
                    "Unsupported outer manifest version: {}",
                    outer_manifest.version
                )));
            }
            validate_single_name(&outer_manifest.root_name)?;
            validate_single_name(&outer_manifest.inner_vault_filename)?;

            let inner_vault_path = outer_unpacked_dir.join(&outer_manifest.inner_vault_filename);
            if !inner_vault_path.is_file() {
                return Err(FfenError::InvalidFormat(format!(
                    "Inner vault file '{}' missing from outer wrapper",
                    outer_manifest.inner_vault_filename
                )));
            }

            let inner_header = crypto::read_evault_header(&inner_vault_path)?;
            if inner_header.layer_kind != LayerKind::FolderContainer {
                return Err(FfenError::InvalidFormat(format!(
                    "Expected FolderContainer inside OuterWrapper, found {:?}",
                    inner_header.layer_kind
                )));
            }
            if inner_header.entry_id != outer_manifest.inner_vault_id {
                return Err(FfenError::IntegrityCheckFailed(format!(
                    "Inner vault ID mismatch: header has {}, manifest expects {}",
                    inner_header.entry_id, outer_manifest.inner_vault_id
                )));
            }

            emit_progress(
                &progress,
                "decrypt_outer",
                1,
                1,
                "Decrypted outer wrapper layer",
            );

            let ctx = DecryptContext {
                temp_root: temp_dir.path(),
                output_dir,
                keystore,
                top_vault_id: header.entry_id,
                layer_count: 3,
                selected_rel_paths,
                progress: &progress,
                cancel: &cancel,
            };
            decrypt_folder_container(&inner_vault_path, &ctx)
        }
        LayerKind::FolderContainer => {
            let ctx = DecryptContext {
                temp_root: temp_dir.path(),
                output_dir,
                keystore,
                top_vault_id: header.entry_id,
                layer_count: 2,
                selected_rel_paths,
                progress: &progress,
                cancel: &cancel,
            };
            decrypt_folder_container(vault_path, &ctx)
        }
        LayerKind::File => Err(FfenError::InvalidFormat(
            "Cannot decrypt a raw File layer directly as a vault; expected FolderContainer or OuterWrapper"
                .to_string(),
        )),
    }
}

struct DecryptContext<'a> {
    temp_root: &'a Path,
    output_dir: &'a Path,
    keystore: &'a Keystore,
    top_vault_id: Uuid,
    layer_count: u8,
    selected_rel_paths: Option<&'a HashSet<&'a str>>,
    progress: &'a Option<ProgressCallback>,
    cancel: &'a Option<Arc<AtomicBool>>,
}

/// Shared helper to decrypt a Layer 2 `FolderContainer` and all inner Layer 1 `File` entries.
///
/// All files are decrypted and SHA-256 verified in a temporary staging directory before any
/// files are written to `output_dir`, preventing partial/corrupted output on failure.
fn decrypt_folder_container(
    container_path: &Path,
    ctx: &DecryptContext<'_>,
) -> Result<DecryptResult> {
    check_cancelled(ctx.cancel)?;

    emit_progress(
        ctx.progress,
        "decrypt_container",
        0,
        1,
        "Decrypting folder container",
    );

    let container_header = crypto::read_evault_header(container_path)?;
    let dek_bytes = ctx.keystore.get_key(container_header.entry_id)?;
    let dek_key = Key256::from_bytes(*dek_bytes);

    let inner_unpacked_dir = ctx.temp_root.join("inner_unpacked");
    let mut unpacked_inmem = decrypt_and_unpack_tar_flat(
        container_path,
        &inner_unpacked_dir,
        &dek_key,
        true,
        ctx.cancel.as_deref(),
    )?;

    check_cancelled(ctx.cancel)?;

    let manifest_bytes = if let Some(bytes) = unpacked_inmem.remove(FOLDER_MANIFEST_FILENAME) {
        bytes
    } else {
        let manifest_path = inner_unpacked_dir.join(FOLDER_MANIFEST_FILENAME);
        fs::read(&manifest_path).map_err(|e| {
            FfenError::InvalidFormat(format!(
                "Missing or unreadable {FOLDER_MANIFEST_FILENAME}: {e}"
            ))
        })?
    };
    let manifest: FolderManifest = serde_json::from_slice(&manifest_bytes)?;

    if manifest.version != MANIFEST_VERSION {
        return Err(FfenError::InvalidFormat(format!(
            "Unsupported folder manifest version: {}",
            manifest.version
        )));
    }
    validate_single_name(&manifest.root_name)?;

    if manifest.is_single_file && manifest.entries.len() != 1 {
        return Err(FfenError::InvalidFormat(format!(
            "Single-file vault manifest must contain exactly 1 entry, found {}",
            manifest.entries.len()
        )));
    }

    // Validate all empty_dirs and entry paths against path traversal BEFORE writing anything.
    // For partial decryption (`selected_rel_paths.is_some()`), skip recreating unrelated empty dirs.
    let mut validated_empty_dirs = Vec::new();
    if ctx.selected_rel_paths.is_none() {
        validated_empty_dirs.reserve(manifest.empty_dirs.len());
        for dir_rel in &manifest.empty_dirs {
            validated_empty_dirs.push(validate_relative_path(dir_rel)?);
        }
    }

    enum EncryptedSource {
        Disk(PathBuf),
        Memory(Vec<u8>),
    }

    struct FileDecryptTask {
        entry_id: Uuid,
        source: EncryptedSource,
        rel_path_str: String,
        staged_path: PathBuf,
        expected_size: u64,
        expected_sha256: String,
        fek_key: Key256,
    }

    let staged_root = ctx.temp_root.join("staged");
    fs::create_dir_all(&staged_root)?;
    let mut created_staged_dirs: HashSet<PathBuf> = HashSet::new();
    created_staged_dirs.insert(staged_root.clone());

    let mut tasks = Vec::with_capacity(manifest.entries.len());
    let mut seen_rel_paths_lower: HashSet<String> = HashSet::with_capacity(manifest.entries.len());
    for entry in manifest.entries {
        check_cancelled(ctx.cancel)?;
        if let Some(selected) = ctx.selected_rel_paths {
            if !selected.contains(entry.rel_path.as_str()) {
                continue;
            }
        }
        validate_single_name(&entry.enc_filename)?;
        let rel_path_buf = validate_relative_path(&entry.rel_path)?;
        let rel_lower = entry.rel_path.to_ascii_lowercase();
        if !seen_rel_paths_lower.insert(rel_lower) {
            return Err(FfenError::InvalidPath(format!(
                "Duplicate or case-colliding path in manifest: '{}'",
                entry.rel_path
            )));
        }

        let source = if let Some(bytes) = unpacked_inmem.remove(&entry.enc_filename) {
            EncryptedSource::Memory(bytes)
        } else {
            let enc_path = inner_unpacked_dir.join(&entry.enc_filename);
            if !enc_path.is_file() {
                return Err(FfenError::InvalidFormat(format!(
                    "Encrypted file '{}' referenced in manifest is missing",
                    entry.enc_filename
                )));
            }
            EncryptedSource::Disk(enc_path)
        };

        let staged_path = if manifest.is_single_file {
            staged_root.join(&manifest.root_name)
        } else {
            staged_root.join(&manifest.root_name).join(&rel_path_buf)
        };

        if let Some(parent) = staged_path.parent() {
            if !created_staged_dirs.contains(parent) {
                fs::create_dir_all(parent)?;
                created_staged_dirs.insert(parent.to_path_buf());
            }
        }

        let fek_bytes = ctx.keystore.get_key(entry.entry_id)?;
        let fek_key = Key256::from_bytes(*fek_bytes);

        tasks.push(FileDecryptTask {
            entry_id: entry.entry_id,
            source,
            rel_path_str: entry.rel_path,
            staged_path,
            expected_size: entry.plaintext_size,
            expected_sha256: entry.plaintext_sha256,
            fek_key,
        });
    }

    if ctx.selected_rel_paths.is_some() && tasks.is_empty() {
        return Err(FfenError::InvalidPath(
            "No selected files matched entries in vault".to_string(),
        ));
    }

    emit_progress(
        ctx.progress,
        "decrypt_container",
        1,
        1,
        "Decrypted folder container",
    );

    // Decrypt all inner files in parallel with rayon and verify SHA-256 against manifest.
    check_cancelled(ctx.cancel)?;
    let total_files = tasks.len() as u64;
    emit_progress(
        ctx.progress,
        "decrypt_files",
        0,
        total_files,
        format!("Decrypting {total_files} file(s)"),
    );

    let completed = AtomicU64::new(0);
    let throttle = ProgressThrottle::new();

    let decrypted_sizes: Vec<u64> = tasks
        .par_iter()
        .map(|task| -> Result<u64> {
            check_cancelled(ctx.cancel)?;

            let dec_stats = match &task.source {
                EncryptedSource::Memory(bytes) => {
                    let mut reader = Cursor::new(bytes.as_slice());
                    let mut writer = create_private_file(&task.staged_path)?;
                    crypto::decrypt_stream_with_cancel(
                        &mut reader,
                        &mut writer,
                        &task.fek_key,
                        |_| {},
                        ctx.cancel.as_deref(),
                    )?
                }
                EncryptedSource::Disk(enc_path) => crypto::decrypt_file_with_cancel(
                    enc_path,
                    &task.staged_path,
                    &task.fek_key,
                    ctx.cancel.as_deref(),
                )?,
            };

            check_cancelled(ctx.cancel)?;

            if dec_stats.header.layer_kind != LayerKind::File {
                return Err(FfenError::InvalidFormat(format!(
                    "Expected File layer for '{}', found {:?}",
                    task.rel_path_str, dec_stats.header.layer_kind
                )));
            }
            if dec_stats.header.entry_id != task.entry_id {
                return Err(FfenError::IntegrityCheckFailed(format!(
                    "Entry ID mismatch for '{}': header has {}, manifest expects {}",
                    task.rel_path_str, dec_stats.header.entry_id, task.entry_id
                )));
            }

            let actual_sha256 = hex::encode(dec_stats.plaintext_sha256);
            if actual_sha256 != task.expected_sha256 {
                return Err(FfenError::IntegrityCheckFailed(format!(
                    "SHA-256 mismatch for '{}': expected {}, got {}",
                    task.rel_path_str, task.expected_sha256, actual_sha256
                )));
            }
            if dec_stats.plaintext_bytes != task.expected_size {
                return Err(FfenError::IntegrityCheckFailed(format!(
                    "Plaintext size mismatch for '{}': expected {}, got {}",
                    task.rel_path_str, task.expected_size, dec_stats.plaintext_bytes
                )));
            }

            let done = completed.fetch_add(1, Ordering::Relaxed) + 1;
            if ctx.progress.is_some() && throttle.should_emit(done, total_files) {
                emit_progress(
                    ctx.progress,
                    "decrypt_files",
                    done,
                    total_files,
                    format!("Decrypted {done}/{total_files}: {}", task.rel_path_str),
                );
            }

            Ok(dec_stats.plaintext_bytes)
        })
        .collect::<Result<Vec<_>>>()?;

    let mut total_plaintext_bytes: u64 = 0;
    for sz in decrypted_sizes {
        total_plaintext_bytes = total_plaintext_bytes
            .checked_add(sz)
            .ok_or_else(|| FfenError::Other("Total plaintext byte count overflow".to_string()))?;
    }

    // Check cancellation one final time before committing to output_dir.
    check_cancelled(ctx.cancel)?;

    // All files verified 100%; now commit from staging to output_dir.
    create_output_dir(ctx.output_dir)?;

    let output_path = ctx.output_dir.join(&manifest.root_name);
    let staged_path = staged_root.join(&manifest.root_name);
    if !manifest.is_single_file {
        fs::create_dir_all(&staged_path)?;
        for empty_dir in &validated_empty_dirs {
            fs::create_dir_all(staged_path.join(empty_dir))?;
        }
    }
    // All staged plaintext must be durable before a single no-replace publication.
    for task in &tasks {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&task.staged_path)?
            .sync_all()?;
    }
    check_cancelled(ctx.cancel)?;
    crate::secure_fs::publish_new(&staged_path, &output_path)?;

    Ok(DecryptResult {
        vault_id: ctx.top_vault_id,
        output_path,
        layer_count: ctx.layer_count,
        file_count: tasks.len(),
        total_plaintext_bytes,
    })
}

// ---------------------------------------------------------------------------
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

struct PipeInner {
    buf: Vec<u8>,
    head: usize,
    len: usize,
    writer_closed: bool,
    reader_closed: bool,
}

struct PipeShared {
    inner: Mutex<PipeInner>,
    not_empty: Condvar,
    not_full: Condvar,
}

struct PipeWriter {
    shared: Arc<PipeShared>,
}

struct PipeReader {
    shared: Arc<PipeShared>,
}

fn memory_pipe(capacity: usize) -> (PipeWriter, PipeReader) {
    let shared = Arc::new(PipeShared {
        inner: Mutex::new(PipeInner {
            buf: vec![0u8; capacity.max(4096)],
            head: 0,
            len: 0,
            writer_closed: false,
            reader_closed: false,
        }),
        not_empty: Condvar::new(),
        not_full: Condvar::new(),
    });
    (
        PipeWriter {
            shared: Arc::clone(&shared),
        },
        PipeReader { shared },
    )
}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        let cap = inner.buf.len();
        while inner.len == cap && !inner.reader_closed {
            inner = self
                .shared
                .not_full
                .wait(inner)
                .unwrap_or_else(|e| e.into_inner());
        }
        if inner.reader_closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "streaming pipe reader closed",
            ));
        }

        let free = cap - inner.len;
        let to_write = buf.len().min(free);
        let tail = (inner.head + inner.len) % cap;
        let first = to_write.min(cap - tail);
        inner.buf[tail..tail + first].copy_from_slice(&buf[..first]);
        let second = to_write - first;
        if second > 0 {
            inner.buf[..second].copy_from_slice(&buf[first..to_write]);
        }
        inner.len += to_write;
        self.shared.not_empty.notify_one();
        Ok(to_write)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.writer_closed = true;
        self.shared.not_empty.notify_all();
    }
}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        while inner.len == 0 && !inner.writer_closed {
            inner = self
                .shared
                .not_empty
                .wait(inner)
                .unwrap_or_else(|e| e.into_inner());
        }
        if inner.len == 0 {
            return Ok(0);
        }

        let cap = inner.buf.len();
        let to_read = buf.len().min(inner.len);
        let head = inner.head;
        let first = to_read.min(cap - head);
        buf[..first].copy_from_slice(&inner.buf[head..head + first]);
        let second = to_read - first;
        if second > 0 {
            buf[first..to_read].copy_from_slice(&inner.buf[..second]);
        }
        inner.head = (head + to_read) % cap;
        inner.len -= to_read;
        self.shared.not_full.notify_one();
        Ok(to_read)
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        let mut inner = self.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.reader_closed = true;
        self.shared.not_full.notify_all();
    }
}

fn is_broken_pipe_error(err: &FfenError) -> bool {
    matches!(err, FfenError::Io(e) if e.kind() == io::ErrorKind::BrokenPipe)
}

enum TarInput<'a> {
    Disk(&'a Path, &'a str),
    Memory(&'a [u8], &'a str),
}

/// Streams a tar archive containing `manifest_name` and `files` directly into
/// `crypto::encrypt_stream` without writing an intermediate `.tar` file to disk.
#[allow(clippy::too_many_arguments)]
fn pack_and_encrypt_tar<M: Serialize>(
    dst_path: &Path,
    manifest_name: &str,
    manifest: &M,
    files: &[TarInput<'_>],
    key: &Key256,
    cipher: CipherSuite,
    layer_kind: LayerKind,
    entry_id: Uuid,
    cancel: Option<&AtomicBool>,
) -> Result<crypto::EncryptStats> {
    let manifest_bytes = serde_json::to_vec_pretty(manifest)?;
    let mut dst_writer = BufWriter::with_capacity(256 * 1024, create_private_file(dst_path)?);
    let (pipe_writer, mut pipe_reader) = memory_pipe(STREAM_PIPE_CAPACITY);

    let (tar_res, enc_res) = std::thread::scope(|s| {
        let tar_handle = s.spawn(move || -> Result<()> {
            // Buffer small tar header/padding writes to reduce pipe mutex & condvar contention.
            let mut builder = tar::Builder::new(BufWriter::with_capacity(64 * 1024, pipe_writer));

            let mut header = tar::Header::new_gnu();
            header.set_size(manifest_bytes.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();

            builder
                .append_data(&mut header, manifest_name, manifest_bytes.as_slice())
                .map_err(|e| {
                    FfenError::Archive(format!("Failed to append {manifest_name} to tar: {e}"))
                })?;

            for item in files {
                match item {
                    TarInput::Disk(disk_path, tar_name) => {
                        builder
                            .append_path_with_name(disk_path, tar_name)
                            .map_err(|e| {
                                FfenError::Archive(format!(
                                    "Failed to append '{tar_name}' to tar: {e}"
                                ))
                            })?;
                    }
                    TarInput::Memory(bytes, tar_name) => {
                        let mut entry_header = tar::Header::new_gnu();
                        entry_header.set_size(bytes.len() as u64);
                        entry_header.set_mode(0o644);
                        entry_header.set_entry_type(tar::EntryType::Regular);
                        entry_header.set_cksum();
                        builder
                            .append_data(&mut entry_header, tar_name, *bytes)
                            .map_err(|e| {
                                FfenError::Archive(format!(
                                    "Failed to append '{tar_name}' to tar: {e}"
                                ))
                            })?;
                    }
                }
            }

            let mut writer = builder
                .into_inner()
                .map_err(|e| FfenError::Archive(format!("Failed to finalize tar archive: {e}")))?;
            writer.flush()?;
            Ok(())
        });

        let enc_res = crypto::encrypt_stream_with_cancel(
            &mut pipe_reader,
            &mut dst_writer,
            key,
            cipher,
            layer_kind,
            entry_id,
            crypto::DEFAULT_CHUNK_SIZE,
            |_| {},
            cancel,
        );
        // Drop reader before joining so a consumer error unblocks the producer immediately.
        drop(pipe_reader);

        let tar_res = tar_handle.join().unwrap_or_else(|_| {
            Err(FfenError::Archive(
                "Tar packing thread panicked".to_string(),
            ))
        });
        (tar_res, enc_res)
    });

    let stats = match (enc_res, tar_res) {
        (Ok(stats), Ok(())) => stats,
        (Err(enc_err), _) => return Err(enc_err),
        (Ok(_), Err(tar_err)) => return Err(tar_err),
    };
    dst_writer.flush()?;
    let dst_file = dst_writer
        .into_inner()
        .map_err(|e| FfenError::Io(e.into_error()))?;
    dst_file.sync_all()?;
    Ok(stats)
}

/// Streams `crypto::decrypt_stream` directly into a flat tar unpacker without writing an
/// intermediate `.tar` file to disk. Every AEAD chunk is authenticated before any bytes reach
/// the unpacker, and disk output is written only inside the temporary staging directory `dst_dir`.
///
/// When `allow_inmem` is `true`, small entries (up to `SMALL_FILE_INMEM_LIMIT` each, capped at
/// `INMEM_BUDGET_BYTES` total) are returned in the `HashMap` to avoid thousands of temp file
/// create/open/delete syscalls.
fn decrypt_and_unpack_tar_flat(
    vault_path: &Path,
    dst_dir: &Path,
    key: &Key256,
    allow_inmem: bool,
    cancel: Option<&AtomicBool>,
) -> Result<HashMap<String, Vec<u8>>> {
    fs::create_dir_all(dst_dir)?;
    let mut src_reader = BufReader::with_capacity(256 * 1024, File::open(vault_path)?);
    let (mut pipe_writer, pipe_reader) = memory_pipe(STREAM_PIPE_CAPACITY);

    let (dec_res, unpack_res) = std::thread::scope(|s| {
        let dec_handle = s.spawn(move || -> Result<()> {
            crypto::decrypt_stream_with_cancel(
                &mut src_reader,
                &mut pipe_writer,
                key,
                |_| {},
                cancel,
            )?;
            pipe_writer.flush()?;
            Ok(())
        });

        // Buffer small 512-byte tar header reads to reduce pipe mutex & condvar contention.
        let mut buf_pipe_reader = BufReader::with_capacity(64 * 1024, pipe_reader);
        let unpack_res = unpack_tar_flat_reader(&mut buf_pipe_reader, dst_dir, allow_inmem);
        // Drop reader before joining so an unpack error unblocks decrypt_stream immediately.
        drop(buf_pipe_reader);

        let dec_res = dec_handle
            .join()
            .unwrap_or_else(|_| Err(FfenError::Crypto("Decryption thread panicked".to_string())));
        (dec_res, unpack_res)
    });

    match (dec_res, unpack_res) {
        (Ok(()), Ok(inmem)) => Ok(inmem),
        (Err(dec_err), Err(unpack_err)) if is_broken_pipe_error(&dec_err) => Err(unpack_err),
        (Err(dec_err), _) => Err(dec_err),
        (Ok(()), Err(unpack_err)) => Err(unpack_err),
    }
}

/// Unpacks a flat tar archive stream (containing only single-level regular files such as manifests
/// and UUID-named `.enc`/`.ffen` files) into `dst_dir` (or in-memory for small entries when
/// `allow_inmem` is `true`), rejecting any path traversal or nested paths.
fn unpack_tar_flat_reader<R: Read>(
    reader: &mut R,
    dst_dir: &Path,
    allow_inmem: bool,
) -> Result<HashMap<String, Vec<u8>>> {
    let mut archive = tar::Archive::new(reader);
    let mut copy_buf = vec![0u8; 256 * 1024];
    let mut in_memory: HashMap<String, Vec<u8>> = HashMap::new();
    let mut seen_entries_lower: HashSet<String> = HashSet::new();
    let mut entry_count: usize = 0;
    let mut inmem_used: u64 = 0;

    for entry_res in archive
        .entries()
        .map_err(|e| FfenError::Archive(format!("Failed to read tar entries: {e}")))?
    {
        entry_count = entry_count.saturating_add(1);
        if entry_count > MAX_ARCHIVE_ENTRIES {
            return Err(FfenError::Archive(format!(
                "Vault tar archive exceeds maximum allowed entries ({MAX_ARCHIVE_ENTRIES})"
            )));
        }

        let mut entry =
            entry_res.map_err(|e| FfenError::Archive(format!("Failed to read tar entry: {e}")))?;

        if !entry.header().entry_type().is_file() {
            return Err(FfenError::Archive(
                "Unexpected non-regular file entry inside vault tar archive".to_string(),
            ));
        }

        let entry_size = entry.header().size().unwrap_or(u64::MAX);
        let entry_path = entry
            .path()
            .map_err(|e| FfenError::Archive(format!("Invalid tar entry path: {e}")))?;
        let name = entry_path.to_str().ok_or_else(|| {
            FfenError::Archive("Non-UTF-8 entry name inside vault tar archive".to_string())
        })?;
        validate_single_name(name)?;
        if !seen_entries_lower.insert(name.to_ascii_lowercase()) {
            return Err(FfenError::Archive(format!(
                "Duplicate or case-colliding entry '{name}' inside vault tar archive"
            )));
        }

        if allow_inmem
            && entry_size <= SMALL_FILE_INMEM_LIMIT + 1024
            && inmem_used.saturating_add(entry_size) <= INMEM_BUDGET_BYTES
        {
            let name_owned = name.to_string();
            let mut buf = Vec::with_capacity(entry_size as usize);
            entry.read_to_end(&mut buf)?;
            inmem_used = inmem_used.saturating_add(buf.len() as u64);
            in_memory.insert(name_owned, buf);
        } else {
            let out_path = dst_dir.join(name);
            let mut out_file = create_private_file(&out_path)?;
            loop {
                let n = entry.read(&mut copy_buf)?;
                if n == 0 {
                    break;
                }
                out_file.write_all(&copy_buf[..n])?;
            }
        }
    }

    Ok(in_memory)
}

fn extract_utf8_file_name(path: &Path) -> Result<String> {
    let name = path.file_name().ok_or_else(|| {
        FfenError::InvalidPath(format!(
            "Path has no file or folder name: {}",
            path.display()
        ))
    })?;
    name.to_str()
        .map(|s| s.to_string())
        .ok_or_else(|| FfenError::InvalidPath(format!("Non-UTF-8 path name: {}", path.display())))
}

fn normalize_relative_path(rel: &Path) -> Result<String> {
    let mut out = String::with_capacity(rel.as_os_str().len());
    for comp in rel.components() {
        match comp {
            Component::Normal(os_str) => {
                let s = os_str.to_str().ok_or_else(|| {
                    FfenError::InvalidPath(format!("Non-UTF-8 path component: {}", rel.display()))
                })?;
                if !out.is_empty() {
                    out.push('/');
                }
                out.push_str(s);
            }
            _ => {
                return Err(FfenError::InvalidPath(format!(
                    "Invalid relative path component in: {}",
                    rel.display()
                )));
            }
        }
    }
    if out.is_empty() {
        return Err(FfenError::InvalidPath("Empty relative path".to_string()));
    }
    Ok(out)
}

/// Validates a single filename or root directory name against separators, traversal,
/// drive prefixes, Windows Alternate Data Streams (`:`), control characters, trailing
/// dots/spaces, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`9`, `LPT1`-`9`).
fn validate_single_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
        || name.contains(':')
        || name.chars().any(|c| c.is_control())
    {
        return Err(FfenError::InvalidPath(format!(
            "Invalid file or folder name: '{name}'"
        )));
    }
    if name == "." || name == ".." {
        return Err(FfenError::InvalidPath(format!(
            "Path traversal not allowed in name: '{name}'"
        )));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(FfenError::InvalidPath(format!(
            "Trailing dot or space not allowed in name: '{name}'"
        )));
    }
    if is_windows_reserved_device_name(name) {
        return Err(FfenError::InvalidPath(format!(
            "Windows reserved device name not allowed: '{name}'"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(FfenError::InvalidPath(format!(
            "Unsafe path name: '{name}'"
        ))),
    }
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or(name).trim_end();
    matches!(
        base.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates a manifest relative path (normalized with `/` separators) against path traversal,
/// absolute paths, drive prefixes, and empty segments.
fn validate_relative_path(rel: &str) -> Result<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.starts_with('/') {
        return Err(FfenError::InvalidPath(format!(
            "Unsafe relative path in manifest: '{rel}'"
        )));
    }

    let mut out = PathBuf::new();
    for segment in rel.split('/') {
        validate_single_name(segment)?;
        out.push(segment);
    }

    if out.as_os_str().is_empty() {
        return Err(FfenError::InvalidPath(
            "Empty relative path in manifest".to_string(),
        ));
    }
    Ok(out)
}

fn sanitize_filename_stem(stem: &str) -> String {
    let mut sanitized: String = stem
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .take(MAX_SAFE_STEM_CHARS)
        .collect();

    while sanitized.ends_with('.') || sanitized.ends_with(' ') {
        sanitized.pop();
    }

    if sanitized.is_empty() {
        "vault".to_string()
    } else {
        sanitized
    }
}

fn short_uuid(id: Uuid) -> String {
    let mut buf = [0u8; 32];
    id.simple().encode_lower(&mut buf)[..8].to_string()
}

fn create_output_dir(output_dir: &Path) -> Result<()> {
    crate::secure_fs::reject_links(output_dir)?;
    fs::create_dir_all(output_dir).map_err(|e| {
        FfenError::Io(std::io::Error::new(
            e.kind(),
            format!(
                "Failed to create output directory '{}': {e}",
                output_dir.display()
            ),
        ))
    })
}

fn attach_output_path_context(err: FfenError, target_path: &Path) -> FfenError {
    match err {
        FfenError::Io(e) => FfenError::Io(std::io::Error::new(
            e.kind(),
            format!(
                "Failed to write output file '{}': {e}",
                target_path.display()
            ),
        )),
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keystore::KdfParams;
    use std::sync::Mutex;

    #[test]
    fn decryption_refuses_existing_files_and_directories_without_overwrite() {
        let work = TempDirGuard::new("output_conflict").unwrap();
        let mut ks = init_test_keystore(work.path());
        let source = work.path().join("secret.txt");
        fs::write(&source, b"encrypted content").unwrap();
        let vaults = work.path().join("vaults");
        let out = work.path().join("out");
        fs::create_dir(&out).unwrap();
        let enc =
            encrypt_path(&source, &vaults, &mut ks, &EncryptOptions::default(), None).unwrap();
        fs::write(out.join("secret.txt"), b"existing content").unwrap();
        assert!(decrypt_vault(&enc.vault_path, &out, &ks, None).is_err());
        assert_eq!(
            fs::read(out.join("secret.txt")).unwrap(),
            b"existing content"
        );
        assert_eq!(fs::read_dir(&out).unwrap().count(), 1);
        let folder = work.path().join("documents");
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("new.txt"), b"new").unwrap();
        let enc =
            encrypt_path(&folder, &vaults, &mut ks, &EncryptOptions::default(), None).unwrap();
        fs::create_dir(out.join("documents")).unwrap();
        // Even an empty existing destination must be preserved, never replaced.
        assert!(decrypt_vault(&enc.vault_path, &out, &ks, None).is_err());
        assert_eq!(fs::read_dir(out.join("documents")).unwrap().count(), 0);
        assert_eq!(fs::read_dir(&out).unwrap().count(), 2);
    }

    fn init_test_keystore(dir: &Path) -> Keystore {
        let db_path = dir.join("keystore.ffen.db");
        let (ks, _recovery) = Keystore::initialize_with_params(
            &db_path,
            "test-master-password",
            KdfParams::fast_for_test(),
        )
        .expect("initialize test keystore");
        ks
    }

    #[test]
    fn single_file_two_layer_roundtrip_with_korean_name() {
        let work = TempDirGuard::new("test_single").expect("temp dir");
        let mut ks = init_test_keystore(work.path());

        let src_dir = work.path().join("src");
        let vault_dir = work.path().join("vaults");
        let out_dir = work.path().join("out");
        fs::create_dir_all(&src_dir).unwrap();

        let original_name = "테스트_문서.txt";
        let src_file = src_dir.join(original_name);
        let payload: Vec<u8> = "안녕하세요 ffen 단일 파일 2중 암호화 테스트!\n"
            .as_bytes()
            .iter()
            .copied()
            .cycle()
            .take(300_000) // > 1 chunk (256 KiB) to test multi-chunk streaming
            .collect();
        fs::write(&src_file, &payload).unwrap();

        let stages = Arc::new(Mutex::new(Vec::<String>::new()));
        let stages_cb = Arc::clone(&stages);
        let progress: ProgressCallback = Arc::new(move |p| {
            stages_cb.lock().unwrap().push(p.stage);
        });

        let enc = encrypt_path(
            &src_file,
            &vault_dir,
            &mut ks,
            &EncryptOptions::default(),
            Some(progress),
        )
        .expect("encrypt_single_file should succeed");

        assert_eq!(enc.layer_count, 2);
        assert_eq!(enc.file_count, 1);
        assert_eq!(enc.total_plaintext_bytes, payload.len() as u64);
        assert!(!enc.original_deleted);
        assert!(src_file.is_file());
        assert!(enc.vault_path.is_file());
        assert_eq!(
            enc.vault_path.extension().and_then(|e| e.to_str()),
            Some("ffen")
        );

        // Verify .ffen header is FolderContainer + Aes256Gcm.
        let header = crypto::read_evault_header(&enc.vault_path).expect("read header");
        assert_eq!(header.layer_kind, LayerKind::FolderContainer);
        assert_eq!(header.cipher, CipherSuite::Aes256Gcm);
        assert_eq!(header.entry_id, enc.vault_id);

        // Verify keystore recorded both Folder and File keys.
        let vaults = ks.list_vaults().unwrap();
        assert_eq!(vaults.len(), 1);
        assert_eq!(vaults[0].id, enc.vault_id);
        assert_eq!(vaults[0].kind, KeyEntryKind::Folder);
        assert_eq!(vaults[0].original_name, original_name);
        assert_eq!(vaults[0].child_count, 1);

        // Decrypt and verify byte-for-byte equality + preserved Korean filename.
        let dec = decrypt_vault(&enc.vault_path, &out_dir, &ks, Some(noop_progress()))
            .expect("decrypt_vault should succeed");

        assert_eq!(dec.vault_id, enc.vault_id);
        assert_eq!(dec.layer_count, 2);
        assert_eq!(dec.file_count, 1);
        assert_eq!(dec.total_plaintext_bytes, payload.len() as u64);
        assert_eq!(dec.output_path, out_dir.join(original_name));
        assert_eq!(fs::read(&dec.output_path).unwrap(), payload);
        assert!(!stages.lock().unwrap().is_empty());
    }

    #[test]
    fn nested_folder_three_layer_roundtrip() {
        let work = TempDirGuard::new("test_folder").expect("temp dir");
        let mut ks = init_test_keystore(work.path());

        let src_root = work.path().join("src").join("비밀_프로젝트");
        let sub_a = src_root.join("문서").join("하위");
        let sub_b = src_root.join("assets");
        let empty_dir = src_root.join("빈_폴더").join("깊은_빈_폴더");
        fs::create_dir_all(&sub_a).unwrap();
        fs::create_dir_all(&sub_b).unwrap();
        fs::create_dir_all(&empty_dir).unwrap();

        let file1_data = b"Root README content with UTF-8: \xED\x95\x9C\xEA\xB8\x80".to_vec();
        let file2_data = "중첩 폴더 내부 한글 파일 내용입니다.".as_bytes().to_vec();
        let file3_data: Vec<u8> = (0..500_000).map(|i| ((i * 31 + 7) % 256) as u8).collect();
        let empty_file_data: Vec<u8> = Vec::new();

        fs::write(src_root.join("readme.txt"), &file1_data).unwrap();
        fs::write(sub_a.join("보고서_최종.txt"), &file2_data).unwrap();
        fs::write(sub_b.join("binary.bin"), &file3_data).unwrap();
        fs::write(sub_b.join("empty.dat"), &empty_file_data).unwrap();

        let vault_dir = work.path().join("vaults");
        let out_dir = work.path().join("out");

        let enc = encrypt_path(
            &src_root,
            &vault_dir,
            &mut ks,
            &EncryptOptions::default(),
            None,
        )
        .expect("encrypt_folder should succeed");

        assert_eq!(enc.layer_count, 3);
        assert_eq!(enc.file_count, 4);
        assert_eq!(
            enc.total_plaintext_bytes,
            (file1_data.len() + file2_data.len() + file3_data.len() + empty_file_data.len()) as u64
        );
        assert!(!enc.original_deleted);
        assert!(enc.vault_path.is_file());
        assert_eq!(
            enc.vault_path.extension().and_then(|e| e.to_str()),
            Some("ffen")
        );

        // Verify .ffen header is OuterWrapper + XChaCha20Poly1305.
        let header = crypto::read_evault_header(&enc.vault_path).expect("read header");
        assert_eq!(header.layer_kind, LayerKind::OuterWrapper);
        assert_eq!(header.cipher, CipherSuite::XChaCha20Poly1305);
        assert_eq!(header.entry_id, enc.vault_id);

        // Decrypt and verify full tree byte-for-byte.
        let dec = decrypt_vault(&enc.vault_path, &out_dir, &ks, None)
            .expect("decrypt_vault should succeed");

        assert_eq!(dec.vault_id, enc.vault_id);
        assert_eq!(dec.layer_count, 3);
        assert_eq!(dec.file_count, 4);
        assert_eq!(dec.total_plaintext_bytes, enc.total_plaintext_bytes);

        let restored_root = out_dir.join("비밀_프로젝트");
        assert_eq!(dec.output_path, restored_root);
        assert_eq!(
            fs::read(restored_root.join("readme.txt")).unwrap(),
            file1_data
        );
        assert_eq!(
            fs::read(
                restored_root
                    .join("문서")
                    .join("하위")
                    .join("보고서_최종.txt")
            )
            .unwrap(),
            file2_data
        );
        assert_eq!(
            fs::read(restored_root.join("assets").join("binary.bin")).unwrap(),
            file3_data
        );
        assert_eq!(
            fs::read(restored_root.join("assets").join("empty.dat")).unwrap(),
            empty_file_data
        );
        assert!(restored_root.join("빈_폴더").join("깊은_빈_폴더").is_dir());
    }

    #[test]
    fn empty_folder_three_layer_roundtrip() {
        let work = TempDirGuard::new("test_empty_folder").expect("temp dir");
        let mut ks = init_test_keystore(work.path());

        let src_root = work.path().join("src").join("완전_빈_폴더");
        fs::create_dir_all(&src_root).unwrap();

        let vault_dir = work.path().join("vaults");
        let out_dir = work.path().join("out");

        let enc = encrypt_path(
            &src_root,
            &vault_dir,
            &mut ks,
            &EncryptOptions::default(),
            None,
        )
        .expect("encrypt empty folder");
        assert_eq!(enc.layer_count, 3);
        assert_eq!(enc.file_count, 0);
        assert_eq!(enc.total_plaintext_bytes, 0);

        let dec =
            decrypt_vault(&enc.vault_path, &out_dir, &ks, None).expect("decrypt empty folder");
        assert_eq!(dec.file_count, 0);
        assert!(out_dir.join("완전_빈_폴더").is_dir());
    }

    #[test]
    fn delete_original_deletes_after_verification_for_file_and_folder() {
        let work = TempDirGuard::new("test_delete_orig").expect("temp dir");
        let mut ks = init_test_keystore(work.path());

        let vault_dir = work.path().join("vaults");
        let out_dir = work.path().join("out");
        let opts = EncryptOptions {
            delete_original: true,
            ..Default::default()
        };

        // 1. Single file
        let file_src = work.path().join("ephemeral.txt");
        let file_data = b"delete me after verified encryption".to_vec();
        fs::write(&file_src, &file_data).unwrap();

        let enc_file = encrypt_path(&file_src, &vault_dir, &mut ks, &opts, None)
            .expect("encrypt file with delete_original");
        assert!(enc_file.original_deleted);
        assert!(!file_src.exists());

        let dec_file =
            decrypt_vault(&enc_file.vault_path, &out_dir, &ks, None).expect("decrypt file");
        assert_eq!(fs::read(&dec_file.output_path).unwrap(), file_data);

        // 2. Folder
        let folder_src = work.path().join("ephemeral_dir");
        fs::create_dir_all(folder_src.join("nested")).unwrap();
        fs::write(folder_src.join("nested").join("a.txt"), b"folder data").unwrap();

        let enc_dir = encrypt_path(&folder_src, &vault_dir, &mut ks, &opts, None)
            .expect("encrypt folder with delete_original");
        assert!(enc_dir.original_deleted);
        assert!(!folder_src.exists());

        let dec_dir =
            decrypt_vault(&enc_dir.vault_path, &out_dir, &ks, None).expect("decrypt folder");
        assert_eq!(
            fs::read(dec_dir.output_path.join("nested").join("a.txt")).unwrap(),
            b"folder data"
        );
    }

    #[test]
    fn tampered_ffen_fails_cleanly_without_partial_output() {
        let work = TempDirGuard::new("test_tamper").expect("temp dir");
        let mut ks = init_test_keystore(work.path());

        let src_dir = work.path().join("src").join("secret_dir");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("note.txt"), b"sensitive payload").unwrap();

        let vault_dir = work.path().join("vaults");
        let out_dir = work.path().join("out");

        let enc = encrypt_path(
            &src_dir,
            &vault_dir,
            &mut ks,
            &EncryptOptions::default(),
            None,
        )
        .expect("encrypt folder");

        // Flip a byte near the end of the .ffen file (ciphertext/tag).
        let mut bytes = fs::read(&enc.vault_path).unwrap();
        let idx = bytes.len() - 1;
        bytes[idx] ^= 0xFF;
        fs::write(&enc.vault_path, &bytes).unwrap();

        let err = decrypt_vault(&enc.vault_path, &out_dir, &ks, None)
            .expect_err("tampered vault must fail decryption");
        assert!(matches!(err, FfenError::AuthenticationFailed));
        // Output directory must not have been created or populated with partial files.
        assert!(!out_dir.exists());
    }

    #[test]
    fn path_traversal_validation_rejects_unsafe_paths() {
        assert!(validate_relative_path("../evil.txt").is_err());
        assert!(validate_relative_path("a/../../evil.txt").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
        assert!(validate_relative_path("a\\b.txt").is_err());
        assert!(validate_relative_path("C:/Windows/win.ini").is_err());
        assert!(validate_relative_path("a//b.txt").is_err());
        assert!(validate_relative_path("").is_err());
        assert!(validate_relative_path("valid/한글/file.txt").is_ok());
    }

    #[test]
    fn output_dir_creation_error_includes_output_path() {
        let work = TempDirGuard::new("test_bad_out").expect("temp dir");
        let mut ks = init_test_keystore(work.path());

        let src_file = work.path().join("sample.txt");
        fs::write(&src_file, b"hello").unwrap();

        // Create a regular file where output_dir is expected so create_dir_all fails.
        let blocked_out = work.path().join("not_a_dir");
        fs::write(&blocked_out, b"blocker").unwrap();

        let err = encrypt_path(
            &src_file,
            &blocked_out,
            &mut ks,
            &EncryptOptions::default(),
            None,
        )
        .expect_err("encryption into file-blocked output_dir must fail");

        assert!(matches!(err, FfenError::Io(_)));
        let msg = err.to_string();
        assert!(
            msg.contains(&blocked_out.display().to_string()),
            "error message should include output path, got: {msg}"
        );
    }

    #[test]
    fn encrypt_folder_cancelled_preserves_original_and_leaves_no_vault() {
        let work = TempDirGuard::new("test_cancel_enc").expect("temp dir");
        let mut ks = init_test_keystore(work.path());

        let src_dir = work.path().join("src").join("keep_me");
        fs::create_dir_all(src_dir.join("sub")).unwrap();
        fs::write(src_dir.join("a.txt"), b"important file A").unwrap();
        fs::write(src_dir.join("sub").join("b.txt"), b"important file B").unwrap();

        let vault_dir = work.path().join("vaults");
        let cancel = Arc::new(AtomicBool::new(true));
        let opts = EncryptOptions {
            delete_original: true,
            delete_mode: None,
            cancel: Some(cancel),
        };

        let err = encrypt_folder(&src_dir, &vault_dir, &mut ks, &opts, None)
            .expect_err("pre-cancelled encrypt_folder must return Cancelled");
        assert!(matches!(err, FfenError::Cancelled));

        // Original folder and files must remain intact.
        assert!(src_dir.is_dir());
        assert_eq!(
            fs::read(src_dir.join("a.txt")).unwrap(),
            b"important file A"
        );
        assert_eq!(
            fs::read(src_dir.join("sub").join("b.txt")).unwrap(),
            b"important file B"
        );

        // No .ffen output file may exist.
        if vault_dir.exists() {
            let ffen_count = fs::read_dir(&vault_dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("ffen"))
                .count();
            assert_eq!(ffen_count, 0);
        }
    }

    #[test]
    fn encrypt_folder_cancelled_after_vault_write_removes_partial_vault_and_preserves_original() {
        let work = TempDirGuard::new("test_cancel_mid_enc").expect("temp dir");
        let mut ks = init_test_keystore(work.path());

        let src_dir = work.path().join("src").join("keep_mid");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(
            src_dir.join("data.txt"),
            b"do not delete original on cancel",
        )
        .unwrap();

        let vault_dir = work.path().join("vaults");
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_cb = Arc::clone(&cancel);

        // Trigger cancellation right after Layer 3 writes vault_path, before verification & delete.
        let progress: ProgressCallback = Arc::new(move |p| {
            if p.stage == "layer3_outer" && p.current == 1 {
                cancel_cb.store(true, Ordering::Relaxed);
            }
        });

        let opts = EncryptOptions {
            delete_original: true,
            delete_mode: None,
            cancel: Some(cancel),
        };

        let err = encrypt_folder(&src_dir, &vault_dir, &mut ks, &opts, Some(progress))
            .expect_err("mid-cancelled encrypt_folder must return Cancelled");
        assert!(matches!(err, FfenError::Cancelled));

        // Original folder must never be deleted.
        assert!(src_dir.is_dir());
        assert_eq!(
            fs::read(src_dir.join("data.txt")).unwrap(),
            b"do not delete original on cancel"
        );

        // Partial .ffen output must have been cleaned up.
        let ffen_count = fs::read_dir(&vault_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("ffen"))
            .count();
        assert_eq!(ffen_count, 0);
    }

    #[test]
    fn decrypt_vault_with_cancel_leaves_no_output() {
        let work = TempDirGuard::new("test_cancel_dec").expect("temp dir");
        let mut ks = init_test_keystore(work.path());

        let src_dir = work.path().join("src").join("secret_folder");
        fs::create_dir_all(&src_dir).unwrap();
        fs::write(src_dir.join("note.txt"), b"secret content").unwrap();

        let vault_dir = work.path().join("vaults");
        let enc = encrypt_path(
            &src_dir,
            &vault_dir,
            &mut ks,
            &EncryptOptions::default(),
            None,
        )
        .expect("encrypt folder");

        // 1. Pre-set cancellation
        let out_dir = work.path().join("out_preset");
        let cancel = Arc::new(AtomicBool::new(true));
        let err = decrypt_vault_with_cancel(&enc.vault_path, &out_dir, &ks, None, Some(cancel))
            .expect_err("pre-cancelled decrypt_vault_with_cancel must return Cancelled");
        assert!(matches!(err, FfenError::Cancelled));
        assert!(!out_dir.exists());

        // 2. Mid-pipeline cancellation during container decryption
        let out_dir_mid = work.path().join("out_mid");
        let cancel_mid = Arc::new(AtomicBool::new(false));
        let cancel_mid_cb = Arc::clone(&cancel_mid);
        let progress: ProgressCallback = Arc::new(move |p| {
            if p.stage == "decrypt_container" && p.current == 1 {
                cancel_mid_cb.store(true, Ordering::Relaxed);
            }
        });
        let err_mid = decrypt_vault_with_cancel(
            &enc.vault_path,
            &out_dir_mid,
            &ks,
            Some(progress),
            Some(cancel_mid),
        )
        .expect_err("mid-cancelled decrypt_vault_with_cancel must return Cancelled");
        assert!(matches!(err_mid, FfenError::Cancelled));
        assert!(!out_dir_mid.exists());
    }

    #[test]
    #[ignore]
    fn bench_encrypt_2000_small_files() {
        use std::time::Instant;

        let work = TempDirGuard::new("bench_2000").expect("temp dir");
        let mut ks = init_test_keystore(work.path());

        let src_root = work.path().join("src").join("many_files");
        for d in 0..20 {
            let sub = src_root.join(format!("dir_{d:02}"));
            fs::create_dir_all(&sub).unwrap();
            for f in 0..100 {
                let path = sub.join(format!("file_{f:03}.txt"));
                let content = format!("sample payload for dir {d} file {f}\n").repeat(32);
                fs::write(path, content).unwrap();
            }
        }
        // Also add a few empty directories
        for e in 0..5 {
            fs::create_dir_all(src_root.join(format!("empty_{e}"))).unwrap();
        }

        let vault_dir = work.path().join("vaults");
        let out_dir = work.path().join("out");

        let t0 = Instant::now();
        let enc = encrypt_folder(
            &src_root,
            &vault_dir,
            &mut ks,
            &EncryptOptions::default(),
            Some(noop_progress()),
        )
        .expect("encrypt 2000 files");
        let enc_elapsed = t0.elapsed();

        let t1 = Instant::now();
        let dec = decrypt_vault(&enc.vault_path, &out_dir, &ks, Some(noop_progress()))
            .expect("decrypt 2000 files");
        let dec_elapsed = t1.elapsed();

        assert_eq!(enc.file_count, 2000);
        assert_eq!(dec.file_count, 2000);
        assert_eq!(dec.total_plaintext_bytes, enc.total_plaintext_bytes);

        eprintln!(
            "BENCH 2000 small files: encrypt = {:.3}s ({:.1} ms), decrypt = {:.3}s ({:.1} ms), total_bytes = {}",
            enc_elapsed.as_secs_f64(),
            enc_elapsed.as_secs_f64() * 1000.0,
            dec_elapsed.as_secs_f64(),
            dec_elapsed.as_secs_f64() * 1000.0,
            enc.total_plaintext_bytes
        );
    }

    #[test]
    fn inspect_vault_and_partial_decrypt_selected_files() {
        let tmp = TempDirGuard::new("inspect_partial").expect("temp dir");
        let db_path = tmp.path().join("keystore.ffen.db");
        let src_dir = tmp.path().join("project_docs");
        let vaults_dir = tmp.path().join("vaults");
        let out_dir = tmp.path().join("partial_out");

        fs::create_dir_all(src_dir.join("sub")).expect("create sub");
        fs::write(src_dir.join("a.txt"), b"alpha content").expect("write a");
        fs::write(src_dir.join("b.txt"), b"beta content").expect("write b");
        fs::write(src_dir.join("sub").join("c.txt"), b"gamma nested").expect("write c");

        let (mut ks, _) = Keystore::initialize_with_params(
            &db_path,
            "partial-pass-123",
            KdfParams::fast_for_test(),
        )
        .expect("init keystore");

        let enc = encrypt_path(
            &src_dir,
            &vaults_dir,
            &mut ks,
            &EncryptOptions::default(),
            None,
        )
        .expect("encrypt folder");

        let inspection = inspect_vault(&enc.vault_path, &ks).expect("inspect vault");
        assert_eq!(inspection.root_name, "project_docs");
        assert_eq!(inspection.layer_count, 3);
        assert_eq!(inspection.entries.len(), 3);

        let dec = decrypt_vault_selected(
            &enc.vault_path,
            &out_dir,
            &ks,
            &["a.txt".to_string(), "sub/c.txt".to_string()],
            None,
            None,
        )
        .expect("partial decrypt");

        assert_eq!(dec.file_count, 2);
        assert_eq!(
            fs::read(out_dir.join("project_docs").join("a.txt")).expect("read a"),
            b"alpha content"
        );
        assert_eq!(
            fs::read(out_dir.join("project_docs").join("sub").join("c.txt")).expect("read c"),
            b"gamma nested"
        );
        assert!(
            !out_dir.join("project_docs").join("b.txt").exists(),
            "unselected file b.txt must not be extracted"
        );
    }

    #[test]
    fn secure_wipe_removes_file_and_directory() {
        let tmp = TempDirGuard::new("secure_wipe").expect("temp dir");
        let single_file = tmp.path().join("wipe_me.bin");
        fs::write(&single_file, vec![0x5Au8; 1024 * 128]).expect("write wipe_me");
        secure_wipe_path(&single_file).expect("wipe single file");
        assert!(!single_file.exists());

        let nested_dir = tmp.path().join("wipe_dir");
        fs::create_dir_all(nested_dir.join("deep")).expect("create nested");
        fs::write(nested_dir.join("top.txt"), b"top secret").expect("write top");
        fs::write(nested_dir.join("deep").join("leaf.txt"), b"leaf secret").expect("write leaf");
        secure_wipe_path(&nested_dir).expect("wipe dir");
        assert!(!nested_dir.exists());
    }

    #[test]
    fn encrypt_folder_skips_delete_when_new_file_added_during_encryption() {
        let tmp = TempDirGuard::new("folder_race").expect("temp dir");
        let db_path = tmp.path().join("keystore.ffen.db");
        let src_dir = tmp.path().join("live_folder");
        let vaults_dir = tmp.path().join("vaults");
        fs::create_dir_all(&src_dir).expect("create src_dir");
        fs::write(src_dir.join("initial.txt"), b"initial content").expect("write initial");

        let (mut ks, _) =
            Keystore::initialize_with_params(&db_path, "race-pass-123", KdfParams::fast_for_test())
                .expect("init keystore");

        let added_path = src_dir.join("arrived_mid_encrypt.txt");
        let added_path_cb = added_path.clone();
        let injected = Arc::new(AtomicBool::new(false));
        let injected_cb = Arc::clone(&injected);

        let progress: ProgressCallback = Arc::new(move |p| {
            if p.stage == "verify" && p.current == 1 && !injected_cb.swap(true, Ordering::SeqCst) {
                fs::write(&added_path_cb, b"brand new file added mid-encryption")
                    .expect("inject new file");
            }
        });

        let options = EncryptOptions {
            delete_original: false,
            delete_mode: Some(OriginalDeleteMode::Permanent),
            cancel: None,
        };
        let res = encrypt_folder(&src_dir, &vaults_dir, &mut ks, &options, Some(progress))
            .expect("encrypt folder");

        assert!(res.vault_path.is_file(), "vault must still be created");
        assert!(
            !res.original_deleted,
            "original folder must NOT be deleted when a new file arrived during encryption"
        );
        assert!(
            res.original_delete_warning.is_some(),
            "warning must explain why deletion was skipped"
        );
        assert!(
            added_path.is_file(),
            "newly added file must remain safely on disk"
        );
    }

    #[test]
    fn encrypt_single_file_skips_delete_when_modified_during_encryption() {
        let tmp = TempDirGuard::new("file_race").expect("temp dir");
        let db_path = tmp.path().join("keystore.ffen.db");
        let src_file = tmp.path().join("live_doc.txt");
        let vaults_dir = tmp.path().join("vaults");
        fs::write(&src_file, b"v1 content").expect("write v1");

        let (mut ks, _) =
            Keystore::initialize_with_params(&db_path, "race-pass-456", KdfParams::fast_for_test())
                .expect("init keystore");

        let src_cb = src_file.clone();
        let injected = Arc::new(AtomicBool::new(false));
        let injected_cb = Arc::clone(&injected);

        let progress: ProgressCallback = Arc::new(move |p| {
            if p.stage == "verify" && p.current == 1 && !injected_cb.swap(true, Ordering::SeqCst) {
                fs::write(&src_cb, b"v2 updated content while encrypting")
                    .expect("modify source file");
            }
        });

        let options = EncryptOptions {
            delete_original: false,
            delete_mode: Some(OriginalDeleteMode::Permanent),
            cancel: None,
        };
        let res = encrypt_single_file(&src_file, &vaults_dir, &mut ks, &options, Some(progress))
            .expect("encrypt single file");

        assert!(res.vault_path.is_file());
        assert!(
            !res.original_deleted,
            "modified original file must NOT be deleted"
        );
        assert!(res.original_delete_warning.is_some());
        assert_eq!(
            fs::read(&src_file).expect("read preserved file"),
            b"v2 updated content while encrypting"
        );
    }

    #[test]
    fn validate_single_name_rejects_windows_reserved_ads_and_trailing_dots() {
        let invalid = [
            "CON",
            "con.txt",
            "PRN",
            "AUX.log",
            "NUL",
            "COM1",
            "com9.bin",
            "LPT1",
            "lpt9.dat",
            "secret.txt:hidden_stream",
            "C:evil.txt",
            "trailing_dot.",
            "trailing_space ",
            "bad\x07ctrl.txt",
        ];
        for name in invalid {
            assert!(
                validate_single_name(name).is_err(),
                "expected validate_single_name to reject '{name}'"
            );
        }
        assert!(validate_single_name("normal_file.txt").is_ok());
        assert!(validate_single_name("console.txt").is_ok());
    }

    #[test]
    fn unpack_tar_flat_rejects_duplicate_and_case_colliding_entries() {
        let tmp = TempDirGuard::new("dup_tar").expect("temp dir");
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            for name in ["manifest.json", "MANIFEST.JSON"] {
                let data = b"{}";
                let mut hdr = tar::Header::new_gnu();
                hdr.set_size(data.len() as u64);
                hdr.set_mode(0o644);
                hdr.set_entry_type(tar::EntryType::Regular);
                hdr.set_cksum();
                builder.append_data(&mut hdr, name, &data[..]).unwrap();
            }
            builder.finish().unwrap();
        }

        let mut cursor = Cursor::new(tar_bytes);
        let res = unpack_tar_flat_reader(&mut cursor, tmp.path(), true);
        assert!(
            matches!(res, Err(FfenError::Archive(_))),
            "expected duplicate/case-colliding tar entries to be rejected, got {res:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn secure_wipe_fails_without_deleting_when_file_locked() {
        use std::os::windows::fs::OpenOptionsExt;

        let tmp = TempDirGuard::new("locked_wipe").expect("temp dir");
        let locked_file = tmp.path().join("locked.bin");
        fs::write(&locked_file, b"sensitive content").expect("write locked file");

        // Hold an exclusive lock so secure_wipe_regular_file cannot open it for writing.
        let _guard = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&locked_file)
            .expect("open exclusively");

        let res = secure_wipe_path(&locked_file);
        assert!(
            res.is_err(),
            "secure_wipe_path must fail when file cannot be opened for overwriting"
        );
        assert!(
            locked_file.is_file(),
            "secure_wipe_path must NOT fall back to plain deletion on overwrite failure"
        );
    }
}
