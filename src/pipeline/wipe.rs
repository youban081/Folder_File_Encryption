//! Original file/folder deletion, secure wiping, and pre-deletion source snapshot verification.

use super::*;

/// Returns `true` if `meta` (obtained via `symlink_metadata`) represents a symlink or
/// Windows NTFS reparse point / junction that must never be traversed during deletion.
pub(super) fn is_reparse_point_or_symlink(meta: &fs::Metadata) -> bool {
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
        // Refuse unsupported files before any member of the selected tree is overwritten.
        for entry in WalkDir::new(path) {
            let entry = entry?;
            crate::secure_fs::reject_unpreserved_streams(entry.path())?;
            if entry.file_type().is_file() {
                crate::secure_fs::require_single_link(&File::open(entry.path())?)?;
            }
        }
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

pub(super) fn secure_wipe_regular_file(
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
    crate::secure_fs::reject_unpreserved_streams(path)?;
    // Inspect a live handle (without following symlinks on Unix) before changing permissions
    // or overwriting any bytes.
    let mut probe_opts = OpenOptions::new();
    probe_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        probe_opts.custom_flags(libc::O_NOFOLLOW);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        probe_opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let probe = probe_opts.open(path)?;
    crate::secure_fs::require_single_link(&probe)?;
    let probe_meta = probe.metadata()?;
    let len = probe_meta.len().max(meta.len());

    // Clear read-only attribute even for 0-byte files (required on Windows before `remove_file`)
    // and use `probe.set_permissions` (`fchmod` on Unix) so symlinks are never followed.
    let mut perms = probe_meta.permissions();
    if perms.readonly() {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        #[cfg(unix)]
        let perm_res = {
            let res = probe.set_permissions(perms);
            drop(probe);
            res
        };
        #[cfg(not(unix))]
        let perm_res = {
            drop(probe);
            fs::set_permissions(path, perms)
        };
        perm_res.map_err(|e| {
            FfenError::Other(format!(
                "보안 삭제 실패 (읽기 전용 해제 불가, 일반 삭제로 전환하지 않음) '{}': {e}",
                path.display()
            ))
        })?;
    } else {
        drop(probe);
    }

    if len > 0 {
        let mut options = OpenOptions::new();
        options.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0).custom_flags(0x00200000);
        }
        let mut file = options.open(path).map_err(|e| {
            FfenError::Other(format!(
                "보안 삭제 실패 (덮어쓰기용 파일 열기 불가, 일반 삭제로 전환하지 않음) '{}': {e}",
                path.display()
            ))
        })?;

        crate::secure_fs::require_single_link(&file)?;
        if file.metadata()?.len() != len {
            return Err(FfenError::Other(
                "Secure wipe refused: source changed".into(),
            ));
        }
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

/// Snapshot of a single regular file captured before encryption to detect concurrent modifications
/// prior to deleting the original.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileSnapshot {
    pub(super) size: u64,
    pub(super) modified: Option<SystemTime>,
    pub(super) sha256: [u8; 32],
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

pub(super) type FolderSnapshot = BTreeMap<PathBuf, DirEntrySnapshot>;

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

pub(super) fn snapshot_single_file_with_cancel(
    path: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<FileSnapshot> {
    crate::secure_fs::reject_unpreserved_streams(path)?;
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

pub(super) fn verify_single_file_unchanged(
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

pub(super) fn snapshot_folder_with_cancel(
    root: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<FolderSnapshot> {
    crate::secure_fs::reject_unpreserved_streams(root)?;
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
            crate::secure_fs::reject_unpreserved_streams(entry_path)?;
            let meta = entry.metadata()?;
            DirEntrySnapshot::File {
                size: meta.len(),
                modified: meta.modified().ok(),
                sha256: hash_file_with_cancel(entry_path, cancel)?,
            }
        } else if ft.is_dir() {
            crate::secure_fs::reject_unpreserved_streams(entry_path)?;
            DirEntrySnapshot::Dir
        } else {
            DirEntrySnapshot::Other
        };
        snap.insert(rel.to_path_buf(), item);
    }
    Ok(snap)
}

pub(super) fn verify_folder_unchanged(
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
