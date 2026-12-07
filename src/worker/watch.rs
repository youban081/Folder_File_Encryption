//! Watch-folder stability snapshots, event filtering, and OS notification helpers.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum WatchStabilitySnapshot {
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
pub(super) struct PendingWatchItem {
    pub(super) last_event: Instant,
    pub(super) last_snapshot: Option<WatchStabilitySnapshot>,
    pub(super) stable_checks: u8,
    pub(super) retries: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FileFingerprint {
    pub(super) size: u64,
    pub(super) modified: Option<SystemTime>,
    pub(super) processed_at: Instant,
}

pub(super) struct ActiveWatcher {
    pub(super) _watcher: RecommendedWatcher,
    pub(super) watch_dir: PathBuf,
    pub(super) watch_dir_canon: Option<PathBuf>,
    pub(super) output_dir: PathBuf,
    pub(super) output_dir_canon: Option<PathBuf>,
    pub(super) delete_mode: Option<OriginalDeleteMode>,
    pub(super) compress: bool,
    pub(super) pending: HashMap<PathBuf, PendingWatchItem>,
    pub(super) recently_processed: HashMap<PathBuf, FileFingerprint>,
}

// ---------------------------------------------------------------------------
// Watch-folder filtering & OS notification helpers
// ---------------------------------------------------------------------------

pub(super) fn is_relevant_watch_event(kind: &EventKind) -> bool {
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

pub(super) fn should_ignore_watch_path(path: &Path, active: &ActiveWatcher) -> bool {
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

pub(super) fn has_ignored_extension(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if name.starts_with("~$")
            || name.eq_ignore_ascii_case("Thumbs.db")
            || name.eq_ignore_ascii_case("desktop.ini")
            || name == ".DS_Store"
        {
            return true;
        }
    }
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    IGNORED_EXTENSIONS
        .iter()
        .any(|ignored| ext.eq_ignore_ascii_case(ignored))
}

pub(super) fn has_in_progress_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    IN_PROGRESS_EXTENSIONS
        .iter()
        .any(|ignored| ext.eq_ignore_ascii_case(ignored))
}

pub(super) fn is_file_unlocked_for_read(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ (1): allows concurrent readers without disrupting AV/indexers,
        // while still failing if another process holds a write handle without read sharing.
        OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(path)
            .is_ok()
    }
    #[cfg(not(windows))]
    {
        File::open(path).is_ok()
    }
}

pub(super) fn capture_watch_file_snapshot(meta: &fs::Metadata) -> WatchStabilitySnapshot {
    WatchStabilitySnapshot::File {
        size: meta.len(),
        modified: meta.modified().ok(),
    }
}

/// Captures a deterministic recursive snapshot of a watched directory without following symlinks.
/// Returns `Some((snapshot, all_files_ready))`, where `all_files_ready` is `false` if any file
/// inside is still locked by another process or has an in-progress temporary extension.
/// Aborts early and returns `None` when `cancel` is signalled.
pub(super) fn capture_watch_dir_snapshot(
    dir: &Path,
    cancel: Option<&AtomicBool>,
) -> Option<(WatchStabilitySnapshot, bool)> {
    let mut hasher = Sha256::new();
    let mut entry_count: usize = 0;
    let mut total_bytes: u64 = 0;
    let mut all_ready = true;

    for entry in walkdir::WalkDir::new(dir).sort_by_file_name() {
        if cancel.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return None;
        }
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

pub(super) fn is_recently_processed(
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

pub(super) fn display_name(path: &Path) -> String {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| path.display().to_string())
}

#[cfg(all(feature = "gui", not(test)))]
pub(super) fn send_os_notification(summary: &str, body: &str) {
    let _ = notify_rust::Notification::new()
        .summary(summary)
        .body(body)
        .show();
}

#[cfg(not(all(feature = "gui", not(test))))]
pub(super) fn send_os_notification(_summary: &str, _body: &str) {}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------
