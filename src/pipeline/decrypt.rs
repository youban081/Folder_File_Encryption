//! Vault inspection, full decryption, and selective partial decryption pipelines.

use super::*;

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

    // Fast manifest-only inspection: stop reading the TAR stream right after `manifest.json`
    // without unpacking any `.enc` payloads to disk.
    let manifest_bytes = decrypt_and_read_manifest_only(
        &container_path,
        &dek_key,
        FOLDER_MANIFEST_FILENAME,
        cancel,
    )?;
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
    if let Ok(meta) = fs::metadata(vault_path) {
        let estimated = meta.len().saturating_mul(2).saturating_add(1024 * 1024);
        ensure_sufficient_disk_space(output_dir, estimated, "output directory")?;
    }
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
    let (manifest, mut unpacked_inmem) = if let Some(selected) = ctx.selected_rel_paths {
        // Selective decryption: read manifest first, then unpack ONLY the selected `.enc` files.
        let manifest_bytes = decrypt_and_read_manifest_only(
            container_path,
            &dek_key,
            FOLDER_MANIFEST_FILENAME,
            ctx.cancel.as_deref(),
        )?;
        let manifest: FolderManifest = serde_json::from_slice(&manifest_bytes)?;
        let mut wanted: HashSet<String> = HashSet::with_capacity(selected.len() + 1);
        wanted.insert(FOLDER_MANIFEST_FILENAME.to_string());
        for entry in &manifest.entries {
            if selected.contains(entry.rel_path.as_str()) {
                wanted.insert(entry.enc_filename.clone());
            }
        }
        let unpacked = decrypt_and_unpack_tar_flat_filtered(
            container_path,
            &inner_unpacked_dir,
            &dek_key,
            true,
            Some(&wanted),
            ctx.cancel.as_deref(),
        )?;
        (manifest, unpacked)
    } else {
        let mut unpacked = decrypt_and_unpack_tar_flat(
            container_path,
            &inner_unpacked_dir,
            &dek_key,
            true,
            ctx.cancel.as_deref(),
        )?;
        let manifest_bytes = if let Some(bytes) = unpacked.remove(FOLDER_MANIFEST_FILENAME) {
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
        (manifest, unpacked)
    };

    // Reclaim outer_unpacked space immediately once the inner container has been unpacked.
    let outer_unpacked = ctx.temp_root.join("outer_unpacked");
    if outer_unpacked.exists() {
        let _ = fs::remove_dir_all(&outer_unpacked);
    }

    check_cancelled(ctx.cancel)?;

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
        let rel_lower = entry.rel_path.to_lowercase();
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

    // Reclaim inner_unpacked space before fsync & publication.
    let _ = fs::remove_dir_all(&inner_unpacked_dir);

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
        check_cancelled(ctx.cancel)?;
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
