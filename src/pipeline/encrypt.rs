//! 2-layer single-file and 3-layer nested folder encryption pipelines.

use super::*;

/// Atomically reserves `amount` bytes from an in-memory budget without inflating `counter`
/// when the reservation would exceed `budget`.
pub(super) fn try_reserve_inmem(counter: &AtomicU64, amount: u64, budget: u64) -> bool {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let Some(next) = current.checked_add(amount) else {
            return false;
        };
        if next > budget {
            return false;
        }
        match counter.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(observed) => current = observed,
        }
    }
}

/// Releases `amount` bytes previously reserved via [`try_reserve_inmem`].
pub(super) fn release_inmem(counter: &AtomicU64, amount: u64) {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.saturating_sub(amount);
        match counter.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => break,
            Err(observed) => current = observed,
        }
    }
}

/// Verifies that the filesystem backing `dir` has at least `required_bytes` available.
/// If the OS cannot report available space, the check is skipped best-effort.
pub(super) fn ensure_sufficient_disk_space(
    dir: &Path,
    required_bytes: u64,
    label: &str,
) -> Result<()> {
    if let Some(available) = crate::secure_fs::available_disk_space(dir) {
        if available < required_bytes {
            return Err(FfenError::Io(io::Error::other(format!(
                "Insufficient disk space in {label} ({}): required ~{} bytes, available {} bytes",
                dir.display(),
                required_bytes,
                available
            ))));
        }
    }
    Ok(())
}

fn check_encryption_space(output: &Path, estimate: u64) -> Result<()> {
    let staging = crate::secure_fs::workspace_root();
    let staging_estimate = estimate.saturating_mul(3);
    ensure_sufficient_disk_space(
        &staging,
        staging_estimate,
        "temporary verification workspace",
    )?;
    ensure_sufficient_disk_space(output, estimate, "encrypted output")?;
    let existing = |p: &Path| {
        p.ancestors()
            .find(|a| a.exists())
            .and_then(|a| fs::canonicalize(a).ok())
    };
    if let (Some(a), Some(b)) = (existing(&staging), existing(output)) {
        #[cfg(unix)]
        let same = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(&a)?.dev() == fs::metadata(&b)?.dev()
        };
        #[cfg(windows)]
        let same = a
            .components()
            .next()
            .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
            == b.components()
                .next()
                .map(|c| c.as_os_str().to_string_lossy().to_lowercase());
        #[cfg(not(any(unix, windows)))]
        let same = false;
        if same {
            ensure_sufficient_disk_space(
                &staging,
                staging_estimate.saturating_add(estimate),
                "shared staging/output filesystem",
            )?;
        }
    }
    Ok(())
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
    let source_metadata = FileMetadata::capture(src)?;
    if initial_snapshot.size > MAX_VAULT_BYTES {
        return Err(FfenError::InvalidPath(
            "Source exceeds logical vault size limit".into(),
        ));
    }

    let original_name = extract_utf8_file_name(src)?;
    validate_single_name(&original_name)?;

    let stem = src
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&original_name);
    let safe_stem = sanitize_filename_stem(stem);

    check_cancelled(&options.cancel)?;

    let src_size = initial_snapshot.size;
    let overhead = 1024 * 1024;
    let estimated_vault = src_size
        .saturating_add(src_size / 16)
        .saturating_add(overhead);
    check_encryption_space(output_dir, estimated_vault)?;

    // Pre-create FolderContainer key (DEK_1) and File key (FEK_1) in memory only;
    // persist atomically ONLY after encryption and verification succeed so failures/cancellations
    // never leave orphaned records in `keystore.ffen.db`.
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
    let created_ids = [folder_id, file_id];

    let temp_dir = match TempDirGuard::new("enc_file") {
        Ok(guard) => guard,
        Err(e) => {
            keystore.remove_records_unsaved(&created_ids);
            return Err(e);
        }
    };

    // Layer 1: Streaming-encrypt original file into <temp_dir>/<file_uuid>.enc.
    if let Err(e) = check_cancelled(&options.cancel) {
        keystore.remove_records_unsaved(&created_ids);
        return Err(e);
    }
    let total_bytes = src_size.max(1);
    emit_progress(
        &progress,
        "layer1_file",
        0,
        total_bytes,
        format!("Encrypting file: {original_name}"),
    );

    let enc_filename = format!("{file_id}.enc");
    let enc_file_path = temp_dir.path().join(&enc_filename);
    let throttle = ProgressThrottle::new();
    let progress_ref = &progress;
    let name_ref = &original_name;
    let file_stats = match crypto::encrypt_file_with_cancel_progress(
        src,
        &enc_file_path,
        &fek_key,
        CipherSuite::Aes256Gcm,
        LayerKind::File,
        file_id,
        options.cancel.as_deref(),
        |done_bytes| {
            let clamped = done_bytes.min(total_bytes);
            if throttle.should_emit(clamped, total_bytes) {
                emit_progress(
                    progress_ref,
                    "layer1_file",
                    clamped,
                    total_bytes,
                    format!("Encrypting file: {name_ref}"),
                );
            }
        },
    ) {
        Ok(stats) => stats,
        Err(e) => {
            keystore.remove_records_unsaved(&created_ids);
            return Err(e);
        }
    };
    let file_sha256_hex = hex::encode(file_stats.plaintext_sha256);
    if initial_snapshot.sha256 != file_stats.plaintext_sha256 {
        keystore.remove_records_unsaved(&created_ids);
        return Err(FfenError::IntegrityCheckFailed(
            "Source changed during encryption; original retained".into(),
        ));
    }

    emit_progress(
        &progress,
        "layer1_file",
        total_bytes,
        total_bytes,
        format!("Encrypted file: {original_name}"),
    );

    // Pack manifest.json + <file_uuid>.enc into tar container.
    if let Err(e) = check_cancelled(&options.cancel) {
        keystore.remove_records_unsaved(&created_ids);
        return Err(e);
    }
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
            metadata: Some(source_metadata),
        }],
        empty_dirs: Vec::new(),
    };

    // Layer 2: Stream tar container (manifest.json + <file_uuid>.enc) directly into AES-256-GCM
    // encryptor writing to a same-directory temp file, then atomically rename after verification
    // and Keystore persistence.
    if let Err(e) = check_cancelled(&options.cancel) {
        keystore.remove_records_unsaved(&created_ids);
        return Err(e);
    }
    if let Err(e) = create_output_dir(output_dir) {
        keystore.remove_records_unsaved(&created_ids);
        return Err(e);
    }
    let short_uuid = short_uuid(folder_id);
    let vault_path = output_dir.join(format!("{safe_stem}_{short_uuid}.ffen"));
    let mut tmp_vault = TempFileGuard::new(output_dir.join(format!(
        ".{safe_stem}_{short_uuid}.{}.ffen.tmp",
        Uuid::new_v4()
    )));

    let folder_stats = match pack_and_encrypt_tar(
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
        options.compress,
        options.cancel.as_deref(),
    ) {
        Ok(stats) => stats,
        Err(e) => {
            keystore.remove_records_unsaved(&created_ids);
            return Err(attach_output_path_context(e, &vault_path));
        }
    };

    emit_progress(
        &progress,
        "layer2_container",
        1,
        1,
        "Encrypted folder container",
    );

    // Integrity verification: full deep AEAD + SHA-256 + inner-key verification before saving
    // keystore and publishing. (Avoids reading the outer vault twice.)
    if let Err(e) = check_cancelled(&options.cancel) {
        keystore.remove_records_unsaved(&created_ids);
        return Err(e);
    }
    emit_progress(&progress, "verify", 0, 1, "Verifying vault integrity");

    // Update Keystore records in a single batch and persist durably before publishing & deleting original.
    let commit_res: Result<()> = (|| {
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
        verify_vault_deep(tmp_vault.path(), keystore, options.cancel.clone())?;
        check_cancelled(&options.cancel)?;
        keystore.save()?;
        Ok(())
    })();
    if let Err(e) = commit_res {
        keystore.remove_records_unsaved(&created_ids);
        return Err(e);
    }
    emit_progress(&progress, "verify", 1, 1, "Vault integrity verified");
    keystore.verify_persisted()?;

    if let Err(e) = crate::secure_fs::publish_new(tmp_vault.path(), &vault_path) {
        let _ = keystore.delete_vault_record(folder_id);
        return Err(attach_output_path_context(FfenError::Io(e), &vault_path));
    }
    tmp_vault.disarm();

    // ONLY after 100% AEAD + SHA-256 verification, Keystore save, and atomic vault publish succeed,
    // delete original if requested. Deletion errors are surfaced as warnings so the already
    // published vault is still registered and backed up.
    let (original_deleted, original_delete_warning) =
        if let Some(mode) = options.effective_delete_mode() {
            match verify_single_file_unchanged(
                src,
                &initial_snapshot,
                file_stats.plaintext_bytes,
                options.cancel.as_deref(),
            ) {
                Ok(()) => match delete_original_path(src, mode) {
                    Ok(()) => (true, None),
                    Err(e) => (
                        false,
                        Some(format!(
                            "Vault published, but failed to delete original '{}': {e}",
                            src.display()
                        )),
                    ),
                },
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
    crate::secure_fs::reject_unpreserved_streams(src)?;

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
    let mut portable_paths = PortablePaths::default();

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
            crate::secure_fs::reject_unpreserved_streams(entry_path)?;
            let rel_norm = normalize_relative_path(rel)?;
            portable_paths.insert(&rel_norm, true)?;
            let meta = entry.metadata()?;
            initial_snapshot.insert(
                rel.to_path_buf(),
                DirEntrySnapshot::File {
                    size: meta.len(),
                    modified: meta.modified().ok(),
                    sha256: hash_file_with_cancel(entry_path, options.cancel.as_deref())?,
                },
            );
            let file_name = extract_utf8_file_name(entry_path)?;
            discovered_files.push((entry_path.to_path_buf(), rel_norm, file_name));
        } else if ft.is_dir() {
            crate::secure_fs::reject_unpreserved_streams(entry_path)?;
            let rel_norm = normalize_relative_path(rel)?;
            portable_paths.insert(&rel_norm, false)?;
            initial_snapshot.insert(rel.to_path_buf(), DirEntrySnapshot::Dir);
            candidate_dirs.push((entry_path.to_path_buf(), rel_norm));
        } else {
            return Err(FfenError::InvalidPath(format!(
                "Unsupported source entry: {}",
                entry_path.display()
            )));
        }
        if initial_snapshot.len() >= MAX_ARCHIVE_ENTRIES - 1 {
            return Err(FfenError::InvalidPath(
                "Too many source entries; original retained".into(),
            ));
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

    let total_plaintext_bytes: u64 = initial_snapshot
        .values()
        .map(|entry| match entry {
            DirEntrySnapshot::File { size, .. } => *size,
            DirEntrySnapshot::Dir | DirEntrySnapshot::Other => 0,
        })
        .fold(0u64, |acc, n| acc.saturating_add(n));
    if total_plaintext_bytes > MAX_VAULT_BYTES {
        return Err(FfenError::InvalidPath(
            "Source exceeds logical vault size limit".into(),
        ));
    }
    let overhead = 2 * 1024 * 1024;
    // Staging holds Layer 1 `.enc` files + Layer 2 inner `.ffen` simultaneously; output holds Layer 3 `.ffen`.
    let estimated_output = total_plaintext_bytes
        .saturating_add(total_plaintext_bytes / 16)
        .saturating_add(overhead);
    check_encryption_space(output_dir, estimated_output)?;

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

    let temp_dir = match TempDirGuard::new("enc_folder") {
        Ok(guard) => guard,
        Err(e) => {
            keystore.remove_records_unsaved(&generated_ids);
            return Err(e);
        }
    };
    let inner_dir = temp_dir.path().join("inner");
    let outer_dir = temp_dir.path().join("outer");
    if let Err(e) = fs::create_dir_all(&inner_dir).and_then(|_| fs::create_dir_all(&outer_dir)) {
        keystore.remove_records_unsaved(&generated_ids);
        return Err(e.into());
    }

    // Step 3: Layer 1 — Encrypt all files in parallel with rayon.
    if let Err(e) = check_cancelled(&options.cancel) {
        keystore.remove_records_unsaved(&generated_ids);
        return Err(e);
    }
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
        Memory { bytes: Vec<u8>, reserved: u64 },
    }

    struct EncryptedFileOutput {
        file_id: Uuid,
        rel_path: String,
        enc_filename: String,
        payload: EncryptedPayload,
        nonce_hex: String,
        plaintext_bytes: u64,
        plaintext_sha256_hex: String,
        metadata: FileMetadata,
    }

    let encrypted_files_res: Result<Vec<EncryptedFileOutput>> = file_tasks
        .into_par_iter()
        .map(|task| -> Result<EncryptedFileOutput> {
            check_cancelled(&options.cancel)?;

            let enc_filename = format!("{}.enc", task.file_id);
            let metadata = FileMetadata::capture(&task.abs_path)?;
            let src_file = File::open(&task.abs_path)?;
            let src_len = src_file.metadata()?.len();

            let reserve_bytes = src_len.saturating_add(256);
            let (stats, payload) = if src_len <= SMALL_FILE_INMEM_LIMIT
                && try_reserve_inmem(&inmem_used, reserve_bytes, INMEM_BUDGET_BYTES)
            {
                let mut reader =
                    BufReader::with_capacity((src_len as usize).clamp(4096, 64 * 1024), src_file);
                let mut enc_buf = Vec::with_capacity(src_len as usize + 128);
                let res = crypto::encrypt_stream_with_cancel(
                    &mut reader,
                    &mut enc_buf,
                    &task.fek_key,
                    CipherSuite::Aes256Gcm,
                    LayerKind::File,
                    task.file_id,
                    crypto::DEFAULT_CHUNK_SIZE,
                    |_| {},
                    options.cancel.as_deref(),
                );
                match res {
                    Ok(stats) => (
                        stats,
                        EncryptedPayload::Memory {
                            bytes: enc_buf,
                            reserved: reserve_bytes,
                        },
                    ),
                    Err(e) => {
                        release_inmem(&inmem_used, reserve_bytes);
                        return Err(e);
                    }
                }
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
                metadata,
            })
        })
        .collect::<Result<Vec<_>>>();
    let mut encrypted_files = match encrypted_files_res {
        Ok(files) => files,
        Err(e) => {
            keystore.remove_records_unsaved(&generated_ids);
            return Err(e);
        }
    };

    // Step 4: Layer 2 — Pack manifest.json + <file_uuid>.enc into folder.tar and encrypt with DEK_1.
    if let Err(e) = check_cancelled(&options.cancel) {
        keystore.remove_records_unsaved(&generated_ids);
        return Err(e);
    }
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
        total_plaintext_bytes = match total_plaintext_bytes.checked_add(item.plaintext_bytes) {
            Some(v) => v,
            None => {
                keystore.remove_records_unsaved(&generated_ids);
                return Err(FfenError::Other(
                    "Total plaintext byte count overflow".to_string(),
                ));
            }
        };
        manifest_entries.push(ManifestFileEntry {
            entry_id: item.file_id,
            enc_filename: item.enc_filename.clone(),
            rel_path: item.rel_path.clone(),
            plaintext_size: item.plaintext_bytes,
            plaintext_sha256: item.plaintext_sha256_hex.clone(),
            metadata: Some(item.metadata.clone()),
        });
        match &item.payload {
            EncryptedPayload::Disk(path) => {
                tar_items.push(TarInput::Disk(path.as_path(), item.enc_filename.as_str()));
            }
            EncryptedPayload::Memory { bytes, .. } => {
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

    if let Err(e) = check_cancelled(&options.cancel) {
        keystore.remove_records_unsaved(&generated_ids);
        return Err(e);
    }

    let inner_vault_filename = format!("{folder_id}.ffen");
    let inner_vault_path = outer_dir.join(&inner_vault_filename);
    let folder_stats = match pack_and_encrypt_tar(
        &inner_vault_path,
        FOLDER_MANIFEST_FILENAME,
        &folder_manifest,
        &tar_items,
        &dek_folder_key,
        CipherSuite::Aes256Gcm,
        LayerKind::FolderContainer,
        folder_id,
        options.compress,
        options.cancel.as_deref(),
    ) {
        Ok(stats) => stats,
        Err(e) => {
            keystore.remove_records_unsaved(&generated_ids);
            return Err(e);
        }
    };
    // Release both in-memory and on-disk Layer 1 staging artifacts promptly before Layer 3
    // to reduce peak temporary disk usage from ~3x to ~2x.
    drop(tar_items);
    for item in &mut encrypted_files {
        if let EncryptedPayload::Memory { bytes, reserved } = &mut item.payload {
            *bytes = Vec::new();
            release_inmem(&inmem_used, *reserved);
            *reserved = 0;
        }
    }
    let _ = fs::remove_dir_all(&inner_dir);

    emit_progress(
        &progress,
        "layer2_container",
        1,
        1,
        "Encrypted folder container",
    );

    // Step 5: Layer 3 — Stream outer_manifest.json + <folder_uuid>.ffen tar directly into DEK_outer.
    if let Err(e) = check_cancelled(&options.cancel) {
        keystore.remove_records_unsaved(&generated_ids);
        return Err(e);
    }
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

    if let Err(e) = check_cancelled(&options.cancel) {
        keystore.remove_records_unsaved(&generated_ids);
        return Err(e);
    }
    if let Err(e) = create_output_dir(output_dir) {
        keystore.remove_records_unsaved(&generated_ids);
        return Err(e);
    }
    let short_id = short_uuid(outer_id);
    let vault_path = output_dir.join(format!("{safe_folder_name}_{short_id}.ffen"));
    let mut tmp_vault = TempFileGuard::new(output_dir.join(format!(
        ".{safe_folder_name}_{short_id}.{}.ffen.tmp",
        Uuid::new_v4()
    )));

    let outer_stats = match pack_and_encrypt_tar(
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
        false, // Outer layer wraps already-encrypted/compressed inner vault
        options.cancel.as_deref(),
    ) {
        Ok(stats) => stats,
        Err(e) => {
            keystore.remove_records_unsaved(&generated_ids);
            return Err(attach_output_path_context(e, &vault_path));
        }
    };
    let _ = fs::remove_dir_all(&outer_dir);

    emit_progress(&progress, "layer3_outer", 1, 1, "Encrypted outer wrapper");

    // Step 6 & 7: Full deep AEAD + SHA-256 + inner-key verification, then persist Keystore
    // records in a single batch before publishing & deleting original.
    if let Err(e) = check_cancelled(&options.cancel) {
        keystore.remove_records_unsaved(&generated_ids);
        return Err(e);
    }
    emit_progress(&progress, "verify", 0, 1, "Verifying vault integrity");

    let file_count = encrypted_files.len();
    let commit_res: Result<()> = (|| {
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

        verify_vault_deep(tmp_vault.path(), keystore, options.cancel.clone())?;
        check_cancelled(&options.cancel)?;
        keystore.save()?;
        Ok(())
    })();
    if let Err(e) = commit_res {
        keystore.remove_records_unsaved(&generated_ids);
        return Err(e);
    }
    emit_progress(&progress, "verify", 1, 1, "Vault integrity verified");
    keystore.verify_persisted()?;

    if let Err(e) = crate::secure_fs::publish_new(tmp_vault.path(), &vault_path) {
        let _ = keystore.delete_vault_record(outer_id);
        return Err(attach_output_path_context(FfenError::Io(e), &vault_path));
    }
    tmp_vault.disarm();

    // Step 8: ONLY after 100% AEAD + SHA-256 verification, Keystore save, and atomic vault publish succeed,
    // delete original if requested. Deletion errors are surfaced as warnings so the already
    // published vault is still registered and backed up.
    let (original_deleted, original_delete_warning) =
        if let Some(mode) = options.effective_delete_mode() {
            match verify_folder_unchanged(src, &initial_snapshot, options.cancel.as_deref()) {
                Ok(()) => match delete_original_path(src, mode) {
                    Ok(()) => (true, None),
                    Err(e) => (
                        false,
                        Some(format!(
                            "Vault published, but failed to delete original '{}': {e}",
                            src.display()
                        )),
                    ),
                },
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
