use super::*;

#[test]
fn pending_lock_discards_queued_work_without_resetting_cancellation() {
    let tmp = TempDirGuard::new("lock_priority");
    let (tx, rx) = crossbeam_channel::unbounded();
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
    assert!(!rx
        .try_iter()
        .any(|event| matches!(event, WorkerEvent::Locked)));
    state.handle_command(WorkerCommand::LockKeystore);
    assert!(urgent_lock.load(Ordering::SeqCst));
    let (cmd_tx, cmd_rx) = crossbeam_channel::unbounded();
    cmd_tx.send(WorkerCommand::RefreshVaults).unwrap();
    assert!(!state.finish_pending_lock(&cmd_rx));
    assert!(cmd_rx.is_empty());
    assert!(!urgent_lock.load(Ordering::SeqCst));
    assert_eq!(
        rx.try_iter()
            .filter(|event| matches!(event, WorkerEvent::Locked))
            .count(),
        1
    );
    state.handle_command(WorkerCommand::UnlockKeystore {
        path: tmp.path().join("keystore.ffen.db"),
        master_password: "pass".to_string(),
    });
    assert!(state.keystore.is_some());
    state.handle_command(WorkerCommand::LockKeystore);
    assert!(state.keystore.is_some(), "a stale wake-up must not re-lock");
    assert!(!rx
        .try_iter()
        .any(|event| matches!(event, WorkerEvent::Locked)));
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
                compress: false,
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
                compress: false,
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
                compress: false,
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
                compress: false,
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
                compress: false,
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
                compress: false,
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
            compress: false,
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
            compress: false,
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
