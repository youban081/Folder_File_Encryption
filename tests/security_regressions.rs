//! Safety contracts for supported vaults, destructive cleanup, and key catalog replacement.
use ffen::{
    crypto::{self, CipherSuite, Key256, LayerKind},
    keystore::{KdfParams, KeyEntryKind, Keystore},
    pipeline::{self, EncryptOptions},
};
use std::{fs, path::PathBuf};
use uuid::Uuid;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("ffen_security_{}", Uuid::new_v4()));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn keys(&self) -> Keystore {
        Keystore::initialize_with_params(
            &self.0.join("keys.db"),
            "test-password",
            KdfParams {
                m_cost: 16384,
                t_cost: 2,
                p_cost: 1,
            },
        )
        .unwrap()
        .0
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn secure_wipe_refuses_hardlinks_without_modifying_any_name() {
    let s = Scratch::new();
    let original = s.0.join("outside");
    let selected = s.0.join("selected");
    fs::write(&original, b"keep both copies").unwrap();
    fs::hard_link(&original, &selected).unwrap();
    assert!(pipeline::secure_wipe_path(&selected).is_err());
    assert_eq!(fs::read(&original).unwrap(), b"keep both copies");
    assert_eq!(fs::read(&selected).unwrap(), b"keep both copies");
}

#[test]
fn corrupted_authenticated_backup_cannot_replace_working_keys() {
    let s = Scratch::new();
    let ks = s.keys();
    let before = fs::read(ks.path()).unwrap();
    let mut envelope: serde_json::Value = serde_json::from_slice(&before).unwrap();
    let mut ct = envelope["payload_ct_hex"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec();
    ct[0] = if ct[0] == b'0' { b'1' } else { b'0' };
    envelope["payload_ct_hex"] = String::from_utf8(ct).unwrap().into();
    let bad = s.0.join("bad.db");
    fs::write(&bad, serde_json::to_vec(&envelope).unwrap()).unwrap();
    assert!(Keystore::import_backup_with_password(&bad, ks.path(), "test-password").is_err());
    assert!(Keystore::import_backup(&bad, ks.path()).is_err());
    assert_eq!(fs::read(ks.path()).unwrap(), before);
    assert!(Keystore::unlock(ks.path(), "test-password").is_ok());
}

#[test]
fn authenticated_restore_retains_previous_catalog_and_rejects_wrong_password() {
    let s = Scratch::new();
    let ks = s.keys();
    let dest = s.0.join("existing.db");
    let (mut other, _) = Keystore::initialize_with_params(
        &dest,
        "old-password",
        KdfParams {
            m_cost: 16384,
            t_cost: 2,
            p_cost: 1,
        },
    )
    .unwrap();
    let (id, key) = other
        .generate_and_store_key(KeyEntryKind::File, "AES-256-GCM", "old", None, None)
        .unwrap();
    drop(other);
    assert!(Keystore::import_backup_with_password(ks.path(), &dest, "wrong").is_err());
    Keystore::import_backup_with_password(ks.path(), &dest, "test-password").unwrap();
    assert!(Keystore::unlock(&dest, "test-password").is_ok());
    let copy = fs::read_dir(&s.0)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("keystore_before_import_")
        })
        .unwrap();
    assert_eq!(
        *Keystore::unlock(&copy, "old-password")
            .unwrap()
            .get_key(id)
            .unwrap(),
        *key
    );
}

#[test]
fn oversized_key_catalog_does_not_replace_last_readable_database() {
    let s = Scratch::new();
    let mut ks = s.keys();
    let before = fs::read(ks.path()).unwrap();
    ks.generate_key_unsaved(
        KeyEntryKind::File,
        "AES-256-GCM",
        "x".repeat(34 * 1024 * 1024),
        None,
        None,
    )
    .unwrap();
    assert!(ks.save().is_err());
    assert_eq!(fs::read(ks.path()).unwrap(), before);
    assert!(Keystore::unlock(ks.path(), "test-password").is_ok());
}

#[test]
fn deep_verification_rejects_missing_inner_keys_and_payloads() {
    let s = Scratch::new();
    let mut ks = s.keys();
    let (id, key) = ks
        .generate_key_unsaved(KeyEntryKind::Folder, "AES-256-GCM", "data", None, None)
        .unwrap();
    ks.save().unwrap();
    let manifest = serde_json::json!({"version":1,"root_name":"data","is_single_file":true,"entries":[{"entry_id":Uuid::new_v4(),"enc_filename":"missing.enc","rel_path":"data","plaintext_size":1,"plaintext_sha256":"00".repeat(32)}],"empty_dirs":[]});
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let mut builder = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_gnu();
    h.set_size(bytes.len() as u64);
    h.set_mode(0o600);
    h.set_cksum();
    builder
        .append_data(&mut h, "manifest.json", bytes.as_slice())
        .unwrap();
    let archive = s.0.join("archive");
    fs::write(&archive, builder.into_inner().unwrap()).unwrap();
    let vault = s.0.join("incomplete.ffen");
    crypto::encrypt_file(
        &archive,
        &vault,
        &Key256::from_bytes(*key),
        CipherSuite::Aes256Gcm,
        LayerKind::FolderContainer,
        id,
    )
    .unwrap();
    assert!(pipeline::verify_vault_health(&vault, &ks, None).is_ok());
    assert!(pipeline::verify_vault_deep(&vault, &ks, None).is_err());
}

#[test]
fn low_level_file_helpers_never_truncate_existing_destinations() {
    let s = Scratch::new();
    let src = s.0.join("bad");
    let dst = s.0.join("valuable");
    fs::write(&src, b"bad vault").unwrap();
    fs::write(&dst, b"preserve").unwrap();
    let key = Key256::generate();
    assert!(crypto::decrypt_file(&src, &dst, &key).is_err());
    assert_eq!(fs::read(&dst).unwrap(), b"preserve");
    assert!(crypto::encrypt_file(
        &src,
        &dst,
        &key,
        CipherSuite::Aes256Gcm,
        LayerKind::File,
        Uuid::new_v4()
    )
    .is_err());
    assert_eq!(fs::read(&dst).unwrap(), b"preserve");
}

#[test]
fn new_manifests_preserve_modification_time_without_changing_v1_header() {
    let s = Scratch::new();
    let mut ks = s.keys();
    let src = s.0.join("timestamp.txt");
    fs::write(&src, b"metadata roundtrip").unwrap();
    let modified =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    fs::OpenOptions::new()
        .write(true)
        .open(&src)
        .unwrap()
        .set_times(fs::FileTimes::new().set_modified(modified))
        .unwrap();
    let enc = pipeline::encrypt_path(
        &src,
        &s.0.join("vaults"),
        &mut ks,
        &EncryptOptions::default(),
        None,
    )
    .unwrap();
    assert_eq!(
        crypto::read_vault_header(&enc.vault_path).unwrap().version,
        1
    );
    let restored = pipeline::decrypt_vault(&enc.vault_path, &s.0.join("out"), &ks, None).unwrap();
    assert_eq!(
        fs::metadata(restored.output_path)
            .unwrap()
            .modified()
            .unwrap(),
        modified
    );
}

#[test]
fn standalone_recovers_abandoned_private_workspace_and_refuses_overwrite() {
    let s = Scratch::new();
    let src = s.0.join("plain");
    let vault = s.0.join("plain.ffenp");
    let out = s.0.join("restored");
    fs::write(&src, b"restore exactly").unwrap();
    pipeline::encrypt_standalone_file(
        &src,
        &vault,
        "test",
        KdfParams {
            m_cost: 16384,
            t_cost: 2,
            p_cost: 1,
        },
        None,
    )
    .unwrap();
    let abandoned = s.0.join(format!(".ffen-work-{}", Uuid::new_v4()));
    fs::create_dir(&abandoned).unwrap();
    fs::write(abandoned.join(".owner"), b"").unwrap();
    fs::write(abandoned.join("plaintext"), b"old").unwrap();
    pipeline::decrypt_standalone_file(&vault, &out, "test", None).unwrap();
    assert!(!abandoned.exists());
    assert_eq!(fs::read(&out).unwrap(), b"restore exactly");
    assert!(pipeline::decrypt_standalone_file(&vault, &out, "test", None).is_err());
    assert_eq!(fs::read(&out).unwrap(), b"restore exactly");
}

#[test]
fn trusted_legacy_kdf_can_still_open_historical_high_cost_parameters() {
    let s = Scratch::new();
    let path = s.0.join("legacy.db");
    ffen::keystore::with_trusted_legacy_kdf(|| {
        Keystore::initialize_with_params(
            &path,
            "legacy",
            KdfParams {
                m_cost: 16384,
                t_cost: 7,
                p_cost: 1,
            },
        )
    })
    .unwrap();
    assert!(Keystore::unlock(&path, "legacy").is_err());
    assert!(ffen::keystore::with_trusted_legacy_kdf(|| Keystore::unlock(&path, "legacy")).is_ok());
    assert!(Keystore::unlock(&path, "legacy").is_err());
}

#[cfg(windows)]
#[test]
fn unsupported_ntfs_streams_are_rejected_without_deleting_source() {
    let s = Scratch::new();
    let mut ks = s.keys();
    let src = s.0.join("main.txt");
    let ads = format!("{}:private", src.display());
    fs::write(&src, b"main").unwrap();
    fs::write(&ads, b"attached").unwrap();
    assert!(pipeline::encrypt_path(
        &src,
        &s.0.join("vaults"),
        &mut ks,
        &EncryptOptions {
            delete_original: true,
            ..Default::default()
        },
        None
    )
    .is_err());
    assert_eq!(fs::read(src).unwrap(), b"main");
    assert_eq!(fs::read(ads).unwrap(), b"attached");
    assert_eq!(ks.record_count(), 0);
}

#[cfg(windows)]
#[test]
fn invalid_portable_names_are_rejected_before_original_deletion() {
    let s = Scratch::new();
    let mut ks = s.keys();
    let raw = s.0.join("source");
    fs::create_dir(&raw).unwrap();
    let src = PathBuf::from(format!("\\\\?\\{}", raw.display()));
    fs::write(src.join("trailing."), b"preserve").unwrap();
    assert!(pipeline::encrypt_path(
        &src,
        &s.0.join("vaults"),
        &mut ks,
        &EncryptOptions {
            delete_original: true,
            ..Default::default()
        },
        None
    )
    .is_err());
    assert_eq!(fs::read(src.join("trailing.")).unwrap(), b"preserve");
    assert_eq!(ks.record_count(), 0);
}

#[cfg(windows)]
#[test]
fn standalone_plaintext_does_not_inherit_public_parent_acl() {
    use std::process::Command;
    let s = Scratch::new();
    assert!(Command::new("icacls.exe")
        .arg(&s.0)
        .args(["/grant", "*S-1-1-0:(OI)(CI)(R)"])
        .output()
        .unwrap()
        .status
        .success());
    let src = s.0.join("plain");
    let vault = s.0.join("plain.ffenp");
    let out = s.0.join("restored");
    fs::write(&src, b"private").unwrap();
    pipeline::encrypt_standalone_file(
        &src,
        &vault,
        "test",
        KdfParams {
            m_cost: 16384,
            t_cost: 2,
            p_cost: 1,
        },
        None,
    )
    .unwrap();
    pipeline::decrypt_standalone_file(&vault, &out, "test", None).unwrap();
    let found = Command::new("icacls.exe")
        .arg(&out)
        .args(["/findsid", "*S-1-1-0"])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&found.stdout).contains(out.to_str().unwrap()));
}

#[cfg(unix)]
#[test]
fn case_collisions_are_rejected_before_cleanup_on_case_sensitive_filesystems() {
    let s = Scratch::new();
    let mut ks = s.keys();
    let src = s.0.join("source");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("A.txt"), b"one").unwrap();
    // Default macOS volumes cannot represent this input. Use create_new so
    // fixture setup never silently overwrites A.txt through a case alias.
    match fs::File::create_new(src.join("a.txt")) {
        Ok(mut file) => {
            use std::io::Write;
            file.write_all(b"two").unwrap();
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            assert_eq!(fs::read(src.join("A.txt")).unwrap(), b"one");
            eprintln!("Case-insensitive filesystem cannot represent colliding source names; archive collision tests still run.");
            return;
        }
        Err(e) => panic!("create case collision fixture: {e}"),
    }
    assert!(pipeline::encrypt_path(
        &src,
        &s.0.join("vaults"),
        &mut ks,
        &EncryptOptions {
            delete_original: true,
            ..Default::default()
        },
        None
    )
    .is_err());
    assert!(src.join("A.txt").is_file());
    assert!(src.join("a.txt").is_file());
}

#[test]
fn secure_wipe_removes_readonly_zero_byte_file() {
    let s = Scratch::new();
    let empty = s.0.join("empty_ro.txt");
    fs::write(&empty, b"").unwrap();
    let mut perms = fs::metadata(&empty).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&empty, perms).unwrap();
    pipeline::secure_wipe_path(&empty).expect("0-byte read-only file should be wiped cleanly");
    assert!(!empty.exists());
}

#[test]
fn gzip_decompression_bomb_is_rejected_during_inspection() {
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;
    let s = Scratch::new();
    let mut ks = s.keys();
    let (id, key) = ks
        .generate_key_unsaved(KeyEntryKind::Folder, "AES-256-GCM", "bomb", None, None)
        .unwrap();
    ks.save().unwrap();

    // Compress 36 MiB of zeros (exceeds 32 MiB manifest + 1 MiB stream cap) into ~36 KiB.
    let gz_path = s.0.join("bomb.gz");
    {
        let mut enc = GzEncoder::new(fs::File::create(&gz_path).unwrap(), Compression::fast());
        let zeros = vec![0u8; 1024 * 1024];
        for _ in 0..36 {
            enc.write_all(&zeros).unwrap();
        }
        enc.finish().unwrap();
    }
    let vault = s.0.join("bomb.ffen");
    crypto::encrypt_file(
        &gz_path,
        &vault,
        &Key256::from_bytes(*key),
        CipherSuite::Aes256Gcm,
        LayerKind::FolderContainer,
        id,
    )
    .unwrap();
    assert!(
        pipeline::inspect_vault(&vault, &ks).is_err(),
        "oversized gzip stream must be rejected before unbounded allocation"
    );
}

#[test]
fn delete_vault_with_file_refuses_mismatched_vault_id_and_preserves_target() {
    use ffen::config::OriginalDeleteMode;
    use ffen::worker::{WorkerCommand, WorkerEvent, WorkerHandle};
    use std::time::Duration;

    let s = Scratch::new();
    let db = s.0.join("keys.db");
    let src_a = s.0.join("a.txt");
    let src_b = s.0.join("b.txt");
    let out = s.0.join("vaults");
    fs::write(&src_a, b"vault A").unwrap();
    fs::write(&src_b, b"vault B").unwrap();

    let worker = WorkerHandle::spawn(None);
    worker
        .send(WorkerCommand::InitializeKeystore {
            path: db,
            master_password: "test-password-123".to_string(),
        })
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if let Some(WorkerEvent::KeystoreInitialized { .. }) = worker.try_recv() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    worker
        .send(WorkerCommand::EncryptPaths {
            paths: vec![src_a, src_b],
            output_dir: out,
            options: EncryptOptions::default(),
        })
        .unwrap();

    let mut encrypted = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while encrypted.len() < 2 && std::time::Instant::now() < deadline {
        if let Some(WorkerEvent::EncryptCompleted(res)) = worker.try_recv() {
            encrypted.push(res);
        } else {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    assert_eq!(encrypted.len(), 2);

    // Attempt to delete vault A's record while passing vault B's path: must be refused!
    worker
        .send(WorkerCommand::DeleteVaultWithFile {
            vault_id: encrypted[0].vault_id,
            vault_path: Some(encrypted[1].vault_path.clone()),
            delete_file_mode: Some(OriginalDeleteMode::Permanent),
        })
        .unwrap();

    let mut saw_error = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if let Some(WorkerEvent::Error(msg)) = worker.try_recv() {
            if msg.contains("vault ID mismatch") {
                saw_error = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(saw_error, "mismatched vault_path must emit an error");
    assert!(
        encrypted[1].vault_path.is_file(),
        "unrelated vault B file must not be deleted"
    );
    worker.shutdown();
}
