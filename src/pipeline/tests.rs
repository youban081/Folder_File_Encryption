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
    let enc = encrypt_path(&source, &vaults, &mut ks, &EncryptOptions::default(), None).unwrap();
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
    let enc = encrypt_path(&folder, &vaults, &mut ks, &EncryptOptions::default(), None).unwrap();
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
    let header = crypto::read_vault_header(&enc.vault_path).expect("read header");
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
    let header = crypto::read_vault_header(&enc.vault_path).expect("read header");
    assert_eq!(header.layer_kind, LayerKind::OuterWrapper);
    assert_eq!(header.cipher, CipherSuite::XChaCha20Poly1305);
    assert_eq!(header.entry_id, enc.vault_id);

    // Decrypt and verify full tree byte-for-byte.
    let dec =
        decrypt_vault(&enc.vault_path, &out_dir, &ks, None).expect("decrypt_vault should succeed");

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

    let dec = decrypt_vault(&enc.vault_path, &out_dir, &ks, None).expect("decrypt empty folder");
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

    let dec_file = decrypt_vault(&enc_file.vault_path, &out_dir, &ks, None).expect("decrypt file");
    assert_eq!(fs::read(&dec_file.output_path).unwrap(), file_data);

    // 2. Folder
    let folder_src = work.path().join("ephemeral_dir");
    fs::create_dir_all(folder_src.join("nested")).unwrap();
    fs::write(folder_src.join("nested").join("a.txt"), b"folder data").unwrap();

    let enc_dir = encrypt_path(&folder_src, &vault_dir, &mut ks, &opts, None)
        .expect("encrypt folder with delete_original");
    assert!(enc_dir.original_deleted);
    assert!(!folder_src.exists());

    let dec_dir = decrypt_vault(&enc_dir.vault_path, &out_dir, &ks, None).expect("decrypt folder");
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
        compress: false,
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
        compress: false,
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
fn verification_authenticates_contents_without_publishing_plaintext() {
    let work = TempDirGuard::new("verify_sink").unwrap();
    let mut ks = init_test_keystore(work.path());
    let source = work.path().join("payload.txt");
    fs::write(&source, b"verified without a plaintext output file").unwrap();
    let encrypted = encrypt_path(
        &source,
        &work.path().join("vaults"),
        &mut ks,
        &EncryptOptions::default(),
        None,
    )
    .unwrap();
    let scratch = work.path().join("verification");
    let result = super::decrypt::decrypt_vault_internal(
        &encrypted.vault_path,
        &scratch,
        &ks,
        None,
        None,
        None,
        true,
    )
    .unwrap();
    assert_eq!(result.vault_id, encrypted.vault_id);
    assert_eq!(result.file_count, 1);
    assert!(!result.output_path.exists());
    assert!(
        !scratch.exists(),
        "the empty verification directory is cleaned up"
    );
    assert_eq!(
        fs::read(&source).unwrap(),
        b"verified without a plaintext output file"
    );
}

#[test]
fn removed_extension_is_rejected_by_inspection_decryption_and_verification() {
    let work = TempDirGuard::new("unsupported_extension").unwrap();
    let ks = init_test_keystore(work.path());
    let unsupported = work.path().join("removed.EVAULT");
    fs::write(&unsupported, b"unsupported extension").unwrap();
    assert!(inspect_vault(&unsupported, &ks).is_err());
    assert!(decrypt_vault(&unsupported, &work.path().join("out"), &ks, None).is_err());
    assert!(verify_vault_health(&unsupported, &ks, None).is_err());
    assert!(verify_vault_deep(&unsupported, &ks, None).is_err());
    assert!(!work.path().join("out").exists());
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

    let (mut ks, _) =
        Keystore::initialize_with_params(&db_path, "partial-pass-123", KdfParams::fast_for_test())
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
        compress: false,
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
            fs::write(&src_cb, b"v2 updated content while encrypting").expect("modify source file");
        }
    });

    let options = EncryptOptions {
        delete_original: false,
        delete_mode: Some(OriginalDeleteMode::Permanent),
        compress: false,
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

#[test]
fn inmem_budget_reservation_does_not_overflow_and_reclaims() {
    let used = AtomicU64::new(0);
    assert!(encrypt::try_reserve_inmem(&used, 60, 100));
    assert_eq!(used.load(Ordering::Relaxed), 60);
    // Exceeding budget must fail WITHOUT inflating `used`.
    assert!(!encrypt::try_reserve_inmem(&used, 50, 100));
    assert_eq!(used.load(Ordering::Relaxed), 60);
    // Smaller reservation still fits.
    assert!(encrypt::try_reserve_inmem(&used, 40, 100));
    assert_eq!(used.load(Ordering::Relaxed), 100);
    // Releasing reclaims budget.
    encrypt::release_inmem(&used, 60);
    assert_eq!(used.load(Ordering::Relaxed), 40);
    assert!(encrypt::try_reserve_inmem(&used, 50, 100));
    assert_eq!(used.load(Ordering::Relaxed), 90);
}

#[test]
fn ensure_sufficient_disk_space_rejects_impossible_requirement() {
    let tmp = TempDirGuard::new("disk_check").expect("temp dir");
    assert!(encrypt::ensure_sufficient_disk_space(tmp.path(), 1024, "test").is_ok());
    let err = encrypt::ensure_sufficient_disk_space(tmp.path(), u64::MAX, "test")
        .expect_err("u64::MAX bytes should fail disk space check");
    assert!(err.to_string().contains("Insufficient disk space"));
}

#[test]
fn unpack_tar_flat_rejects_unicode_case_colliding_entries() {
    let tmp = TempDirGuard::new("unicode_collision").expect("temp dir");
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (name, content) in [
            ("Ä.txt", b"upper".as_slice()),
            ("ä.txt", b"lower".as_slice()),
        ] {
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(content.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder.append_data(&mut hdr, name, content).unwrap();
        }
        builder.finish().unwrap();
    }
    let mut cursor = io::Cursor::new(tar_bytes);
    let err = archive::unpack_tar_flat_reader(&mut cursor, tmp.path(), true)
        .expect_err("Unicode case-colliding entries must be rejected");
    assert!(err.to_string().contains("Duplicate or case-colliding"));
}

#[test]
fn verify_all_vaults_reports_healthy_missing_and_corrupted() {
    let tmp = TempDirGuard::new("verify_all").expect("temp dir");
    let ks_path = tmp.path().join("keystore.ffen.db");
    let vaults_dir = tmp.path().join("vaults");
    let (mut ks, _) = Keystore::initialize_with_params(
        &ks_path,
        "test-pass-123",
        crate::keystore::KdfParams::fast_for_test(),
    )
    .expect("init ks");

    let f1 = tmp.path().join("healthy.txt");
    let f2 = tmp.path().join("missing.txt");
    let f3 = tmp.path().join("corrupt.txt");
    fs::write(&f1, b"healthy payload").unwrap();
    fs::write(&f2, b"missing payload").unwrap();
    fs::write(&f3, b"corrupt payload").unwrap();

    let opts = EncryptOptions::default();
    let r1 = encrypt_single_file(&f1, &vaults_dir, &mut ks, &opts, None).unwrap();
    let r2 = encrypt_single_file(&f2, &vaults_dir, &mut ks, &opts, None).unwrap();
    let r3 = encrypt_single_file(&f3, &vaults_dir, &mut ks, &opts, None).unwrap();

    // Remove r2's vault file to simulate missing file, flip a byte in r3 to simulate corruption.
    fs::remove_file(&r2.vault_path).unwrap();
    let mut bytes = fs::read(&r3.vault_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    fs::write(&r3.vault_path, bytes).unwrap();

    let report = verify_all_vaults(&ks, None, None).expect("verify_all_vaults");
    assert_eq!(report.total, 3);
    assert_eq!(report.healthy, 1);
    assert_eq!(report.missing, 1);
    assert_eq!(report.corrupted, 1);

    let by_id = |id: Uuid| {
        report
            .entries
            .iter()
            .find(|e| e.vault_id == id)
            .unwrap()
            .status
            .clone()
    };
    assert_eq!(by_id(r1.vault_id), VaultHealthStatus::Healthy);
    assert_eq!(by_id(r2.vault_id), VaultHealthStatus::MissingFile);
    assert!(matches!(
        by_id(r3.vault_id),
        VaultHealthStatus::Corrupted(_)
    ));
}

#[test]
fn reencrypt_vault_rotates_keys_and_preserves_plaintext() {
    let tmp = TempDirGuard::new("reencrypt").expect("temp dir");
    let ks_path = tmp.path().join("keystore.ffen.db");
    let vaults_dir = tmp.path().join("vaults");
    let out_dir = tmp.path().join("restored");
    let (mut ks, _) = Keystore::initialize_with_params(
        &ks_path,
        "test-pass-123",
        crate::keystore::KdfParams::fast_for_test(),
    )
    .expect("init ks");

    let src_dir = tmp.path().join("secret_folder");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("doc.txt"), b"top secret payload").unwrap();

    let enc = encrypt_path(
        &src_dir,
        &vaults_dir,
        &mut ks,
        &EncryptOptions::default(),
        None,
    )
    .expect("initial encrypt");
    let rotated = reencrypt_vault(&enc.vault_path, &vaults_dir, &mut ks, None, None)
        .expect("reencrypt vault");

    assert_eq!(rotated.old_vault_id, enc.vault_id);
    assert_ne!(rotated.new_vault_id, enc.vault_id);
    assert_ne!(rotated.new_vault_path, enc.vault_path);
    assert!(rotated.new_vault_path.is_file());
    assert_eq!(rotated.layer_count, 3);

    let dec = decrypt_vault(&rotated.new_vault_path, &out_dir, &ks, None).expect("decrypt rotated");
    assert_eq!(
        fs::read(dec.output_path.join("doc.txt")).unwrap(),
        b"top secret payload"
    );
}

#[test]
fn standalone_passphrase_roundtrip_and_wrong_password_rejected() {
    let tmp = TempDirGuard::new("standalone").expect("temp dir");
    let src = tmp.path().join("note.txt");
    let vault = tmp.path().join("note.ffenp");
    let restored = tmp.path().join("restored.txt");
    let bad_out = tmp.path().join("bad.txt");
    fs::write(&src, b"standalone secret without keystore").unwrap();

    encrypt_standalone_file(
        &src,
        &vault,
        "my-standalone-passphrase",
        crate::keystore::KdfParams::fast_for_test(),
        None,
    )
    .expect("encrypt standalone");
    assert!(vault.is_file());

    let err = decrypt_standalone_file(&vault, &bad_out, "wrong-passphrase", None)
        .expect_err("wrong passphrase must fail");
    assert!(matches!(
        err,
        FfenError::AuthenticationFailed | FfenError::Crypto(_)
    ));
    assert!(!bad_out.exists());

    decrypt_standalone_file(&vault, &restored, "my-standalone-passphrase", None)
        .expect("decrypt standalone");
    assert_eq!(
        fs::read(&restored).unwrap(),
        b"standalone secret without keystore"
    );
}
