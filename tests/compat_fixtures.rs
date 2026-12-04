//! Backwards-compatibility regression tests against frozen v1 `.ffen` and legacy `.evault`
//! binary fixtures stored under `tests/fixtures/v1/`.

use std::fs;
use std::path::{Path, PathBuf};

use uuid::Uuid;

use ffen::keystore::Keystore;
use ffen::pipeline::{decrypt_vault, inspect_vault, verify_vault_health};

const FIXTURE_PASSWORD: &str = "ffen-v1-compat-password";

fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("v1")
}

#[test]
fn frozen_v1_single_file_ffen_and_legacy_evault_decrypt_cleanly() {
    let dir = fixtures_dir();
    let ks = Keystore::unlock(&dir.join("keystore.ffen.db"), FIXTURE_PASSWORD)
        .expect("unlock frozen v1 keystore");

    let out_root = std::env::temp_dir().join(format!("ffen_compat_out_{}", Uuid::new_v4()));
    fs::create_dir_all(&out_root).unwrap();

    // 1. Frozen v1 single-file `.ffen` (2-layer)
    let file_vault = dir.join("sample_file_v1.ffen");
    verify_vault_health(&file_vault, &ks, None).expect("verify frozen single-file .ffen");
    let info = inspect_vault(&file_vault, &ks).expect("inspect frozen single-file .ffen");
    assert!(info.is_single_file);
    assert_eq!(info.layer_count, 2);
    assert_eq!(info.root_name, "hello.txt");

    let dec_file =
        decrypt_vault(&file_vault, &out_root.join("file_out"), &ks, None).expect("decrypt .ffen");
    assert_eq!(
        fs::read(&dec_file.output_path).unwrap(),
        b"Frozen v1 single-file plaintext payload for backwards compatibility."
    );

    // 2. Frozen legacy `.evault` extension (same wire format)
    let legacy_vault = dir.join("legacy_v1.evault");
    verify_vault_health(&legacy_vault, &ks, None).expect("verify frozen .evault");
    let dec_legacy = decrypt_vault(&legacy_vault, &out_root.join("legacy_out"), &ks, None)
        .expect("decrypt legacy .evault");
    assert_eq!(
        fs::read(&dec_legacy.output_path).unwrap(),
        b"Frozen v1 single-file plaintext payload for backwards compatibility."
    );

    // 3. Frozen v1 nested folder `.ffen` (3-layer)
    let folder_vault = dir.join("sample_folder_v1.ffen");
    verify_vault_health(&folder_vault, &ks, None).expect("verify frozen folder .ffen");
    let folder_info = inspect_vault(&folder_vault, &ks).expect("inspect frozen folder .ffen");
    assert!(!folder_info.is_single_file);
    assert_eq!(folder_info.layer_count, 3);
    assert_eq!(folder_info.root_name, "compat_folder");

    let dec_folder = decrypt_vault(&folder_vault, &out_root.join("folder_out"), &ks, None)
        .expect("decrypt frozen folder .ffen");
    assert_eq!(
        fs::read(dec_folder.output_path.join("a.txt")).unwrap(),
        b"folder file A"
    );
    assert_eq!(
        fs::read(dec_folder.output_path.join("sub").join("b.txt")).unwrap(),
        b"nested file B"
    );
    assert!(dec_folder.output_path.join("empty_sub").is_dir());

    let _ = fs::remove_dir_all(&out_root);
}

#[test]
fn standalone_ffenp_wire_format_v1_roundtrip_and_header_contract() {
    use ffen::keystore::KdfParams;
    use ffen::pipeline::{decrypt_standalone_file, encrypt_standalone_file};

    let out_root = std::env::temp_dir().join(format!("ffenp_compat_{}", Uuid::new_v4()));
    fs::create_dir_all(&out_root).unwrap();
    let src = out_root.join("note.txt");
    let vault = out_root.join("note.ffenp");
    let dec = out_root.join("note_out.txt");
    fs::write(&src, b"FFENP1 compatibility payload").unwrap();

    let kdf = KdfParams {
        m_cost: 16_384,
        t_cost: 2,
        p_cost: 1,
    };
    encrypt_standalone_file(&src, &vault, "compat-pass-123", kdf, None).expect("encrypt ffenp");

    // Verify wire header magic ("FFENP1") + KDF fields + embedded FFEN stream magic at offset 34.
    let raw = fs::read(&vault).unwrap();
    assert!(raw.len() > 38);
    assert_eq!(&raw[0..6], b"FFENP1");
    assert_eq!(u32::from_le_bytes(raw[6..10].try_into().unwrap()), 16_384);
    assert_eq!(u32::from_le_bytes(raw[10..14].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw[14..18].try_into().unwrap()), 1);
    assert_eq!(&raw[34..38], b"FFEN");

    decrypt_standalone_file(&vault, &dec, "compat-pass-123", None).expect("decrypt ffenp");
    assert_eq!(fs::read(&dec).unwrap(), b"FFENP1 compatibility payload");
    let _ = fs::remove_dir_all(&out_root);
}
