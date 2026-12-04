//! End-to-end integration tests for the `ffen-cli` binary.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("ffen_cli_test_{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ffen-cli"))
}

#[test]
fn cli_full_lifecycle_encrypt_compress_select_verify_backup_recover_and_standalone() {
    let tmp = TempDirGuard::new("lifecycle");
    let ks_path = tmp.0.join("keystore.ffen.db");
    let pw_file = tmp.0.join("pass.txt");
    fs::write(&pw_file, "cli-strong-pass-123!\n").unwrap();

    // 1. Unknown flag must be rejected
    let bad = Command::new(cli_bin())
        .args(["list", "--keystore", ks_path.to_str().unwrap(), "--bogus"])
        .output()
        .expect("run ffen-cli");
    assert!(!bad.status.success(), "unknown flag must fail");

    // 2. init keystore via --password-file
    let init_out = Command::new(cli_bin())
        .args([
            "init",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--password-file",
            pw_file.to_str().unwrap(),
        ])
        .output()
        .expect("run init");
    assert!(
        init_out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    let recovery_key = init_stdout
        .lines()
        .find_map(|line| line.split_once("shown once): ").map(|(_, rk)| rk.trim()))
        .expect("init must print recovery key")
        .to_string();

    // 3. Prepare folder with 2 files and encrypt with --compress --json
    let src_dir = tmp.0.join("docs");
    fs::create_dir_all(src_dir.join("sub")).unwrap();
    fs::write(src_dir.join("a.txt"), "hello world ".repeat(500)).unwrap();
    fs::write(src_dir.join("sub").join("b.txt"), b"second file payload").unwrap();
    let vaults_dir = tmp.0.join("vaults");

    let enc_out = Command::new(cli_bin())
        .args([
            "encrypt",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--input",
            src_dir.to_str().unwrap(),
            "--out",
            vaults_dir.to_str().unwrap(),
            "--compress",
            "--json",
            "--password-file",
            pw_file.to_str().unwrap(),
        ])
        .output()
        .expect("run encrypt");
    assert!(
        enc_out.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&enc_out.stderr)
    );
    let enc_json: serde_json::Value =
        serde_json::from_slice(&enc_out.stdout).expect("valid encrypt json");
    let vault_path = PathBuf::from(enc_json["vault_path"].as_str().expect("vault_path"));
    assert!(vault_path.is_file());

    // 4. list --json & inspect --json & verify --deep & verify-all --json
    let list_out = Command::new(cli_bin())
        .args([
            "list",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--json",
            "--password-file",
            pw_file.to_str().unwrap(),
        ])
        .output()
        .expect("run list");
    assert!(list_out.status.success());
    let list_json: serde_json::Value =
        serde_json::from_slice(&list_out.stdout).expect("valid list json");
    assert_eq!(list_json.as_array().unwrap().len(), 1);

    let verify_out = Command::new(cli_bin())
        .args([
            "verify",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--vault",
            vault_path.to_str().unwrap(),
            "--deep",
            "--password-file",
            pw_file.to_str().unwrap(),
        ])
        .output()
        .expect("run verify --deep");
    assert!(
        verify_out.status.success(),
        "verify --deep failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    let verify_all_out = Command::new(cli_bin())
        .args([
            "verify-all",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--json",
            "--password-file",
            pw_file.to_str().unwrap(),
        ])
        .output()
        .expect("run verify-all");
    assert!(verify_all_out.status.success());

    // 5. Selective decrypt (--select sub/b.txt)
    let sel_out_dir = tmp.0.join("selected_out");
    let dec_sel = Command::new(cli_bin())
        .args([
            "decrypt",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--vault",
            vault_path.to_str().unwrap(),
            "--out",
            sel_out_dir.to_str().unwrap(),
            "--select",
            "sub/b.txt",
            "--password-file",
            pw_file.to_str().unwrap(),
        ])
        .output()
        .expect("run selective decrypt");
    assert!(
        dec_sel.status.success(),
        "selective decrypt failed: {}",
        String::from_utf8_lossy(&dec_sel.stderr)
    );
    assert_eq!(
        fs::read(sel_out_dir.join("docs").join("sub").join("b.txt")).unwrap(),
        b"second file payload"
    );
    assert!(!sel_out_dir.join("docs").join("a.txt").exists());

    // 6. Backup export & cryptographic backup verify
    let backup_path = tmp.0.join("backup.ffen.db");
    let bk_exp = Command::new(cli_bin())
        .args([
            "backup-export",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--out",
            backup_path.to_str().unwrap(),
            "--password-file",
            pw_file.to_str().unwrap(),
        ])
        .output()
        .expect("run backup-export");
    assert!(bk_exp.status.success());

    let bk_ver = Command::new(cli_bin())
        .args([
            "backup-verify",
            "--backup",
            backup_path.to_str().unwrap(),
            "--with-password",
            "--password-file",
            pw_file.to_str().unwrap(),
        ])
        .output()
        .expect("run backup-verify");
    assert!(bk_ver.status.success());

    // 7. Recover keystore with recovery key and new password
    let new_pw_file = tmp.0.join("new_pass.txt");
    fs::write(&new_pw_file, "recovered-new-pass-456!\n").unwrap();
    let rec_out = Command::new(cli_bin())
        .args([
            "recover",
            "--keystore",
            ks_path.to_str().unwrap(),
            "--recovery-key",
            &recovery_key,
            "--password-file",
            new_pw_file.to_str().unwrap(),
        ])
        .output()
        .expect("run recover");
    assert!(
        rec_out.status.success(),
        "recover failed: {}",
        String::from_utf8_lossy(&rec_out.stderr)
    );

    // 8. Standalone .ffenp roundtrip
    let standalone_src = tmp.0.join("secret.txt");
    fs::write(&standalone_src, b"standalone secret message").unwrap();
    let standalone_vault = tmp.0.join("secret.ffenp");
    let standalone_out = tmp.0.join("secret_dec.txt");

    let st_enc = Command::new(cli_bin())
        .args([
            "encrypt-standalone",
            "--input",
            standalone_src.to_str().unwrap(),
            "--out",
            standalone_vault.to_str().unwrap(),
            "--password-file",
            pw_file.to_str().unwrap(),
        ])
        .output()
        .expect("run encrypt-standalone");
    assert!(st_enc.status.success());

    let st_dec = Command::new(cli_bin())
        .args([
            "decrypt-standalone",
            "--vault",
            standalone_vault.to_str().unwrap(),
            "--out",
            standalone_out.to_str().unwrap(),
            "--password-file",
            pw_file.to_str().unwrap(),
        ])
        .output()
        .expect("run decrypt-standalone");
    assert!(st_dec.status.success());
    assert_eq!(
        fs::read(&standalone_out).unwrap(),
        b"standalone secret message"
    );
}
