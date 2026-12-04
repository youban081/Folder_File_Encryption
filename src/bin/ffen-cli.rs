//! Headless CLI & emergency recovery tool for `ffen` vaults.
//!
//! Reads the master password (or standalone passphrase) from the `FFEN_PASSWORD`
//! environment variable, or from standard input if `FFEN_PASSWORD` is unset.

use std::io::{self, BufRead};
use std::path::PathBuf;
use std::process::ExitCode;

use zeroize::Zeroizing;

use ffen::keystore::{KdfParams, Keystore};
use ffen::pipeline::{
    self, decrypt_standalone_file, decrypt_vault, encrypt_path, encrypt_standalone_file,
    inspect_vault, reencrypt_vault, verify_all_vaults, EncryptOptions, VaultHealthStatus,
};

fn usage() {
    eprintln!(
        "ffen-cli — Headless encryption & emergency recovery tool\n\n\
         Password input: set FFEN_PASSWORD env var or pipe password on stdin.\n\n\
         Subcommands:\n\
         \x20 init               --keystore <db>\n\
         \x20 list               --keystore <db>\n\
         \x20 inspect            --keystore <db> --vault <file>\n\
         \x20 encrypt            --keystore <db> --input <path> --out <dir>\n\
         \x20 decrypt            --keystore <db> --vault <file> --out <dir>\n\
         \x20 verify-all         --keystore <db>\n\
         \x20 reencrypt          --keystore <db> --vault <file> --out <dir>\n\
         \x20 encrypt-standalone --input <file> --out <file.ffenp>\n\
         \x20 decrypt-standalone --vault <file.ffenp> --out <file>"
    );
}

fn flag_value(args: &[String], name: &str) -> Result<String, String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
        .ok_or_else(|| format!("Missing required argument: {name}"))
}

fn read_secret(env_var: &str) -> Result<Zeroizing<String>, String> {
    if let Ok(val) = std::env::var(env_var) {
        if !val.is_empty() {
            return Ok(Zeroizing::new(val));
        }
    }
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("Failed to read password from stdin: {e}"))?;
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
    if trimmed.is_empty() {
        return Err(format!(
            "No password provided (set {env_var} or pass via stdin)"
        ));
    }
    Ok(Zeroizing::new(trimmed))
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        usage();
        return Err("No subcommand provided".to_string());
    };

    if matches!(cmd, "-h" | "--help" | "help") {
        usage();
        return Ok(());
    }

    let rest = &args[1..];
    match cmd {
        "init" => {
            let ks_path = PathBuf::from(flag_value(rest, "--keystore")?);
            let pw = read_secret("FFEN_PASSWORD")?;
            let (_ks, rk) = Keystore::initialize_calibrated(&ks_path, &pw)
                .map_err(|e| format!("Failed to initialize keystore: {e}"))?;
            println!("Keystore initialized: {}", ks_path.display());
            println!("Recovery Key (save offline, shown once): {rk}");
            Ok(())
        }
        "list" => {
            let ks_path = PathBuf::from(flag_value(rest, "--keystore")?);
            let pw = read_secret("FFEN_PASSWORD")?;
            let ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let vaults = ks.list_vaults().map_err(|e| e.to_string())?;
            for v in vaults {
                println!(
                    "{}\t{}\t{}\t{}",
                    v.id,
                    v.original_name,
                    v.algorithm,
                    v.vault_path.as_deref().unwrap_or("<no path>")
                );
            }
            Ok(())
        }
        "inspect" => {
            let ks_path = PathBuf::from(flag_value(rest, "--keystore")?);
            let vault_path = PathBuf::from(flag_value(rest, "--vault")?);
            let pw = read_secret("FFEN_PASSWORD")?;
            let ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let info = inspect_vault(&vault_path, &ks).map_err(|e| e.to_string())?;
            println!(
                "Vault {} (root: {}, layers: {}, files: {})",
                info.vault_id,
                info.root_name,
                info.layer_count,
                info.entries.len()
            );
            for entry in info.entries {
                println!("  {}\t{} B", entry.rel_path, entry.plaintext_size);
            }
            Ok(())
        }
        "encrypt" => {
            let ks_path = PathBuf::from(flag_value(rest, "--keystore")?);
            let input = PathBuf::from(flag_value(rest, "--input")?);
            let out_dir = PathBuf::from(flag_value(rest, "--out")?);
            let pw = read_secret("FFEN_PASSWORD")?;
            let mut ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let res = encrypt_path(&input, &out_dir, &mut ks, &EncryptOptions::default(), None)
                .map_err(|e| e.to_string())?;
            println!(
                "Encrypted -> {} (id={}, layers={}, files={})",
                res.vault_path.display(),
                res.vault_id,
                res.layer_count,
                res.file_count
            );
            Ok(())
        }
        "decrypt" => {
            let ks_path = PathBuf::from(flag_value(rest, "--keystore")?);
            let vault_path = PathBuf::from(flag_value(rest, "--vault")?);
            let out_dir = PathBuf::from(flag_value(rest, "--out")?);
            let pw = read_secret("FFEN_PASSWORD")?;
            let ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let res = decrypt_vault(&vault_path, &out_dir, &ks, None).map_err(|e| e.to_string())?;
            println!(
                "Decrypted -> {} (files={}, bytes={})",
                res.output_path.display(),
                res.file_count,
                res.total_plaintext_bytes
            );
            Ok(())
        }
        "verify-all" => {
            let ks_path = PathBuf::from(flag_value(rest, "--keystore")?);
            let pw = read_secret("FFEN_PASSWORD")?;
            let ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let report = verify_all_vaults(&ks, None, None).map_err(|e| e.to_string())?;
            for entry in &report.entries {
                let tag = match &entry.status {
                    VaultHealthStatus::Healthy => "OK",
                    VaultHealthStatus::MissingPath => "MISSING_PATH",
                    VaultHealthStatus::MissingFile => "MISSING_FILE",
                    VaultHealthStatus::Corrupted(_) => "CORRUPTED",
                };
                println!("{tag}\t{}\t{}", entry.vault_id, entry.original_name);
            }
            println!(
                "Summary: {}/{} healthy ({} missing, {} corrupted)",
                report.healthy, report.total, report.missing, report.corrupted
            );
            if report.corrupted > 0 || report.missing > 0 {
                return Err("One or more vaults failed health verification".to_string());
            }
            Ok(())
        }
        "reencrypt" => {
            let ks_path = PathBuf::from(flag_value(rest, "--keystore")?);
            let vault_path = PathBuf::from(flag_value(rest, "--vault")?);
            let out_dir = PathBuf::from(flag_value(rest, "--out")?);
            let pw = read_secret("FFEN_PASSWORD")?;
            let mut ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let res = reencrypt_vault(&vault_path, &out_dir, &mut ks, None, None)
                .map_err(|e| e.to_string())?;
            println!(
                "Re-encrypted {} -> {} (new_id={})",
                res.old_vault_id,
                res.new_vault_path.display(),
                res.new_vault_id
            );
            Ok(())
        }
        "encrypt-standalone" => {
            let input = PathBuf::from(flag_value(rest, "--input")?);
            let out_path = PathBuf::from(flag_value(rest, "--out")?);
            let pw = read_secret("FFEN_PASSWORD")?;
            let kdf = KdfParams::default();
            let path = encrypt_standalone_file(&input, &out_path, &pw, kdf, None)
                .map_err(|e| e.to_string())?;
            println!("Encrypted standalone vault -> {}", path.display());
            Ok(())
        }
        "decrypt-standalone" => {
            let vault_path = PathBuf::from(flag_value(rest, "--vault")?);
            let out_path = PathBuf::from(flag_value(rest, "--out")?);
            let pw = read_secret("FFEN_PASSWORD")?;
            let path = decrypt_standalone_file(&vault_path, &out_path, &pw, None)
                .map_err(|e| e.to_string())?;
            println!("Decrypted standalone vault -> {}", path.display());
            Ok(())
        }
        other => {
            let _ = pipeline::STANDALONE_EXTENSION;
            usage();
            Err(format!("Unknown subcommand: {other}"))
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
