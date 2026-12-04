//! Headless CLI & emergency recovery tool for `ffen` vaults.
//!
//! Password input priority:
//! 1. `--password-file <path>`
//! 2. `FFEN_PASSWORD` environment variable
//! 3. Interactive hidden TTY prompt (or stdin line when piped)

use std::collections::HashMap;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use zeroize::{Zeroize, Zeroizing};

use ffen::config::OriginalDeleteMode;
use ffen::keystore::{KdfParams, Keystore};
use ffen::pipeline::{
    decrypt_standalone_file, decrypt_vault, decrypt_vault_selected, encrypt_path,
    encrypt_standalone_file, inspect_vault, reencrypt_vault, verify_all_vaults, verify_vault_deep,
    verify_vault_health, EncryptOptions, VaultHealthStatus,
};

fn usage() {
    eprintln!(
        "ffen-cli {} — Headless encryption & emergency recovery tool\n\n\
         Password input: --password-file <path>, FFEN_PASSWORD env var, hidden TTY prompt, or stdin.\n\n\
         Global options:\n\
         \x20 --password-file <path>   Read master password / passphrase from file\n\
         \x20 --json                     Emit machine-readable JSON output (list, inspect, verify-all, encrypt, decrypt)\n\
         \x20 -V, --version            Print version\n\n\
         Subcommands:\n\
         \x20 init               --keystore <db>\n\
         \x20 list               --keystore <db> [--json]\n\
         \x20 inspect            --keystore <db> --vault <file> [--json]\n\
         \x20 encrypt            --keystore <db> --input <path> --out <dir> [--compress] [--delete-mode trash|permanent|wipe] [--json]\n\
         \x20 decrypt            --keystore <db> --vault <file> --out <dir> [--select <rel_path>]... [--json]\n\
         \x20 verify             --keystore <db> --vault <file> [--deep]\n\
         \x20 verify-all         --keystore <db> [--json]\n\
         \x20 reencrypt          --keystore <db> --vault <file> --out <dir>\n\
         \x20 recover            --keystore <db> --recovery-key <key>\n\
         \x20 change-password    --keystore <db> [--upgrade-kdf]\n\
         \x20 backup-export      --keystore <db> --out <file>\n\
         \x20 backup-verify      --backup <file> [--with-password]\n\
         \x20 encrypt-standalone --input <file> --out <file.ffenp> [--calibrated]\n\
         \x20 decrypt-standalone --vault <file.ffenp> --out <file>",
        env!("CARGO_PKG_VERSION")
    );
}

/// Strict CLI flag parser that supports `--key value`, `--key=value`, repeated flags,
/// boolean switches, and rejects unknown or malformed flags.
struct ParsedArgs {
    values: HashMap<String, Vec<String>>,
    flags: Vec<String>,
}

impl ParsedArgs {
    fn parse(args: &[String], value_flags: &[&str], bool_flags: &[&str]) -> Result<Self, String> {
        let mut values: HashMap<String, Vec<String>> = HashMap::new();
        let mut flags = Vec::new();
        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            if let Some((k, v)) = arg.split_once('=') {
                if value_flags.contains(&k) {
                    if v.is_empty() {
                        return Err(format!("Flag '{k}' requires a non-empty value"));
                    }
                    values.entry(k.to_string()).or_default().push(v.to_string());
                    i += 1;
                    continue;
                }
                return Err(format!("Unknown argument: {arg}"));
            }
            if bool_flags.contains(&arg.as_str()) {
                flags.push(arg.clone());
                i += 1;
                continue;
            }
            if value_flags.contains(&arg.as_str()) {
                let Some(val) = args.get(i + 1) else {
                    return Err(format!("Missing value for argument: {arg}"));
                };
                if val.starts_with("--")
                    && (value_flags.contains(&val.as_str()) || bool_flags.contains(&val.as_str()))
                {
                    return Err(format!(
                        "Missing value for argument: {arg} (got flag {val})"
                    ));
                }
                values.entry(arg.clone()).or_default().push(val.clone());
                i += 2;
                continue;
            }
            return Err(format!("Unknown or unexpected argument: {arg}"));
        }
        Ok(Self { values, flags })
    }

    fn require(&self, name: &str) -> Result<String, String> {
        self.values
            .get(name)
            .and_then(|v| v.last())
            .cloned()
            .ok_or_else(|| format!("Missing required argument: {name}"))
    }

    fn optional(&self, name: &str) -> Option<String> {
        self.values.get(name).and_then(|v| v.last()).cloned()
    }

    fn all(&self, name: &str) -> Vec<String> {
        self.values.get(name).cloned().unwrap_or_default()
    }

    fn has_flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }
}

fn read_line_hidden_if_tty(prompt: &str) -> Result<Zeroizing<String>, String> {
    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();
    if is_tty {
        eprint!("{prompt}");
        let _ = io::stderr().flush();
    }

    #[cfg(windows)]
    let prev_mode = if is_tty {
        windows_tty::disable_echo()
    } else {
        None
    };

    let mut line = String::new();
    let read_res = stdin.lock().read_line(&mut line);

    #[cfg(windows)]
    if let Some((handle, mode)) = prev_mode {
        windows_tty::restore_echo(handle, mode);
    }
    if is_tty {
        eprintln!();
    }

    read_res.map_err(|e| format!("Failed to read password from stdin: {e}"))?;
    let trimmed = Zeroizing::new(line.trim_end_matches(&['\r', '\n'][..]).to_string());
    line.zeroize();
    Ok(trimmed)
}

#[cfg(windows)]
mod windows_tty {
    use std::ffi::c_void;

    const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
    const ENABLE_ECHO_INPUT: u32 = 0x0004;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> *mut c_void;
        fn GetConsoleMode(h_console_handle: *mut c_void, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console_handle: *mut c_void, dw_mode: u32) -> i32;
    }

    pub(super) fn disable_echo() -> Option<(*mut c_void, u32)> {
        // SAFETY: Standard Win32 console handle & mode APIs with valid pointer.
        unsafe {
            let handle = GetStdHandle(STD_INPUT_HANDLE);
            if handle.is_null() {
                return None;
            }
            let mut mode: u32 = 0;
            if GetConsoleMode(handle, &mut mode) == 0 {
                return None;
            }
            if SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) == 0 {
                return None;
            }
            Some((handle, mode))
        }
    }

    pub(super) fn restore_echo(handle: *mut c_void, mode: u32) {
        // SAFETY: Restores the exact handle and console mode saved by `disable_echo`.
        unsafe {
            let _ = SetConsoleMode(handle, mode);
        }
    }
}

fn read_secret(
    parsed: &ParsedArgs,
    env_var: &str,
    prompt: &str,
) -> Result<Zeroizing<String>, String> {
    if let Some(pw_file) = parsed.optional("--password-file") {
        let mut raw = std::fs::read_to_string(&pw_file)
            .map_err(|e| format!("Failed to read --password-file '{pw_file}': {e}"))?;
        let trimmed = Zeroizing::new(raw.trim_end_matches(&['\r', '\n'][..]).to_string());
        raw.zeroize();
        if trimmed.is_empty() {
            return Err(format!("Password file '{pw_file}' is empty"));
        }
        return Ok(trimmed);
    }
    if let Ok(mut val) = std::env::var(env_var) {
        if !val.is_empty() {
            let out = Zeroizing::new(val.clone());
            val.zeroize();
            return Ok(out);
        }
    }
    let trimmed = read_line_hidden_if_tty(prompt)?;
    if trimmed.is_empty() {
        return Err(format!(
            "No password provided (use --password-file, set {env_var}, or enter via stdin)"
        ));
    }
    Ok(trimmed)
}

fn parse_delete_mode(value: &str) -> Result<OriginalDeleteMode, String> {
    match value.to_ascii_lowercase().as_str() {
        "trash" => Ok(OriginalDeleteMode::Trash),
        "permanent" => Ok(OriginalDeleteMode::Permanent),
        "wipe" | "secure-wipe" | "secure_wipe" => Ok(OriginalDeleteMode::SecureWipe),
        other => Err(format!(
            "Invalid --delete-mode '{other}' (expected: trash, permanent, wipe)"
        )),
    }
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
    if matches!(cmd, "-V" | "--version") {
        println!("ffen-cli {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let rest = &args[1..];
    match cmd {
        "init" => {
            let p = ParsedArgs::parse(rest, &["--keystore", "--password-file"], &[])?;
            let ks_path = PathBuf::from(p.require("--keystore")?);
            let pw = read_secret(&p, "FFEN_PASSWORD", "New master password: ")?;
            let (_ks, rk) = Keystore::initialize_calibrated(&ks_path, &pw)
                .map_err(|e| format!("Failed to initialize keystore: {e}"))?;
            println!("Keystore initialized: {}", ks_path.display());
            println!("Recovery Key (save offline, shown once): {rk}");
            Ok(())
        }
        "list" => {
            let p = ParsedArgs::parse(rest, &["--keystore", "--password-file"], &["--json"])?;
            let ks_path = PathBuf::from(p.require("--keystore")?);
            let pw = read_secret(&p, "FFEN_PASSWORD", "Master password: ")?;
            let ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let vaults = ks.list_vaults().map_err(|e| e.to_string())?;
            if p.has_flag("--json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&vaults).map_err(|e| e.to_string())?
                );
            } else {
                for v in vaults {
                    println!(
                        "{}\t{}\t{}\t{}",
                        v.id,
                        v.original_name,
                        v.algorithm,
                        v.vault_path.as_deref().unwrap_or("<no path>")
                    );
                }
            }
            Ok(())
        }
        "inspect" => {
            let p = ParsedArgs::parse(
                rest,
                &["--keystore", "--vault", "--password-file"],
                &["--json"],
            )?;
            let ks_path = PathBuf::from(p.require("--keystore")?);
            let vault_path = PathBuf::from(p.require("--vault")?);
            let pw = read_secret(&p, "FFEN_PASSWORD", "Master password: ")?;
            let ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let info = inspect_vault(&vault_path, &ks).map_err(|e| e.to_string())?;
            if p.has_flag("--json") {
                let json = serde_json::json!({
                    "vault_id": info.vault_id,
                    "root_name": info.root_name,
                    "is_single_file": info.is_single_file,
                    "layer_count": info.layer_count,
                    "empty_dirs": info.empty_dirs,
                    "entries": info.entries.iter().map(|e| serde_json::json!({
                        "rel_path": e.rel_path,
                        "plaintext_size": e.plaintext_size,
                    })).collect::<Vec<_>>(),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?
                );
            } else {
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
            }
            Ok(())
        }
        "encrypt" => {
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--keystore",
                    "--input",
                    "--out",
                    "--delete-mode",
                    "--password-file",
                ],
                &["--compress", "--json"],
            )?;
            let ks_path = PathBuf::from(p.require("--keystore")?);
            let input = PathBuf::from(p.require("--input")?);
            let out_dir = PathBuf::from(p.require("--out")?);
            let delete_mode = match p.optional("--delete-mode") {
                Some(m) => Some(parse_delete_mode(&m)?),
                None => None,
            };
            let opts = EncryptOptions {
                delete_original: false,
                delete_mode,
                compress: p.has_flag("--compress"),
                cancel: None,
            };
            let pw = read_secret(&p, "FFEN_PASSWORD", "Master password: ")?;
            let mut ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let res =
                encrypt_path(&input, &out_dir, &mut ks, &opts, None).map_err(|e| e.to_string())?;
            if p.has_flag("--json") {
                let json = serde_json::json!({
                    "vault_id": res.vault_id,
                    "vault_path": res.vault_path,
                    "layer_count": res.layer_count,
                    "file_count": res.file_count,
                    "total_plaintext_bytes": res.total_plaintext_bytes,
                    "original_deleted": res.original_deleted,
                    "original_delete_warning": res.original_delete_warning,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Encrypted -> {} (id={}, layers={}, files={})",
                    res.vault_path.display(),
                    res.vault_id,
                    res.layer_count,
                    res.file_count
                );
            }
            Ok(())
        }
        "decrypt" => {
            let p = ParsedArgs::parse(
                rest,
                &[
                    "--keystore",
                    "--vault",
                    "--out",
                    "--select",
                    "--password-file",
                ],
                &["--json"],
            )?;
            let ks_path = PathBuf::from(p.require("--keystore")?);
            let vault_path = PathBuf::from(p.require("--vault")?);
            let out_dir = PathBuf::from(p.require("--out")?);
            let selected = p.all("--select");
            let pw = read_secret(&p, "FFEN_PASSWORD", "Master password: ")?;
            let ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let res = if selected.is_empty() {
                decrypt_vault(&vault_path, &out_dir, &ks, None)
            } else {
                decrypt_vault_selected(&vault_path, &out_dir, &ks, &selected, None, None)
            }
            .map_err(|e| e.to_string())?;
            if p.has_flag("--json") {
                let json = serde_json::json!({
                    "vault_id": res.vault_id,
                    "output_path": res.output_path,
                    "layer_count": res.layer_count,
                    "file_count": res.file_count,
                    "total_plaintext_bytes": res.total_plaintext_bytes,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Decrypted -> {} (files={}, bytes={})",
                    res.output_path.display(),
                    res.file_count,
                    res.total_plaintext_bytes
                );
            }
            Ok(())
        }
        "verify" => {
            let p = ParsedArgs::parse(
                rest,
                &["--keystore", "--vault", "--password-file"],
                &["--deep"],
            )?;
            let ks_path = PathBuf::from(p.require("--keystore")?);
            let vault_path = PathBuf::from(p.require("--vault")?);
            let pw = read_secret(&p, "FFEN_PASSWORD", "Master password: ")?;
            let ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let id = if p.has_flag("--deep") {
                verify_vault_deep(&vault_path, &ks, None)
            } else {
                verify_vault_health(&vault_path, &ks, None)
            }
            .map_err(|e| e.to_string())?;
            println!("OK\t{id}\t{}", vault_path.display());
            Ok(())
        }
        "verify-all" => {
            let p = ParsedArgs::parse(rest, &["--keystore", "--password-file"], &["--json"])?;
            let ks_path = PathBuf::from(p.require("--keystore")?);
            let pw = read_secret(&p, "FFEN_PASSWORD", "Master password: ")?;
            let ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            let report = verify_all_vaults(&ks, None, None).map_err(|e| e.to_string())?;
            if p.has_flag("--json") {
                let entries: Vec<_> = report
                    .entries
                    .iter()
                    .map(|e| {
                        let (status, reason) = match &e.status {
                            VaultHealthStatus::Healthy => ("OK", None),
                            VaultHealthStatus::MissingPath => ("MISSING_PATH", None),
                            VaultHealthStatus::MissingFile => ("MISSING_FILE", None),
                            VaultHealthStatus::Corrupted(r) => ("CORRUPTED", Some(r.as_str())),
                        };
                        serde_json::json!({
                            "vault_id": e.vault_id,
                            "original_name": e.original_name,
                            "vault_path": e.vault_path,
                            "status": status,
                            "reason": reason,
                        })
                    })
                    .collect();
                let json = serde_json::json!({
                    "total": report.total,
                    "healthy": report.healthy,
                    "missing": report.missing,
                    "corrupted": report.corrupted,
                    "entries": entries,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?
                );
            } else {
                for entry in &report.entries {
                    match &entry.status {
                        VaultHealthStatus::Healthy => {
                            println!("OK\t{}\t{}", entry.vault_id, entry.original_name);
                        }
                        VaultHealthStatus::MissingPath => {
                            println!("MISSING_PATH\t{}\t{}", entry.vault_id, entry.original_name);
                        }
                        VaultHealthStatus::MissingFile => {
                            println!("MISSING_FILE\t{}\t{}", entry.vault_id, entry.original_name);
                        }
                        VaultHealthStatus::Corrupted(reason) => {
                            println!(
                                "CORRUPTED\t{}\t{}\t{}",
                                entry.vault_id, entry.original_name, reason
                            );
                        }
                    }
                }
                println!(
                    "Summary: {}/{} healthy ({} missing, {} corrupted)",
                    report.healthy, report.total, report.missing, report.corrupted
                );
            }
            if report.corrupted > 0 || report.missing > 0 {
                return Err("One or more vaults failed health verification".to_string());
            }
            Ok(())
        }
        "reencrypt" => {
            let p = ParsedArgs::parse(
                rest,
                &["--keystore", "--vault", "--out", "--password-file"],
                &[],
            )?;
            let ks_path = PathBuf::from(p.require("--keystore")?);
            let vault_path = PathBuf::from(p.require("--vault")?);
            let out_dir = PathBuf::from(p.require("--out")?);
            let pw = read_secret(&p, "FFEN_PASSWORD", "Master password: ")?;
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
        "recover" => {
            let p = ParsedArgs::parse(
                rest,
                &["--keystore", "--recovery-key", "--password-file"],
                &[],
            )?;
            let ks_path = PathBuf::from(p.require("--keystore")?);
            let recovery_key = Zeroizing::new(p.require("--recovery-key")?);
            let new_pw = read_secret(&p, "FFEN_PASSWORD", "New master password: ")?;
            let ks = Keystore::unlock_with_recovery_key(&ks_path, &recovery_key, &new_pw)
                .map_err(|e| e.to_string())?;
            println!(
                "Recovered keystore '{}' ({} records preserved)",
                ks_path.display(),
                ks.record_count()
            );
            Ok(())
        }
        "change-password" => {
            let p =
                ParsedArgs::parse(rest, &["--keystore", "--password-file"], &["--upgrade-kdf"])?;
            let ks_path = PathBuf::from(p.require("--keystore")?);
            let current_pw = read_secret(&p, "FFEN_PASSWORD", "Current master password: ")?;
            let new_pw = if let Ok(mut val) = std::env::var("FFEN_NEW_PASSWORD") {
                if !val.is_empty() {
                    let out = Zeroizing::new(val.clone());
                    val.zeroize();
                    out
                } else {
                    read_line_hidden_if_tty("New master password: ")?
                }
            } else {
                read_line_hidden_if_tty("New master password: ")?
            };
            if new_pw.is_empty() {
                return Err("New master password must not be empty".to_string());
            }
            let mut ks = Keystore::unlock(&ks_path, &current_pw).map_err(|e| e.to_string())?;
            let new_kdf = if p.has_flag("--upgrade-kdf") {
                Some(KdfParams::calibrate(std::time::Duration::from_millis(500)))
            } else {
                None
            };
            ks.change_master_password_with_kdf(&current_pw, &new_pw, new_kdf)
                .map_err(|e| e.to_string())?;
            println!("Master password updated for '{}'", ks_path.display());
            Ok(())
        }
        "backup-export" => {
            let p = ParsedArgs::parse(rest, &["--keystore", "--out", "--password-file"], &[])?;
            let ks_path = PathBuf::from(p.require("--keystore")?);
            let out_path = PathBuf::from(p.require("--out")?);
            let pw = read_secret(&p, "FFEN_PASSWORD", "Master password: ")?;
            let ks = Keystore::unlock(&ks_path, &pw).map_err(|e| e.to_string())?;
            ks.export_backup(&out_path).map_err(|e| e.to_string())?;
            println!("Exported keystore backup -> {}", out_path.display());
            Ok(())
        }
        "backup-verify" => {
            let p =
                ParsedArgs::parse(rest, &["--backup", "--password-file"], &["--with-password"])?;
            let backup_path = PathBuf::from(p.require("--backup")?);
            if p.has_flag("--with-password") {
                let pw = read_secret(&p, "FFEN_PASSWORD", "Master password: ")?;
                let count = Keystore::verify_backup_with_password(&backup_path, &pw)
                    .map_err(|e| e.to_string())?;
                println!(
                    "Backup verified cryptographically: {} ({count} key records)",
                    backup_path.display()
                );
            } else {
                Keystore::verify_backup(&backup_path).map_err(|e| e.to_string())?;
                println!("Backup structure verified: {}", backup_path.display());
            }
            Ok(())
        }
        "encrypt-standalone" => {
            let p = ParsedArgs::parse(
                rest,
                &["--input", "--out", "--password-file"],
                &["--calibrated"],
            )?;
            let input = PathBuf::from(p.require("--input")?);
            let out_path = PathBuf::from(p.require("--out")?);
            let pw = read_secret(&p, "FFEN_PASSWORD", "Passphrase: ")?;
            let kdf = if p.has_flag("--calibrated") {
                KdfParams::calibrate(std::time::Duration::from_millis(500))
            } else {
                KdfParams::default()
            };
            let path = encrypt_standalone_file(&input, &out_path, &pw, kdf, None)
                .map_err(|e| e.to_string())?;
            println!("Encrypted standalone vault -> {}", path.display());
            Ok(())
        }
        "decrypt-standalone" => {
            let p = ParsedArgs::parse(rest, &["--vault", "--out", "--password-file"], &[])?;
            let vault_path = PathBuf::from(p.require("--vault")?);
            let out_path = PathBuf::from(p.require("--out")?);
            let pw = read_secret(&p, "FFEN_PASSWORD", "Passphrase: ")?;
            let path = decrypt_standalone_file(&vault_path, &out_path, &pw, None)
                .map_err(|e| e.to_string())?;
            println!("Decrypted standalone vault -> {}", path.display());
            Ok(())
        }
        other => {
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
