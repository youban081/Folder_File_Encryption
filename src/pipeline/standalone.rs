//! Standalone passphrase-encrypted file format (`.ffenp`) that requires no `keystore.ffen.db`.
//!
//! Wire layout:
//! - `magic`: 6 bytes `b"FFENP1"`
//! - `m_cost`: `u32` LE (Argon2id KiB)
//! - `t_cost`: `u32` LE (Argon2id iterations)
//! - `p_cost`: `u32` LE (Argon2id lanes)
//! - `salt`: 16 random bytes
//! - `stream`: standard `FFEN` v1 chunked `XChaCha20-Poly1305` AEAD stream

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rand::rngs::OsRng;
use rand::RngCore;
use uuid::Uuid;

use crate::crypto::{self, CipherSuite, Key256, LayerKind};
use crate::error::{FfenError, Result};
use crate::keystore::KdfParams;
use crate::pipeline::{
    attach_output_path_context, create_output_dir, create_private_file,
    ensure_sufficient_disk_space, TempDirGuard, MAX_VAULT_BYTES,
};

/// File extension for standalone passphrase-encrypted vaults.
pub const STANDALONE_EXTENSION: &str = "ffenp";

const STANDALONE_MAGIC: &[u8; 6] = b"FFENP1";
const STANDALONE_SALT_LEN: usize = 16;

fn derive_standalone_key(
    passphrase: &str,
    salt: &[u8; STANDALONE_SALT_LEN],
    kdf: KdfParams,
) -> Result<Key256> {
    let raw = crate::keystore::derive_kek(passphrase.as_bytes(), salt, kdf)?;
    Ok(Key256::from_bytes(*raw))
}

fn check_cancel_ref(cancel: Option<&AtomicBool>) -> Result<()> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        Err(FfenError::Cancelled)
    } else {
        Ok(())
    }
}

/// Encrypts a single file into a self-contained `.ffenp` vault protected directly by `passphrase`
/// (no `keystore.ffen.db` needed to decrypt).
pub fn encrypt_standalone_file(
    src_file: &Path,
    output_path: &Path,
    passphrase: &str,
    kdf_params: KdfParams,
    cancel: Option<&AtomicBool>,
) -> Result<PathBuf> {
    check_cancel_ref(cancel)?;
    if passphrase.is_empty() {
        return Err(FfenError::Keystore(
            "Passphrase must not be empty".to_string(),
        ));
    }
    crate::secure_fs::reject_links(src_file)?;
    let src_meta = std::fs::symlink_metadata(src_file).map_err(|_| {
        FfenError::InvalidPath(format!(
            "Source file does not exist: {}",
            src_file.display()
        ))
    })?;
    if !src_meta.is_file() {
        return Err(FfenError::InvalidPath(format!(
            "Source path is not a regular file: {}",
            src_file.display()
        )));
    }
    if src_meta.len() > MAX_VAULT_BYTES {
        return Err(FfenError::InvalidFormat(format!(
            "Source file exceeds maximum supported size ({MAX_VAULT_BYTES} bytes)"
        )));
    }
    if output_path.exists() {
        return Err(FfenError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("Output file already exists: {}", output_path.display()),
        )));
    }
    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    create_output_dir(parent)?;
    crate::secure_fs::reject_links(output_path)?;
    ensure_sufficient_disk_space(
        parent,
        src_meta.len().saturating_add(64 * 1024),
        "output directory",
    )?;

    check_cancel_ref(cancel)?;
    let mut salt = [0u8; STANDALONE_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let key = derive_standalone_key(passphrase, &salt, kdf_params)?;
    let entry_id = Uuid::new_v4();
    check_cancel_ref(cancel)?;

    let workspace = TempDirGuard::new_in(parent)?;
    let tmp_path = workspace.path().join("encrypted.ffenp");

    {
        let mut reader = BufReader::with_capacity(256 * 1024, File::open(src_file)?);
        let tmp_file = create_private_file(&tmp_path)
            .map_err(|e| attach_output_path_context(FfenError::Io(e), &tmp_path))?;
        let mut writer = BufWriter::with_capacity(256 * 1024, tmp_file);

        writer.write_all(STANDALONE_MAGIC)?;
        writer.write_all(&kdf_params.m_cost.to_le_bytes())?;
        writer.write_all(&kdf_params.t_cost.to_le_bytes())?;
        writer.write_all(&kdf_params.p_cost.to_le_bytes())?;
        writer.write_all(&salt)?;

        crypto::encrypt_stream_with_cancel(
            &mut reader,
            &mut writer,
            &key,
            CipherSuite::XChaCha20Poly1305,
            LayerKind::File,
            entry_id,
            crypto::DEFAULT_CHUNK_SIZE,
            |_| {},
            cancel,
        )?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
    }

    check_cancel_ref(cancel)?;
    // Verify the written standalone vault stream before publishing.
    {
        let verify_file = File::open(&tmp_path)?;
        let mut vreader = BufReader::with_capacity(256 * 1024, verify_file);
        let mut hdr = [0u8; 6 + 12 + STANDALONE_SALT_LEN];
        vreader.read_exact(&mut hdr)?;
        crypto::decrypt_stream_with_cancel(
            &mut vreader,
            &mut std::io::sink(),
            &key,
            |_| {},
            cancel,
        )?;
    }

    check_cancel_ref(cancel)?;
    crate::secure_fs::publish_new(&tmp_path, output_path)
        .map_err(|e| attach_output_path_context(FfenError::Io(e), output_path))?;
    Ok(output_path.to_path_buf())
}

/// Decrypts a standalone `.ffenp` vault using `passphrase` into `output_path` without overwriting
/// an existing file.
pub fn decrypt_standalone_file(
    vault_path: &Path,
    output_path: &Path,
    passphrase: &str,
    cancel: Option<&AtomicBool>,
) -> Result<PathBuf> {
    check_cancel_ref(cancel)?;
    if passphrase.is_empty() {
        return Err(FfenError::AuthenticationFailed);
    }
    crate::secure_fs::reject_links(vault_path)?;
    if output_path.exists() {
        return Err(FfenError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("Output file already exists: {}", output_path.display()),
        )));
    }
    let parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    create_output_dir(parent)?;
    crate::secure_fs::reject_links(output_path)?;

    let vault_file = File::open(vault_path)?;
    if let Ok(meta) = vault_file.metadata() {
        ensure_sufficient_disk_space(parent, meta.len(), "output directory")?;
    }
    let mut reader = BufReader::with_capacity(256 * 1024, vault_file);
    let mut magic = [0u8; 6];
    reader
        .read_exact(&mut magic)
        .map_err(|_| FfenError::InvalidFormat("Truncated standalone vault header".to_string()))?;
    if &magic != STANDALONE_MAGIC {
        return Err(FfenError::InvalidFormat(
            "Not a valid standalone .ffenp vault (invalid magic)".to_string(),
        ));
    }

    let mut cost_buf = [0u8; 4];
    reader.read_exact(&mut cost_buf)?;
    let m_cost = u32::from_le_bytes(cost_buf);
    reader.read_exact(&mut cost_buf)?;
    let t_cost = u32::from_le_bytes(cost_buf);
    reader.read_exact(&mut cost_buf)?;
    let p_cost = u32::from_le_bytes(cost_buf);

    let mut salt = [0u8; STANDALONE_SALT_LEN];
    reader.read_exact(&mut salt)?;

    let kdf = KdfParams {
        m_cost,
        t_cost,
        p_cost,
    };
    check_cancel_ref(cancel)?;
    let key = derive_standalone_key(passphrase, &salt, kdf)?;
    check_cancel_ref(cancel)?;

    let workspace = TempDirGuard::new_in(parent)?;
    let tmp_path = workspace.path().join("plaintext");

    {
        let tmp_file = create_private_file(&tmp_path)
            .map_err(|e| attach_output_path_context(FfenError::Io(e), &tmp_path))?;
        let mut writer = BufWriter::with_capacity(256 * 1024, tmp_file);
        crypto::decrypt_stream_with_cancel(&mut reader, &mut writer, &key, |_| {}, cancel)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
    }

    check_cancel_ref(cancel)?;
    crate::secure_fs::publish_new(&tmp_path, output_path)
        .map_err(|e| attach_output_path_context(FfenError::Io(e), output_path))?;
    Ok(output_path.to_path_buf())
}
