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

use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{self, CipherSuite, Key256, LayerKind};
use crate::error::{FfenError, Result};
use crate::keystore::KdfParams;
use crate::pipeline::{
    attach_output_path_context, create_output_dir, create_private_file,
    ensure_sufficient_disk_space, TempFileGuard,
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
    kdf.validate()?;
    let params = Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| FfenError::Kdf(format!("Invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut raw = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *raw)
        .map_err(|e| FfenError::Kdf(format!("Argon2id derivation failed: {e}")))?;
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
    if output_path.exists() {
        return Err(FfenError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("Output file already exists: {}", output_path.display()),
        )));
    }
    let parent = output_path.parent().unwrap_or_else(|| Path::new("."));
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

    let tmp_path = parent.join(format!(".ffenp_tmp_{}.tmp", Uuid::new_v4()));
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

    {
        let mut reader = BufReader::new(File::open(src_file)?);
        let tmp_file = create_private_file(&tmp_path)
            .map_err(|e| attach_output_path_context(FfenError::Io(e), &tmp_path))?;
        let mut writer = BufWriter::new(tmp_file);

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
    crate::secure_fs::publish_new(&tmp_path, output_path)
        .map_err(|e| attach_output_path_context(FfenError::Io(e), output_path))?;
    tmp_guard.disarm();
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
    if output_path.exists() {
        return Err(FfenError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("Output file already exists: {}", output_path.display()),
        )));
    }
    let parent = output_path.parent().unwrap_or_else(|| Path::new("."));
    create_output_dir(parent)?;
    crate::secure_fs::reject_links(output_path)?;

    let vault_file = File::open(vault_path)?;
    if let Ok(meta) = vault_file.metadata() {
        ensure_sufficient_disk_space(parent, meta.len(), "output directory")?;
    }
    let mut reader = BufReader::new(vault_file);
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

    let tmp_path = parent.join(format!(".ffenp_dec_{}.tmp", Uuid::new_v4()));
    let mut tmp_guard = TempFileGuard::new(tmp_path.clone());

    {
        let tmp_file = create_private_file(&tmp_path)
            .map_err(|e| attach_output_path_context(FfenError::Io(e), &tmp_path))?;
        let mut writer = BufWriter::new(tmp_file);
        crypto::decrypt_stream_with_cancel(&mut reader, &mut writer, &key, |_| {}, cancel)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
    }

    check_cancel_ref(cancel)?;
    crate::secure_fs::publish_new(&tmp_path, output_path)
        .map_err(|e| attach_output_path_context(FfenError::Io(e), output_path))?;
    tmp_guard.disarm();
    Ok(output_path.to_path_buf())
}
