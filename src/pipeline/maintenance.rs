//! Vault health verification (batch integrity check) and vault key rotation (re-encryption).

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use uuid::Uuid;

use crate::crypto::{self, Key256};
use crate::error::{FfenError, Result};
use crate::keystore::{Keystore, VaultSummary};
use crate::pipeline::{
    check_cancelled, decrypt_vault_with_cancel, emit_progress, encrypt_path, EncryptOptions,
    ProgressCallback, TempDirGuard,
};

/// Health state of a single registered vault checked by [`verify_all_vaults`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultHealthStatus {
    Healthy,
    MissingPath,
    MissingFile,
    Corrupted(String),
}

/// Per-vault result entry inside [`VaultHealthReport`].
#[derive(Debug, Clone)]
pub struct VaultHealthEntry {
    pub vault_id: Uuid,
    pub original_name: String,
    pub vault_path: Option<PathBuf>,
    pub status: VaultHealthStatus,
}

/// Aggregate summary returned by [`verify_all_vaults`].
#[derive(Debug, Clone, Default)]
pub struct VaultHealthReport {
    pub total: usize,
    pub healthy: usize,
    pub missing: usize,
    pub corrupted: usize,
    pub entries: Vec<VaultHealthEntry>,
}

/// Result returned by [`reencrypt_vault`] after rotating all data keys of an existing vault.
#[derive(Debug, Clone)]
pub struct ReencryptResult {
    pub old_vault_id: Uuid,
    pub new_vault_id: Uuid,
    pub new_vault_path: PathBuf,
    pub layer_count: u8,
    pub file_count: usize,
}

/// Verifies the AEAD integrity of a single `.ffen` file against `keystore`
/// without writing any decrypted plaintext to disk.
pub fn verify_vault_health(
    vault_path: &Path,
    keystore: &Keystore,
    cancel: Option<&AtomicBool>,
) -> Result<Uuid> {
    super::validate_vault_extension(vault_path)?;
    let header = crypto::read_vault_header(vault_path)?;
    let key_bytes = keystore.get_key(header.entry_id)?;
    let key = Key256::from_bytes(*key_bytes);
    let stats = crypto::verify_file_with_cancel(vault_path, &key, cancel)?;
    if stats.header.entry_id != header.entry_id {
        return Err(FfenError::IntegrityCheckFailed(format!(
            "Vault ID mismatch (header {}, verified {})",
            header.entry_id, stats.header.entry_id
        )));
    }
    Ok(header.entry_id)
}

/// Performs a deep integrity check on a single `.ffen` file: verifies the outer
/// AEAD stream and every inner file/key/digest. File plaintext is authenticated into a sink;
/// private temporary storage is used only for manifests and intermediate encrypted containers.
pub fn verify_vault_deep(
    vault_path: &Path,
    keystore: &Keystore,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<Uuid> {
    let staging = TempDirGuard::new("verify_deep")?;
    let restored = super::decrypt::decrypt_vault_internal(
        vault_path,
        staging.path(),
        keystore,
        None,
        None,
        cancel,
        true,
    )?;
    Ok(restored.vault_id)
}

/// Checks complete restorability across all vaults registered in `keystore`.
///
/// Every referenced key, payload, size and digest is verified in a private disposable
/// workspace. The registered vaults and key catalog are not modified.
pub fn verify_all_vaults(
    keystore: &Keystore,
    cancel: Option<Arc<AtomicBool>>,
    progress: Option<ProgressCallback>,
) -> Result<VaultHealthReport> {
    let vaults: Vec<VaultSummary> = keystore.list_vaults()?;
    let total = vaults.len();
    let mut report = VaultHealthReport {
        total,
        entries: Vec::with_capacity(total),
        ..Default::default()
    };

    for (idx, vault) in vaults.into_iter().enumerate() {
        check_cancelled(&cancel)?;
        emit_progress(
            &progress,
            "verify_all",
            idx as u64,
            total.max(1) as u64,
            format!("Verifying {} ({}/{})", vault.original_name, idx + 1, total),
        );

        let vault_path = vault.vault_path.as_ref().map(PathBuf::from);
        let status = match &vault_path {
            None => {
                report.missing += 1;
                VaultHealthStatus::MissingPath
            }
            Some(path) if !path.is_file() => {
                report.missing += 1;
                VaultHealthStatus::MissingFile
            }
            Some(path) => match verify_vault_deep(path, keystore, cancel.clone()) {
                Ok(found_id) if found_id == vault.id => {
                    report.healthy += 1;
                    VaultHealthStatus::Healthy
                }
                Ok(found_id) => {
                    report.corrupted += 1;
                    VaultHealthStatus::Corrupted(format!(
                        "Vault ID mismatch (expected {}, found {found_id})",
                        vault.id
                    ))
                }
                Err(FfenError::Cancelled) => return Err(FfenError::Cancelled),
                Err(e) => {
                    report.corrupted += 1;
                    VaultHealthStatus::Corrupted(e.to_string())
                }
            },
        };

        report.entries.push(VaultHealthEntry {
            vault_id: vault.id,
            original_name: vault.original_name,
            vault_path,
            status,
        });
        emit_progress(
            &progress,
            "verify_all",
            (idx + 1) as u64,
            total.max(1) as u64,
            format!("Verified {}/{}", idx + 1, total),
        );
    }

    Ok(report)
}

/// Re-encrypts an existing `.ffen` vault with brand-new random data keys (FEKs, folder DEK,
/// and outer wrapper DEK) and fresh random nonces.
///
/// Decryption occurs inside a private owner-only temporary workspace that is cleaned up on
/// drop. The new vault is published atomically into `output_dir` without overwriting any
/// existing file; the original `.ffen` file is preserved so no data can be lost if interrupted.
pub fn reencrypt_vault(
    vault_path: &Path,
    output_dir: &Path,
    keystore: &mut Keystore,
    cancel: Option<Arc<AtomicBool>>,
    progress: Option<ProgressCallback>,
) -> Result<ReencryptResult> {
    check_cancelled(&cancel)?;

    let staging = TempDirGuard::new("reencrypt")?;
    let decrypted = decrypt_vault_with_cancel(
        vault_path,
        staging.path(),
        keystore,
        progress.clone(),
        cancel.clone(),
    )?;

    check_cancelled(&cancel)?;

    // Keep `delete_mode: None` so decrypted plaintext is NEVER moved to the OS Recycle Bin;
    // `staging` (`TempDirGuard`) securely cleans up the private workspace on drop.
    let opts = EncryptOptions {
        delete_original: false,
        delete_mode: None,
        compress: false,
        cancel,
    };
    let encrypted = encrypt_path(
        &decrypted.output_path,
        output_dir,
        keystore,
        &opts,
        progress,
    )?;

    Ok(ReencryptResult {
        old_vault_id: decrypted.vault_id,
        new_vault_id: encrypted.vault_id,
        new_vault_path: encrypted.vault_path,
        layer_count: encrypted.layer_count,
        file_count: encrypted.file_count,
    })
}
