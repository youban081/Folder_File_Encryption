//! Automatic Key Management System (KMS): Argon2id KDF, encrypted keystore DB,
//! envelope key management, and recovery key backup.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use directories::ProjectDirs;
use jiff::Timestamp;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{FfenError, Result};

/// Magic identifier stored in every `keystore.ffen.db` envelope.
pub const KEYSTORE_MAGIC: &str = "FFEN_KEYSTORE_V1";

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

const AAD_MASTER_DEK: &[u8] = b"FFEN_KEYSTORE_V1:master_dek";
const AAD_RECOVERY_DEK: &[u8] = b"FFEN_KEYSTORE_V1:recovery_dek";
const AAD_PAYLOAD: &[u8] = b"FFEN_KEYSTORE_V1:payload";
const AAD_PAYLOAD_BOUND_PREFIX: &[u8] = b"FFEN_KEYSTORE_V1:payload_bound:";

/// Maximum keystore file size accepted when reading from disk (64 MiB) to prevent OOM DoS.
const MAX_KEYSTORE_BYTES: u64 = 64 * 1024 * 1024;

/// Classification of an encrypted entity tracked in the keystore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyEntryKind {
    File,
    Folder,
    OuterWrapper,
}

/// Metadata and key material for a single encrypted file, folder container, or outer wrapper.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyRecord {
    pub id: Uuid,
    pub kind: KeyEntryKind,
    pub algorithm: String,
    pub original_name: String,
    #[serde(default)]
    pub original_rel_path: Option<String>,
    /// 64-character hex string representing a 32-byte symmetric key; zeroized on lock/drop.
    pub key_hex: String,
    pub nonce_hex: String,
    pub plaintext_sha256: String,
    pub created_at: Timestamp,
    #[serde(default)]
    pub parent_id: Option<Uuid>,
    #[serde(default)]
    pub vault_path: Option<String>,
    #[serde(default)]
    pub children: Vec<Uuid>,
}

impl std::fmt::Debug for KeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRecord")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("algorithm", &self.algorithm)
            .field("original_name", &self.original_name)
            .field("original_rel_path", &self.original_rel_path)
            .field("key_hex", &"[REDACTED]")
            .field("nonce_hex", &self.nonce_hex)
            .field("plaintext_sha256", &self.plaintext_sha256)
            .field("created_at", &self.created_at)
            .field("parent_id", &self.parent_id)
            .field("vault_path", &self.vault_path)
            .field("children", &self.children)
            .finish()
    }
}

impl Drop for KeyRecord {
    fn drop(&mut self) {
        self.key_hex.zeroize();
    }
}

/// Summary view of a top-level vault for GUI listing without exposing raw key material.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSummary {
    pub id: Uuid,
    pub kind: KeyEntryKind,
    pub algorithm: String,
    pub original_name: String,
    pub vault_path: Option<String>,
    pub created_at: Timestamp,
    pub child_count: usize,
}

/// Minimum accepted Argon2id memory cost in KiB (16 MiB) to prevent weak-KDF downgrade attacks.
pub const MIN_ARGON2_M_COST: u32 = 16_384;
/// Maximum accepted Argon2id memory cost in KiB (1 GiB) to prevent OOM DoS via tampered keystores.
pub const MAX_ARGON2_M_COST: u32 = 1_048_576;
/// Minimum accepted Argon2id time cost (iterations).
pub const MIN_ARGON2_T_COST: u32 = 2;
/// Maximum accepted Argon2id time cost (iterations).
pub const MAX_ARGON2_T_COST: u32 = 32;
/// Minimum accepted Argon2id parallelism (lanes).
pub const MIN_ARGON2_P_COST: u32 = 1;
/// Maximum accepted Argon2id parallelism (lanes).
pub const MAX_ARGON2_P_COST: u32 = 16;

thread_local! { static TRUSTED_LEGACY_KDF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

/// Explicitly opt in to the historical high-cost KDF range for trusted legacy data.
/// The opt-in is thread-scoped and reset even if the operation unwinds.
pub fn with_trusted_legacy_kdf<T>(operation: impl FnOnce() -> T) -> T {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            TRUSTED_LEGACY_KDF.with(|v| v.set(self.0));
        }
    }
    let _reset = Reset(TRUSTED_LEGACY_KDF.with(|v| v.replace(true)));
    operation()
}

/// Argon2id KDF cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB (default: 65536 = 64 MiB).
    pub m_cost: u32,
    /// Time cost / iterations (default: 3).
    pub t_cost: u32,
    /// Parallelism / lanes (default: 1).
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    /// Validates that Argon2id parameters meet minimum security thresholds and stay within
    /// safe upper bounds against resource-exhaustion attacks.
    pub fn validate(&self) -> Result<()> {
        if self.m_cost < MIN_ARGON2_M_COST || self.m_cost > MAX_ARGON2_M_COST {
            return Err(FfenError::Kdf(format!(
                "Argon2id m_cost ({} KiB) is out of allowed range [{MIN_ARGON2_M_COST}, {MAX_ARGON2_M_COST}]",
                self.m_cost
            )));
        }
        if self.t_cost < MIN_ARGON2_T_COST || self.t_cost > MAX_ARGON2_T_COST {
            return Err(FfenError::Kdf(format!(
                "Argon2id t_cost ({}) is out of allowed range [{MIN_ARGON2_T_COST}, {MAX_ARGON2_T_COST}]",
                self.t_cost
            )));
        }
        if self.p_cost < MIN_ARGON2_P_COST || self.p_cost > MAX_ARGON2_P_COST {
            return Err(FfenError::Kdf(format!(
                "Argon2id p_cost ({}) is out of allowed range [{MIN_ARGON2_P_COST}, {MAX_ARGON2_P_COST}]",
                self.p_cost
            )));
        }
        if self.m_cost < self.p_cost.saturating_mul(8) {
            return Err(FfenError::Kdf(format!(
                "Argon2id m_cost ({}) must be at least 8 * p_cost ({})",
                self.m_cost, self.p_cost
            )));
        }
        Ok(())
    }

    /// Benchmarks Argon2id on the current CPU and returns parameters tuned to take
    /// approximately `target` (never weaker than [`KdfParams::default()`] and always
    /// within the validated security bounds).
    pub fn calibrate(target: std::time::Duration) -> Self {
        let baseline = Self::default();
        let probe_salt = [0xA5u8; SALT_LEN];
        let started = std::time::Instant::now();
        if derive_kek(b"ffen-kdf-calibration-probe", &probe_salt, baseline).is_err() {
            return baseline;
        }
        let elapsed = started.elapsed();
        if elapsed >= target || elapsed.is_zero() {
            return baseline;
        }

        // Scale memory first (up to 256 MiB) for GPU/ASIC resistance, then iterations (up to 6).
        let ratio = (target.as_secs_f64() / elapsed.as_secs_f64()).clamp(1.0, 8.0);
        let mut m_cost = baseline.m_cost;
        let mut t_cost = baseline.t_cost;

        if ratio >= 3.5 {
            m_cost = (baseline.m_cost * 4).min(262_144);
        } else if ratio >= 1.8 {
            m_cost = (baseline.m_cost * 2).min(131_072);
        }

        let mem_factor = (m_cost as f64) / (baseline.m_cost as f64);
        let remaining_ratio = ratio / mem_factor;
        if remaining_ratio >= 1.35 {
            t_cost = ((baseline.t_cost as f64 * remaining_ratio).round() as u32).clamp(3, 6);
        }

        let calibrated = Self {
            m_cost,
            t_cost,
            p_cost: baseline.p_cost,
        };
        if calibrated.validate().is_ok() {
            calibrated
        } else {
            baseline
        }
    }

    /// Lightweight Argon2id parameters (at the minimum valid security floor) for fast unit tests.
    #[cfg(test)]
    pub fn fast_for_test() -> Self {
        Self {
            m_cost: MIN_ARGON2_M_COST,
            t_cost: MIN_ARGON2_T_COST,
            p_cost: MIN_ARGON2_P_COST,
        }
    }
}

/// On-disk JSON envelope format for `keystore.ffen.db`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct KeystoreEnvelope {
    magic: String,
    #[serde(default)]
    schema_version: u32,
    #[serde(default)]
    header_bound_aad: bool,
    argon2_salt_hex: String,
    argon2_m_cost: u32,
    argon2_t_cost: u32,
    argon2_p_cost: u32,
    master_wrapped_dek_nonce_hex: String,
    master_wrapped_dek_ct_hex: String,
    recovery_salt_hex: String,
    #[serde(default)]
    recovery_kdf_params: Option<KdfParams>,
    recovery_wrapped_dek_nonce_hex: String,
    recovery_wrapped_dek_ct_hex: String,
    payload_nonce_hex: String,
    payload_ct_hex: String,
}

/// Borrowed serialization view of [`KeystoreEnvelope`] to avoid cloning header strings on save.
#[derive(Serialize)]
struct KeystoreEnvelopeRef<'a> {
    magic: &'a str,
    schema_version: u32,
    header_bound_aad: bool,
    argon2_salt_hex: &'a str,
    argon2_m_cost: u32,
    argon2_t_cost: u32,
    argon2_p_cost: u32,
    master_wrapped_dek_nonce_hex: &'a str,
    master_wrapped_dek_ct_hex: &'a str,
    recovery_salt_hex: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery_kdf_params: Option<KdfParams>,
    recovery_wrapped_dek_nonce_hex: &'a str,
    recovery_wrapped_dek_ct_hex: &'a str,
    payload_nonce_hex: &'a str,
    payload_ct_hex: &'a str,
}

/// Envelope header fields kept in memory so `save()` can re-encrypt the payload
/// without retaining the master password or KEK.
#[derive(Debug, Clone)]
struct EnvelopeHeader {
    argon2_salt_hex: String,
    kdf_params: KdfParams,
    master_wrapped_dek_nonce_hex: String,
    master_wrapped_dek_ct_hex: String,
    recovery_salt_hex: String,
    recovery_kdf_params: Option<KdfParams>,
    recovery_wrapped_dek_nonce_hex: String,
    recovery_wrapped_dek_ct_hex: String,
}

impl EnvelopeHeader {
    fn effective_recovery_kdf(&self) -> KdfParams {
        self.recovery_kdf_params.unwrap_or(self.kdf_params)
    }

    /// Computes a deterministic SHA-256 digest of all envelope header fields so `payload_ct`
    /// cryptographically binds KDF parameters, salts, and wrapped DEK slots against rollback/splicing.
    fn bound_payload_aad(&self) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(AAD_PAYLOAD_BOUND_PREFIX);
        hasher.update(KEYSTORE_MAGIC.as_bytes());
        hasher.update(b"\0");
        hasher.update(self.argon2_salt_hex.as_bytes());
        hasher.update(self.kdf_params.m_cost.to_le_bytes());
        hasher.update(self.kdf_params.t_cost.to_le_bytes());
        hasher.update(self.kdf_params.p_cost.to_le_bytes());
        hasher.update(self.master_wrapped_dek_nonce_hex.as_bytes());
        hasher.update(self.master_wrapped_dek_ct_hex.as_bytes());
        hasher.update(self.recovery_salt_hex.as_bytes());
        if let Some(rkdf) = self.recovery_kdf_params {
            hasher.update(b"R");
            hasher.update(rkdf.m_cost.to_le_bytes());
            hasher.update(rkdf.t_cost.to_le_bytes());
            hasher.update(rkdf.p_cost.to_le_bytes());
        }
        hasher.update(self.recovery_wrapped_dek_nonce_hex.as_bytes());
        hasher.update(self.recovery_wrapped_dek_ct_hex.as_bytes());
        let digest = hasher.finalize();
        let mut aad = Vec::with_capacity(AAD_PAYLOAD_BOUND_PREFIX.len() + digest.len());
        aad.extend_from_slice(AAD_PAYLOAD_BOUND_PREFIX);
        aad.extend_from_slice(&digest);
        aad
    }
}

/// Encrypted local Keystore DB managing per-file/folder/wrapper keys via envelope encryption.
pub struct Keystore {
    path: PathBuf,
    header: EnvelopeHeader,
    db_key: Zeroizing<[u8; KEY_LEN]>,
    records: HashMap<Uuid, KeyRecord>,
    unlocked: bool,
    /// Revision read by this instance; saves reject stale snapshots under an OS file lock.
    revision: Mutex<Option<[u8; 32]>>,
}

impl Keystore {
    /// Returns the default OS-appropriate keystore path (`keystore.ffen.db`),
    /// falling back to the current working directory if no project directory is available.
    pub fn default_path() -> PathBuf {
        if let Some(proj_dirs) = ProjectDirs::from("com", "ffen", "ffen") {
            proj_dirs.data_local_dir().join("keystore.ffen.db")
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join("keystore.ffen.db")
        }
    }

    /// Returns `true` if a keystore file exists at `path`.
    pub fn exists(path: &Path) -> bool {
        path.is_file()
    }

    /// Initializes a brand-new encrypted keystore at `path` protected by `master_password`.
    ///
    /// Generates a random 256-bit `DB_KEY` and a random 256-bit Recovery Key, writes the
    /// encrypted envelope atomically to disk, and returns `(keystore, recovery_key_string)`.
    pub fn initialize(path: &Path, master_password: &str) -> Result<(Self, String)> {
        Self::initialize_with_params(path, master_password, KdfParams::default())
    }

    /// Creates a new keystore using Argon2id parameters dynamically calibrated for this machine
    /// (~500 ms target unlock latency, never weaker than [`KdfParams::default()`]).
    pub fn initialize_calibrated(path: &Path, master_password: &str) -> Result<(Self, String)> {
        let params = KdfParams::calibrate(std::time::Duration::from_millis(500));
        Self::initialize_with_params(path, master_password, params)
    }

    /// Initializes a new encrypted keystore with explicit Argon2id KDF parameters.
    pub fn initialize_with_params(
        path: &Path,
        master_password: &str,
        kdf_params: KdfParams,
    ) -> Result<(Self, String)> {
        if master_password.is_empty() {
            return Err(FfenError::Keystore(
                "Master password must not be empty".to_string(),
            ));
        }
        if path.exists() {
            return Err(FfenError::Keystore(format!(
                "Keystore already exists at '{}'",
                path.display()
            )));
        }

        let db_key = random_key_32();
        let recovery_key_bytes = random_key_32();
        let recovery_key_str = format_recovery_key(&recovery_key_bytes);

        let master_salt = random_bytes::<SALT_LEN>();
        let recovery_salt = random_bytes::<SALT_LEN>();

        let master_kek = derive_kek(master_password.as_bytes(), &master_salt, kdf_params)?;
        // Recovery keys already have 256 bits of CSPRNG entropy; minimum valid Argon2id floor
        // keeps initialization fast while remaining fully compatible with v1 KDF verification.
        let recovery_kdf = KdfParams {
            m_cost: MIN_ARGON2_M_COST,
            t_cost: MIN_ARGON2_T_COST,
            p_cost: MIN_ARGON2_P_COST,
        };
        let recovery_kek = derive_kek(&*recovery_key_bytes, &recovery_salt, recovery_kdf)?;

        let (master_nonce, master_ct) = wrap_key(&master_kek, &db_key, AAD_MASTER_DEK)?;
        let (recovery_nonce, recovery_ct) = wrap_key(&recovery_kek, &db_key, AAD_RECOVERY_DEK)?;

        let header = EnvelopeHeader {
            argon2_salt_hex: hex::encode(master_salt),
            kdf_params,
            master_wrapped_dek_nonce_hex: hex::encode(master_nonce),
            master_wrapped_dek_ct_hex: hex::encode(master_ct),
            recovery_salt_hex: hex::encode(recovery_salt),
            recovery_kdf_params: Some(recovery_kdf),
            recovery_wrapped_dek_nonce_hex: hex::encode(recovery_nonce),
            recovery_wrapped_dek_ct_hex: hex::encode(recovery_ct),
        };

        let keystore = Self {
            path: path.to_path_buf(),
            header,
            db_key,
            records: HashMap::new(),
            unlocked: true,
            revision: Mutex::new(None),
        };

        keystore.save()?;
        Ok((keystore, recovery_key_str))
    }

    /// Unlocks an existing keystore at `path` using `master_password`.
    ///
    /// Returns [`FfenError::AuthenticationFailed`] if the password is incorrect.
    pub fn unlock(path: &Path, master_password: &str) -> Result<Self> {
        let raw = read_bounded(path)?;
        let envelope = parse_envelope(&raw)?;
        let kdf_params = KdfParams {
            m_cost: envelope.argon2_m_cost,
            t_cost: envelope.argon2_t_cost,
            p_cost: envelope.argon2_p_cost,
        };

        let master_salt = decode_fixed_hex::<SALT_LEN>(&envelope.argon2_salt_hex, "argon2_salt")?;
        let master_kek = derive_kek(master_password.as_bytes(), &master_salt, kdf_params)?;

        let master_nonce = decode_fixed_hex::<NONCE_LEN>(
            &envelope.master_wrapped_dek_nonce_hex,
            "master_wrapped_dek_nonce",
        )?;
        let master_ct =
            decode_hex_vec(&envelope.master_wrapped_dek_ct_hex, "master_wrapped_dek_ct")?;

        let db_key = unwrap_key(&master_kek, &master_nonce, &master_ct, AAD_MASTER_DEK)?;
        let header = EnvelopeHeader {
            argon2_salt_hex: envelope.argon2_salt_hex,
            kdf_params,
            master_wrapped_dek_nonce_hex: envelope.master_wrapped_dek_nonce_hex,
            master_wrapped_dek_ct_hex: envelope.master_wrapped_dek_ct_hex,
            recovery_salt_hex: envelope.recovery_salt_hex,
            recovery_kdf_params: envelope.recovery_kdf_params,
            recovery_wrapped_dek_nonce_hex: envelope.recovery_wrapped_dek_nonce_hex,
            recovery_wrapped_dek_ct_hex: envelope.recovery_wrapped_dek_ct_hex,
        };
        let payload_aad = if envelope.header_bound_aad {
            header.bound_payload_aad()
        } else {
            AAD_PAYLOAD.to_vec()
        };
        let records = decrypt_payload(
            &db_key,
            &envelope.payload_nonce_hex,
            &envelope.payload_ct_hex,
            &payload_aad,
        )?;

        Ok(Self {
            path: path.to_path_buf(),
            header,
            db_key,
            records,
            unlocked: true,
            revision: Mutex::new(Some(Sha256::digest(&raw).into())),
        })
    }

    /// Unlocks an existing keystore using the 256-bit `recovery_key`, re-wraps the
    /// internal `DB_KEY` with `new_master_password`, and atomically saves the updated keystore.
    pub fn unlock_with_recovery_key(
        path: &Path,
        recovery_key: &str,
        new_master_password: &str,
    ) -> Result<Self> {
        if new_master_password.is_empty() {
            return Err(FfenError::Keystore(
                "New master password must not be empty".to_string(),
            ));
        }

        let raw = read_bounded(path)?;
        let envelope = parse_envelope(&raw)?;
        let kdf_params = KdfParams {
            m_cost: envelope.argon2_m_cost,
            t_cost: envelope.argon2_t_cost,
            p_cost: envelope.argon2_p_cost,
        };
        let recovery_kdf = envelope.recovery_kdf_params.unwrap_or(kdf_params);

        let recovery_key_bytes = parse_recovery_key(recovery_key)?;
        let recovery_salt =
            decode_fixed_hex::<SALT_LEN>(&envelope.recovery_salt_hex, "recovery_salt")?;
        let recovery_kek = derive_kek(&*recovery_key_bytes, &recovery_salt, recovery_kdf)?;

        let recovery_nonce = decode_fixed_hex::<NONCE_LEN>(
            &envelope.recovery_wrapped_dek_nonce_hex,
            "recovery_wrapped_dek_nonce",
        )?;
        let recovery_ct = decode_hex_vec(
            &envelope.recovery_wrapped_dek_ct_hex,
            "recovery_wrapped_dek_ct",
        )?;

        let db_key = unwrap_key(
            &recovery_kek,
            &recovery_nonce,
            &recovery_ct,
            AAD_RECOVERY_DEK,
        )?;
        let prev_header = EnvelopeHeader {
            argon2_salt_hex: envelope.argon2_salt_hex,
            kdf_params,
            master_wrapped_dek_nonce_hex: envelope.master_wrapped_dek_nonce_hex,
            master_wrapped_dek_ct_hex: envelope.master_wrapped_dek_ct_hex,
            recovery_salt_hex: envelope.recovery_salt_hex,
            recovery_kdf_params: envelope.recovery_kdf_params,
            recovery_wrapped_dek_nonce_hex: envelope.recovery_wrapped_dek_nonce_hex,
            recovery_wrapped_dek_ct_hex: envelope.recovery_wrapped_dek_ct_hex,
        };
        let payload_aad = if envelope.header_bound_aad {
            prev_header.bound_payload_aad()
        } else {
            AAD_PAYLOAD.to_vec()
        };
        let records = decrypt_payload(
            &db_key,
            &envelope.payload_nonce_hex,
            &envelope.payload_ct_hex,
            &payload_aad,
        )?;

        // Re-wrap DB_KEY under the new master password with a fresh salt and nonce.
        let new_master_salt = random_bytes::<SALT_LEN>();
        let new_master_kek =
            derive_kek(new_master_password.as_bytes(), &new_master_salt, kdf_params)?;
        let (new_master_nonce, new_master_ct) = wrap_key(&new_master_kek, &db_key, AAD_MASTER_DEK)?;

        let header = EnvelopeHeader {
            argon2_salt_hex: hex::encode(new_master_salt),
            kdf_params,
            master_wrapped_dek_nonce_hex: hex::encode(new_master_nonce),
            master_wrapped_dek_ct_hex: hex::encode(new_master_ct),
            recovery_salt_hex: prev_header.recovery_salt_hex,
            recovery_kdf_params: prev_header.recovery_kdf_params,
            recovery_wrapped_dek_nonce_hex: prev_header.recovery_wrapped_dek_nonce_hex,
            recovery_wrapped_dek_ct_hex: prev_header.recovery_wrapped_dek_ct_hex,
        };

        let keystore = Self {
            path: path.to_path_buf(),
            header,
            db_key,
            records,
            unlocked: true,
            revision: Mutex::new(Some(Sha256::digest(&raw).into())),
        };

        keystore.save()?;
        Ok(keystore)
    }

    /// Returns `true` if the keystore is currently unlocked.
    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    /// Returns the filesystem path of this keystore.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Locks the keystore, zeroizing the in-memory `DB_KEY` and all stored `key_hex` values.
    pub fn lock(&mut self) {
        self.db_key.zeroize();
        for record in self.records.values_mut() {
            record.key_hex.zeroize();
        }
        self.records.clear();
        self.unlocked = false;
    }

    /// Generates a new UUID and random 256-bit key, stores the record in memory without
    /// persisting to disk, and returns `(id, key)`.
    ///
    /// Call [`Self::save`] after batching mutations to durably persist them.
    pub fn generate_key_unsaved(
        &mut self,
        kind: KeyEntryKind,
        algorithm: &str,
        original_name: impl Into<String>,
        original_rel_path: Option<String>,
        parent_id: Option<Uuid>,
    ) -> Result<(Uuid, Zeroizing<[u8; KEY_LEN]>)> {
        self.ensure_unlocked()?;

        let id = Uuid::new_v4();
        let key = random_key_32();
        let record = KeyRecord {
            id,
            kind,
            algorithm: algorithm.to_string(),
            original_name: original_name.into(),
            original_rel_path,
            key_hex: hex::encode(*key),
            nonce_hex: String::new(),
            plaintext_sha256: String::new(),
            created_at: Timestamp::now(),
            parent_id,
            vault_path: None,
            children: Vec::new(),
        };

        self.records.insert(id, record);
        Ok((id, key))
    }

    /// Generates a new UUID and random 256-bit key, stores the record, persists to disk,
    /// and returns `(id, key)`.
    pub fn generate_and_store_key(
        &mut self,
        kind: KeyEntryKind,
        algorithm: &str,
        original_name: impl Into<String>,
        original_rel_path: Option<String>,
        parent_id: Option<Uuid>,
    ) -> Result<(Uuid, Zeroizing<[u8; KEY_LEN]>)> {
        let (id, key) = self.generate_key_unsaved(
            kind,
            algorithm,
            original_name,
            original_rel_path,
            parent_id,
        )?;
        if let Err(e) = self.save() {
            if let Some(mut removed) = self.records.remove(&id) {
                removed.key_hex.zeroize();
            }
            return Err(e);
        }

        Ok((id, key))
    }

    /// Updates metadata for an existing key record in memory without persisting to disk.
    ///
    /// Call [`Self::save`] after batching mutations to durably persist them.
    pub fn update_record_unsaved(
        &mut self,
        id: Uuid,
        nonce_hex: String,
        plaintext_sha256: String,
        vault_path: Option<String>,
        children: Vec<Uuid>,
    ) -> Result<()> {
        self.ensure_unlocked()?;

        let record = self
            .records
            .get_mut(&id)
            .ok_or_else(|| FfenError::KeyNotFound(id.to_string()))?;

        record.nonce_hex = nonce_hex;
        record.plaintext_sha256 = plaintext_sha256;
        record.vault_path = vault_path;
        record.children = children;
        Ok(())
    }

    /// Updates metadata for an existing key record and persists the keystore to disk.
    /// Rolls back in-memory metadata if `save()` fails.
    pub fn update_record(
        &mut self,
        id: Uuid,
        nonce_hex: String,
        plaintext_sha256: String,
        vault_path: Option<String>,
        children: Vec<Uuid>,
    ) -> Result<()> {
        self.ensure_unlocked()?;
        let prev = self
            .records
            .get(&id)
            .ok_or_else(|| FfenError::KeyNotFound(id.to_string()))?
            .clone();
        self.update_record_unsaved(id, nonce_hex, plaintext_sha256, vault_path, children)?;
        if let Err(e) = self.save() {
            self.records.insert(id, prev);
            return Err(e);
        }
        Ok(())
    }

    /// Reserves capacity in the in-memory records map before a bulk key-generation batch.
    pub(crate) fn reserve_records(&mut self, additional: usize) {
        self.records.reserve(additional);
    }

    /// Removes and zeroizes in-memory records that were never persisted (e.g. on cancellation
    /// before `save()`).
    pub(crate) fn remove_records_unsaved(&mut self, ids: &[Uuid]) {
        for id in ids {
            if let Some(mut removed) = self.records.remove(id) {
                removed.key_hex.zeroize();
            }
        }
    }

    /// Retrieves the raw 256-bit key for `id` wrapped in [`Zeroizing`].
    pub fn get_key(&self, id: Uuid) -> Result<Zeroizing<[u8; KEY_LEN]>> {
        self.ensure_unlocked()?;

        let record = self
            .records
            .get(&id)
            .ok_or_else(|| FfenError::KeyNotFound(id.to_string()))?;

        let raw = decode_fixed_hex::<KEY_LEN>(&record.key_hex, "record.key_hex")?;
        Ok(Zeroizing::new(raw))
    }

    /// Retrieves a reference to the [`KeyRecord`] for `id`.
    pub fn get_record(&self, id: Uuid) -> Result<&KeyRecord> {
        self.ensure_unlocked()?;

        self.records
            .get(&id)
            .ok_or_else(|| FfenError::KeyNotFound(id.to_string()))
    }

    /// Lists top-level vaults (`OuterWrapper` or `Folder` with `parent_id.is_none()`),
    /// sorted newest first, without exposing raw key material.
    pub fn list_vaults(&self) -> Result<Vec<VaultSummary>> {
        self.ensure_unlocked()?;

        let mut vaults: Vec<VaultSummary> = self
            .records
            .values()
            .filter(|r| {
                r.parent_id.is_none()
                    && matches!(r.kind, KeyEntryKind::OuterWrapper | KeyEntryKind::Folder)
            })
            .map(|r| VaultSummary {
                id: r.id,
                kind: r.kind,
                algorithm: r.algorithm.clone(),
                original_name: r.original_name.clone(),
                vault_path: r.vault_path.clone(),
                created_at: r.created_at,
                child_count: r.children.len(),
            })
            .collect();

        vaults.sort_unstable_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(vaults)
    }

    fn verify_master_password(&self, current_password: &str) -> Result<()> {
        let current_salt =
            decode_fixed_hex::<SALT_LEN>(&self.header.argon2_salt_hex, "argon2_salt")?;
        let current_kek = derive_kek(
            current_password.as_bytes(),
            &current_salt,
            self.header.kdf_params,
        )?;
        let current_nonce = decode_fixed_hex::<NONCE_LEN>(
            &self.header.master_wrapped_dek_nonce_hex,
            "master_wrapped_dek_nonce",
        )?;
        let current_ct = decode_hex_vec(
            &self.header.master_wrapped_dek_ct_hex,
            "master_wrapped_dek_ct",
        )?;

        let unwrapped_db_key =
            unwrap_key(&current_kek, &current_nonce, &current_ct, AAD_MASTER_DEK)?;
        if *unwrapped_db_key != *self.db_key {
            return Err(FfenError::AuthenticationFailed);
        }
        Ok(())
    }

    /// Changes the master password protecting this keystore, optionally upgrading Argon2id
    /// KDF parameters while preserving the existing recovery slot's KDF parameters.
    pub fn change_master_password_with_kdf(
        &mut self,
        current_password: &str,
        new_password: &str,
        new_kdf: Option<KdfParams>,
    ) -> Result<()> {
        self.ensure_unlocked()?;

        if new_password.is_empty() {
            return Err(FfenError::Keystore(
                "New master password must not be empty".to_string(),
            ));
        }

        self.verify_master_password(current_password)?;

        let target_kdf = match new_kdf {
            Some(p) => {
                p.validate()?;
                p
            }
            None => self.header.kdf_params,
        };

        let new_salt = random_bytes::<SALT_LEN>();
        let new_kek = derive_kek(new_password.as_bytes(), &new_salt, target_kdf)?;
        let (new_nonce, new_ct) = wrap_key(&new_kek, &self.db_key, AAD_MASTER_DEK)?;

        let prev_header = self.header.clone();
        // Preserve existing recovery KDF params explicitly if master KDF changes.
        if self.header.recovery_kdf_params.is_none() && target_kdf != self.header.kdf_params {
            self.header.recovery_kdf_params = Some(self.header.kdf_params);
        }
        self.header.kdf_params = target_kdf;
        self.header.argon2_salt_hex = hex::encode(new_salt);
        self.header.master_wrapped_dek_nonce_hex = hex::encode(new_nonce);
        self.header.master_wrapped_dek_ct_hex = hex::encode(new_ct);

        if let Err(e) = self.save() {
            self.header = prev_header;
            return Err(e);
        }

        Ok(())
    }

    /// Changes the master password protecting this keystore.
    pub fn change_master_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<()> {
        self.change_master_password_with_kdf(current_password, new_password, None)
    }

    /// Verifies `current_password`, rotates `DB_KEY` to a fresh 256-bit random key,
    /// generates a brand-new 256-bit Recovery Key, re-wraps `DB_KEY` under both the
    /// master password and new Recovery Key (invalidating the previous recovery key and
    /// any previously compromised `DB_KEY`), atomically persists the keystore, and returns
    /// the new Recovery Key string.
    pub fn rotate_recovery_key(&mut self, current_password: &str) -> Result<String> {
        self.ensure_unlocked()?;

        self.verify_master_password(current_password)?;

        let new_db_key = random_key_32();
        let new_master_salt = random_bytes::<SALT_LEN>();
        let new_master_kek = derive_kek(
            current_password.as_bytes(),
            &new_master_salt,
            self.header.kdf_params,
        )?;
        let (new_master_nonce, new_master_ct) =
            wrap_key(&new_master_kek, &new_db_key, AAD_MASTER_DEK)?;

        let new_recovery_key_bytes = random_key_32();
        let new_recovery_key_str = format_recovery_key(&new_recovery_key_bytes);
        let new_recovery_salt = random_bytes::<SALT_LEN>();
        let recovery_kdf = self.header.effective_recovery_kdf();
        let new_recovery_kek =
            derive_kek(&*new_recovery_key_bytes, &new_recovery_salt, recovery_kdf)?;
        let (new_recovery_nonce, new_recovery_ct) =
            wrap_key(&new_recovery_kek, &new_db_key, AAD_RECOVERY_DEK)?;

        let prev_header = self.header.clone();
        let prev_db_key = std::mem::replace(&mut self.db_key, new_db_key);
        self.header.argon2_salt_hex = hex::encode(new_master_salt);
        self.header.master_wrapped_dek_nonce_hex = hex::encode(new_master_nonce);
        self.header.master_wrapped_dek_ct_hex = hex::encode(new_master_ct);
        self.header.recovery_salt_hex = hex::encode(new_recovery_salt);
        self.header.recovery_kdf_params = Some(recovery_kdf);
        self.header.recovery_wrapped_dek_nonce_hex = hex::encode(new_recovery_nonce);
        self.header.recovery_wrapped_dek_ct_hex = hex::encode(new_recovery_ct);

        if let Err(e) = self.save() {
            self.header = prev_header;
            self.db_key = prev_db_key;
            return Err(e);
        }

        Ok(new_recovery_key_str)
    }

    /// Updates the stored `vault_path` for an existing record and persists the keystore to disk.
    pub fn update_vault_path(&mut self, id: Uuid, new_path: String) -> Result<()> {
        self.ensure_unlocked()?;

        let prev_path = {
            let record = self
                .records
                .get_mut(&id)
                .ok_or_else(|| FfenError::KeyNotFound(id.to_string()))?;
            record.vault_path.replace(new_path)
        };

        if let Err(e) = self.save() {
            if let Some(record) = self.records.get_mut(&id) {
                record.vault_path = prev_path;
            }
            return Err(e);
        }

        Ok(())
    }

    /// Recursively removes `id` and all of its descendant records (via both `children` and
    /// `parent_id` links), zeroizes their key material, saves atomically, and returns the
    /// number of records removed.
    pub fn delete_vault_record(&mut self, id: Uuid) -> Result<usize> {
        self.ensure_unlocked()?;

        if !self.records.contains_key(&id) {
            return Err(FfenError::KeyNotFound(id.to_string()));
        }

        let mut parent_to_children: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for (&rec_id, rec) in &self.records {
            if let Some(pid) = rec.parent_id {
                parent_to_children.entry(pid).or_default().push(rec_id);
            }
        }

        let mut to_remove = HashSet::new();
        let mut queue = VecDeque::new();
        to_remove.insert(id);
        queue.push_back(id);

        while let Some(current_id) = queue.pop_front() {
            if let Some(rec) = self.records.get(&current_id) {
                for &child_id in &rec.children {
                    if to_remove.insert(child_id) {
                        queue.push_back(child_id);
                    }
                }
            }
            if let Some(linked) = parent_to_children.get(&current_id) {
                for &rec_id in linked {
                    if to_remove.insert(rec_id) {
                        queue.push_back(rec_id);
                    }
                }
            }
        }

        let mut removed_records: Vec<(Uuid, KeyRecord)> = Vec::with_capacity(to_remove.len());
        for rem_id in &to_remove {
            if let Some(removed) = self.records.remove(rem_id) {
                removed_records.push((*rem_id, removed));
            }
        }

        let mut prev_children: Vec<(Uuid, Vec<Uuid>)> = Vec::new();
        for (&rec_id, rec) in &mut self.records {
            if rec.children.iter().any(|c| to_remove.contains(c)) {
                prev_children.push((rec_id, rec.children.clone()));
                rec.children
                    .retain(|child_id| !to_remove.contains(child_id));
            }
        }

        let removed_count = removed_records.len();
        if let Err(e) = self.save() {
            for (rec_id, children) in prev_children {
                if let Some(rec) = self.records.get_mut(&rec_id) {
                    rec.children = children;
                }
            }
            for (rem_id, rec) in removed_records {
                self.records.insert(rem_id, rec);
            }
            return Err(e);
        }

        for (_, mut rec) in removed_records {
            rec.key_hex.zeroize();
        }
        Ok(removed_count)
    }

    /// Exports an encrypted backup copy of this keystore atomically to `dest`.
    pub fn export_backup(&self, dest: &Path) -> Result<()> {
        self.ensure_unlocked()?;
        if same_file_path(&self.path, dest)? {
            return Err(FfenError::Keystore(
                "Backup must use a different path".into(),
            ));
        }
        let _source_lock = lock_destination(&self.path)?;
        let revision = self
            .revision
            .lock()
            .map_err(|_| FfenError::Keystore("Keystore revision lock poisoned".into()))?;
        if Some(Sha256::digest(fs::read(&self.path)?).into()) != *revision {
            return Err(FfenError::Keystore(
                "Keystore changed in another instance; reload before exporting a backup".into(),
            ));
        }
        let envelope_bytes = self.build_envelope_bytes()?;
        let _lock = lock_destination(dest)?;
        atomic_write(dest, &envelope_bytes)
    }

    /// Validates that `src` is a well-formed `FFEN_KEYSTORE_V1` envelope (including magic,
    /// Argon2id parameter bounds, and hex field lengths) without modifying any files.
    pub fn verify_backup(src: &Path) -> Result<()> {
        let raw_bytes = read_bounded(src)?;
        let _envelope = parse_envelope(&raw_bytes)?;
        Ok(())
    }

    /// Cryptographically verifies that `src` is a valid keystore backup and can be decrypted
    /// with `master_password` (validating both wrapped DEK and encrypted payload AEAD tags).
    pub fn verify_backup_with_password(src: &Path, master_password: &str) -> Result<usize> {
        let ks = Self::unlock(src, master_password)?;
        Ok(ks.record_count())
    }

    /// Reloads the latest on-disk keystore using `master_password`, merges any records present
    /// in `self` that are missing on disk (by UUID), and persists the merged keystore.
    /// Returns the number of newly merged records from disk.
    pub fn reload_and_merge(&mut self, master_password: &str) -> Result<usize> {
        self.ensure_unlocked()?;
        let mut latest = Self::unlock(&self.path, master_password)?;
        let before = latest.records.len();
        for (id, rec) in &self.records {
            latest.records.entry(*id).or_insert_with(|| rec.clone());
        }
        let added_from_local = latest.records.len().saturating_sub(before);
        if added_from_local > 0 {
            latest.save()?;
        }
        let merged_from_disk = latest
            .records
            .keys()
            .filter(|id| !self.records.contains_key(*id))
            .count();
        *self = latest;
        Ok(merged_from_disk)
    }

    /// Authenticates a backup before replacing a destination. Existing bytes are retained
    /// in a private, uniquely named recovery copy; failed authentication never touches them.
    pub fn import_backup_with_password(
        src: &Path,
        dest: &Path,
        master_password: &str,
    ) -> Result<()> {
        let raw_bytes = read_bounded(src)?;
        let backup = Self::unlock(src, master_password)?;
        if *backup
            .revision
            .lock()
            .map_err(|_| FfenError::Keystore("Revision lock poisoned".into()))?
            != Some(Sha256::digest(&raw_bytes).into())
        {
            return Err(FfenError::Keystore(
                "Backup changed during authentication".into(),
            ));
        }
        if same_file_path(src, dest)? {
            return Err(FfenError::Keystore(
                "Backup source and destination must differ".into(),
            ));
        }
        let _lock = lock_destination(dest)?;
        if dest.exists() {
            let previous = read_bounded(dest)?;
            let copy_path =
                dest.with_file_name(format!("keystore_before_import_{}.ffen.db", Uuid::new_v4()));
            let mut copy = crate::secure_fs::create_private_file(&copy_path)?;
            copy.write_all(&previous)?;
            copy.sync_all()?;
            crate::secure_fs::sync_parent(&copy_path)?;
        }
        atomic_write(dest, &raw_bytes)
    }

    /// Legacy structural import can create a new destination only. Replacement requires
    /// [`Self::import_backup_with_password`] so a corrupted backup cannot destroy live keys.
    pub fn import_backup(src: &Path, dest: &Path) -> Result<()> {
        let raw = read_bounded(src)?;
        parse_envelope(&raw)?;
        let _lock = lock_destination(dest)?;
        let mut file = crate::secure_fs::create_private_file(dest)?;
        file.write_all(&raw)?;
        file.sync_all()?;
        crate::secure_fs::sync_parent(dest)?;
        Ok(())
    }

    /// Re-open and authenticate the committed catalog using the live DB key before deletion.
    pub fn verify_persisted(&self) -> Result<()> {
        self.ensure_unlocked()?;
        let _lock = lock_destination(&self.path)?;
        let raw = read_bounded(&self.path)?;
        if *self
            .revision
            .lock()
            .map_err(|_| FfenError::Keystore("Revision lock poisoned".into()))?
            != Some(Sha256::digest(&raw).into())
        {
            return Err(FfenError::Keystore(
                "Keystore changed; original retained".into(),
            ));
        }
        let envelope = parse_envelope(&raw)?;
        let aad = if envelope.header_bound_aad {
            self.header.bound_payload_aad()
        } else {
            AAD_PAYLOAD.to_vec()
        };
        let records = decrypt_payload(
            &self.db_key,
            &envelope.payload_nonce_hex,
            &envelope.payload_ct_hex,
            &aad,
        )?;
        if records != self.records {
            return Err(FfenError::Keystore(
                "Persisted key catalog mismatch; original retained".into(),
            ));
        }
        Ok(())
    }

    /// Returns the number of key records currently loaded in memory (0 when locked).
    pub fn record_count(&self) -> usize {
        self.records.len()
    }

    /// Encrypts the current records map with `DB_KEY` and writes the keystore envelope
    /// atomically to disk.
    pub fn save(&self) -> Result<()> {
        self.ensure_unlocked()?;
        let _lock = lock_destination(&self.path)?;
        let mut revision = self
            .revision
            .lock()
            .map_err(|_| FfenError::Keystore("Keystore revision lock poisoned".into()))?;
        let current = match fs::read(&self.path) {
            Ok(raw) => Some(Sha256::digest(raw).into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        if current != *revision {
            return Err(FfenError::Keystore(
                "Keystore changed in another instance. Lock and unlock it again before saving."
                    .into(),
            ));
        }
        let envelope_bytes = self.build_envelope_bytes()?;
        atomic_write(&self.path, &envelope_bytes)?;
        *revision = Some(Sha256::digest(&envelope_bytes).into());
        Ok(())
    }

    fn build_envelope_bytes(&self) -> Result<Vec<u8>> {
        let plaintext = Zeroizing::new(serde_json::to_vec(&self.records)?);
        if plaintext.len() as u64 > MAX_KEYSTORE_BYTES / 2 - 4096 {
            return Err(FfenError::Keystore("Keystore capacity exceeded (64 MiB). Use a separate keystore; existing keys and originals retained.".into()));
        }
        let payload_nonce = random_bytes::<NONCE_LEN>();
        let payload_aad = self.header.bound_payload_aad();
        let cipher = Aes256Gcm::new_from_slice(&*self.db_key)
            .map_err(|e| FfenError::Crypto(e.to_string()))?;
        let payload_ct = cipher
            .encrypt(
                Nonce::from_slice(&payload_nonce),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &payload_aad,
                },
            )
            .map_err(|e| FfenError::Crypto(format!("Failed to encrypt keystore payload: {e}")))?;

        let mut payload_nonce_hex_buf = [0u8; NONCE_LEN * 2];
        hex::encode_to_slice(payload_nonce, &mut payload_nonce_hex_buf)
            .map_err(|e| FfenError::Crypto(e.to_string()))?;
        let payload_nonce_hex =
            std::str::from_utf8(&payload_nonce_hex_buf).expect("hex output is ASCII");
        let payload_ct_hex = hex::encode(payload_ct);

        let envelope = KeystoreEnvelopeRef {
            magic: KEYSTORE_MAGIC,
            schema_version: 2,
            header_bound_aad: true,
            argon2_salt_hex: &self.header.argon2_salt_hex,
            argon2_m_cost: self.header.kdf_params.m_cost,
            argon2_t_cost: self.header.kdf_params.t_cost,
            argon2_p_cost: self.header.kdf_params.p_cost,
            master_wrapped_dek_nonce_hex: &self.header.master_wrapped_dek_nonce_hex,
            master_wrapped_dek_ct_hex: &self.header.master_wrapped_dek_ct_hex,
            recovery_salt_hex: &self.header.recovery_salt_hex,
            recovery_kdf_params: self.header.recovery_kdf_params,
            recovery_wrapped_dek_nonce_hex: &self.header.recovery_wrapped_dek_nonce_hex,
            recovery_wrapped_dek_ct_hex: &self.header.recovery_wrapped_dek_ct_hex,
            payload_nonce_hex,
            payload_ct_hex: &payload_ct_hex,
        };

        let bytes = serde_json::to_vec_pretty(&envelope)?;
        if bytes.len() as u64 > MAX_KEYSTORE_BYTES {
            return Err(FfenError::Keystore("Keystore capacity exceeded (64 MiB). Existing database and originals retained; create a separate keystore.".into()));
        }
        Ok(bytes)
    }

    fn ensure_unlocked(&self) -> Result<()> {
        if self.unlocked {
            Ok(())
        } else {
            Err(FfenError::KeystoreLocked)
        }
    }
}

impl Drop for Keystore {
    fn drop(&mut self) {
        self.lock();
    }
}

// ---------------------------------------------------------------------------
// Internal cryptographic and I/O helpers
// ---------------------------------------------------------------------------

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    OsRng.fill_bytes(&mut buf);
    buf
}

fn random_key_32() -> Zeroizing<[u8; KEY_LEN]> {
    Zeroizing::new(random_bytes::<KEY_LEN>())
}

pub(crate) fn derive_kek(
    secret: &[u8],
    salt: &[u8; SALT_LEN],
    kdf_params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    static KDF_BUDGET: Mutex<()> = Mutex::new(());
    let _budget = KDF_BUDGET
        .lock()
        .map_err(|_| FfenError::Kdf("KDF budget lock poisoned".into()))?;
    kdf_params.validate()?;
    if (kdf_params.m_cost > 262_144 || kdf_params.t_cost > 6 || kdf_params.p_cost > 4)
        && !TRUSTED_LEGACY_KDF.with(|v| v.get())
    {
        return Err(FfenError::Kdf("KDF exceeds interactive budget (256 MiB, t=6, p=4). This file requires offline recovery with its original trusted tool.".into()));
    }
    let params = Params::new(
        kdf_params.m_cost,
        kdf_params.t_cost,
        kdf_params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|e| FfenError::Kdf(format!("Invalid Argon2id parameters: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    argon2
        .hash_password_into(secret, salt, &mut *kek)
        .map_err(|e| FfenError::Kdf(format!("Argon2id derivation failed: {e}")))?;
    Ok(kek)
}

fn wrap_key(
    kek: &[u8; KEY_LEN],
    dek: &[u8; KEY_LEN],
    aad: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>)> {
    let nonce = random_bytes::<NONCE_LEN>();
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|e| FfenError::Crypto(e.to_string()))?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: dek.as_slice(),
                aad,
            },
        )
        .map_err(|e| FfenError::Crypto(format!("Key wrap failed: {e}")))?;
    Ok((nonce, ct))
}

fn unwrap_key(
    kek: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let cipher = Aes256Gcm::new_from_slice(kek).map_err(|e| FfenError::Crypto(e.to_string()))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| FfenError::AuthenticationFailed)?,
    );

    if plaintext.len() != KEY_LEN {
        return Err(FfenError::InvalidFormat(format!(
            "Unwrapped DEK has unexpected length: {}",
            plaintext.len()
        )));
    }

    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&plaintext);
    Ok(key)
}

fn decrypt_payload(
    db_key: &[u8; KEY_LEN],
    nonce_hex: &str,
    ct_hex: &str,
    aad: &[u8],
) -> Result<HashMap<Uuid, KeyRecord>> {
    let nonce = decode_fixed_hex::<NONCE_LEN>(nonce_hex, "payload_nonce")?;
    let ct = decode_hex_vec(ct_hex, "payload_ct")?;

    let cipher = Aes256Gcm::new_from_slice(db_key).map_err(|e| FfenError::Crypto(e.to_string()))?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ct.as_slice(),
                    aad,
                },
            )
            .map_err(|_| FfenError::AuthenticationFailed)?,
    );

    let records: HashMap<Uuid, KeyRecord> = serde_json::from_slice(&plaintext)?;
    Ok(records)
}

/// Reads a keystore file with an upper bound (`MAX_KEYSTORE_BYTES`) to prevent OOM DoS,
/// with brief retry on Windows transient sharing violations during concurrent atomic rename.
fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut attempts = 0u8;
    let file = loop {
        match fs::File::open(path) {
            Ok(f) => break f,
            Err(e)
                if cfg!(windows)
                    && attempts < 5
                    && e.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(15 * u64::from(attempts)));
            }
            Err(e) => return Err(e.into()),
        }
    };
    if let Ok(meta) = file.metadata() {
        if meta.len() > MAX_KEYSTORE_BYTES {
            return Err(FfenError::InvalidFormat(format!(
                "Keystore file exceeds maximum permitted size ({} bytes)",
                MAX_KEYSTORE_BYTES
            )));
        }
    }
    let mut buf = Vec::new();
    let mut limited = file.take(MAX_KEYSTORE_BYTES + 1);
    limited.read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_KEYSTORE_BYTES {
        return Err(FfenError::InvalidFormat(format!(
            "Keystore file exceeds maximum permitted size ({} bytes)",
            MAX_KEYSTORE_BYTES
        )));
    }
    Ok(buf)
}

fn parse_envelope(bytes: &[u8]) -> Result<KeystoreEnvelope> {
    let envelope: KeystoreEnvelope = serde_json::from_slice(bytes)
        .map_err(|e| FfenError::InvalidFormat(format!("Failed to parse keystore envelope: {e}")))?;

    if envelope.magic != KEYSTORE_MAGIC {
        return Err(FfenError::InvalidFormat(format!(
            "Unexpected keystore magic: {}",
            envelope.magic
        )));
    }

    let kdf_params = KdfParams {
        m_cost: envelope.argon2_m_cost,
        t_cost: envelope.argon2_t_cost,
        p_cost: envelope.argon2_p_cost,
    };
    kdf_params.validate()?;
    if let Some(rkdf) = envelope.recovery_kdf_params {
        rkdf.validate()?;
    }

    // Validate all envelope hex fields and structural lengths up front so corrupted or truncated
    // backups are rejected before overwriting any destination file.
    let _ = decode_fixed_hex::<SALT_LEN>(&envelope.argon2_salt_hex, "argon2_salt")?;
    let _ = decode_fixed_hex::<NONCE_LEN>(
        &envelope.master_wrapped_dek_nonce_hex,
        "master_wrapped_dek_nonce",
    )?;
    let master_ct = decode_hex_vec(&envelope.master_wrapped_dek_ct_hex, "master_wrapped_dek_ct")?;
    if master_ct.len() != KEY_LEN + 16 {
        return Err(FfenError::InvalidFormat(format!(
            "Invalid master_wrapped_dek_ct length: expected {} bytes, got {}",
            KEY_LEN + 16,
            master_ct.len()
        )));
    }
    let _ = decode_fixed_hex::<SALT_LEN>(&envelope.recovery_salt_hex, "recovery_salt")?;
    let _ = decode_fixed_hex::<NONCE_LEN>(
        &envelope.recovery_wrapped_dek_nonce_hex,
        "recovery_wrapped_dek_nonce",
    )?;
    let recovery_ct = decode_hex_vec(
        &envelope.recovery_wrapped_dek_ct_hex,
        "recovery_wrapped_dek_ct",
    )?;
    if recovery_ct.len() != KEY_LEN + 16 {
        return Err(FfenError::InvalidFormat(format!(
            "Invalid recovery_wrapped_dek_ct length: expected {} bytes, got {}",
            KEY_LEN + 16,
            recovery_ct.len()
        )));
    }
    let _ = decode_fixed_hex::<NONCE_LEN>(&envelope.payload_nonce_hex, "payload_nonce")?;
    let payload_ct = decode_hex_vec(&envelope.payload_ct_hex, "payload_ct")?;
    if payload_ct.len() < 16 {
        return Err(FfenError::InvalidFormat(format!(
            "Invalid payload_ct length: expected at least 16 bytes, got {}",
            payload_ct.len()
        )));
    }

    Ok(envelope)
}

/// Sidecar locks survive atomic replacement of the DB inode. The OS releases them on crash;
/// the sidecar itself is deliberately never unlinked (unlinking creates a lock race).
struct DestinationLock(fs::File);

impl Drop for DestinationLock {
    fn drop(&mut self) {
        // Explicitly release the shared OS lock before closing our descriptor.
        // A concurrent Unix process spawn can temporarily inherit a descriptor;
        // close alone would leave the lock held until that copy is closed too.
        let _ = self.0.unlock();
    }
}

fn lock_destination(path: &Path) -> Result<DestinationLock> {
    crate::secure_fs::reject_links(path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut name = path.as_os_str().to_os_string();
    name.push(".lock");
    let lock_path = PathBuf::from(name);
    crate::secure_fs::reject_links(&lock_path)?;
    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err(FfenError::Keystore("Unsafe keystore lock path".into()));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(lock_path)?;
    file.try_lock()
        .map_err(|e| FfenError::Keystore(format!("Keystore is in use: {e}")))?;
    Ok(DestinationLock(file))
}

fn same_file_path(a: &Path, b: &Path) -> Result<bool> {
    fn normalize(path: &Path) -> std::io::Result<PathBuf> {
        let mut result = PathBuf::new();
        for component in std::path::absolute(path)?.components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    result.pop();
                }
                _ => result.push(component.as_os_str()),
            }
        }
        Ok(result)
    }
    let a = normalize(a)?;
    let b = normalize(b)?;
    #[cfg(any(windows, target_os = "macos"))]
    {
        Ok(a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase())
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Ok(a == b)
    }
}

fn format_recovery_key(bytes: &[u8; KEY_LEN]) -> String {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    let mut formatted = String::with_capacity(71);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            formatted.push('-');
        }
        formatted.push(HEX_UPPER[(b >> 4) as usize] as char);
        formatted.push(HEX_UPPER[(b & 0x0F) as usize] as char);
    }
    formatted
}

fn parse_recovery_key(input: &str) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut cleaned = Zeroizing::new([0u8; KEY_LEN * 2]);
    let mut len = 0usize;
    for ch in input.chars() {
        if ch.is_ascii_whitespace() || ch == '-' {
            continue;
        }
        if !ch.is_ascii() || len >= cleaned.len() {
            return Err(FfenError::AuthenticationFailed);
        }
        cleaned[len] = ch as u8;
        len += 1;
    }

    if len != KEY_LEN * 2 {
        return Err(FfenError::AuthenticationFailed);
    }

    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hex::decode_to_slice(*cleaned, &mut *out).map_err(|_| FfenError::AuthenticationFailed)?;
    Ok(out)
}

fn decode_fixed_hex<const N: usize>(s: &str, field: &str) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    if s.len() != N * 2 {
        return Err(FfenError::InvalidFormat(format!(
            "Field '{field}' expected {} hex chars ({N} bytes), got {}",
            N * 2,
            s.len()
        )));
    }
    hex::decode_to_slice(s, &mut out)
        .map_err(|e| FfenError::InvalidFormat(format!("Invalid hex in field '{field}': {e}")))?;
    Ok(out)
}

fn decode_hex_vec(s: &str, field: &str) -> Result<Vec<u8>> {
    hex::decode(s)
        .map_err(|e| FfenError::InvalidFormat(format!("Invalid hex in field '{field}': {e}")))
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let tmp_name = format!(
        ".{}.{}.tmp",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("keystore"),
        Uuid::new_v4()
    );
    let tmp_path = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    let write_res = (|| -> Result<()> {
        let mut file = crate::secure_fs::create_private_file(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(FfenError::Io(e));
    }

    crate::secure_fs::sync_parent(path)?;

    Ok(())
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_instance_cannot_overwrite_new_keys_or_password() {
        let tmp = TempDirGuard::new("stale_writer");
        let path = tmp.db_path();
        let (mut first, _) =
            Keystore::initialize_with_params(&path, "old", KdfParams::fast_for_test()).unwrap();
        let mut stale = Keystore::unlock(&path, "old").unwrap();
        let (id, key) = first
            .generate_and_store_key(KeyEntryKind::File, "AES-256-GCM", "new", None, None)
            .unwrap();
        let disk = fs::read(&path).unwrap();
        assert!(stale.save().is_err());
        assert!(stale
            .export_backup(&tmp.0.join("stale-backup.ffen.db"))
            .is_err());
        assert_eq!(fs::read(&path).unwrap(), disk);
        assert!(stale
            .change_master_password("old", "stale-password")
            .is_err());
        first.change_master_password("old", "new-password").unwrap();
        let reloaded = Keystore::unlock(&path, "new-password").unwrap();
        assert_eq!(*reloaded.get_key(id).unwrap(), *key);
        assert!(Keystore::unlock(&path, "stale-password").is_err());
        assert!(
            Keystore::initialize_with_params(&path, "replace", KdfParams::fast_for_test()).is_err()
        );
    }

    #[test]
    fn destination_lock_blocks_save_and_import_without_touching_database() {
        let tmp = TempDirGuard::new("writer_lock");
        let path = tmp.db_path();
        let (ks, _) =
            Keystore::initialize_with_params(&path, "pass", KdfParams::fast_for_test()).unwrap();
        let backup = tmp.0.join("backup.ffen.db");
        ks.export_backup(&backup).unwrap();
        let before = fs::read(&path).unwrap();
        let lock = lock_destination(&path).unwrap();
        assert!(ks.save().is_err());
        assert!(Keystore::import_backup(&backup, &path).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        drop(lock);
        ks.save().unwrap();
        assert!(ks.export_backup(&path).is_err());
    }

    #[test]
    fn destination_lock_is_enforced_across_processes() {
        const PROBE: &str = "FFEN_TEST_LOCK_PROBE";
        if let Some(path) = std::env::var_os(PROBE) {
            assert!(lock_destination(Path::new(&path)).is_err());
            return;
        }
        let tmp = TempDirGuard::new("process_lock");
        let path = tmp.db_path();
        let lock = lock_destination(&path).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "keystore::tests::destination_lock_is_enforced_across_processes",
            ])
            .env(PROBE, &path)
            .status()
            .unwrap();
        assert!(status.success());
        drop(lock);
        assert!(lock_destination(&path).is_ok());
    }

    #[test]
    fn destination_lock_releases_even_with_a_duplicated_handle() {
        let tmp = TempDirGuard::new("duplicated_lock");
        let path = tmp.db_path();
        let lock = lock_destination(&path).unwrap();
        let inherited = lock.0.try_clone().unwrap();
        assert!(lock_destination(&path).is_err());
        drop(lock);
        let next = lock_destination(&path).expect("guard must explicitly release its lock");
        drop(inherited);
        assert!(lock_destination(&path).is_err());
        drop(next);
        assert!(lock_destination(&path).is_ok());
    }

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("ffen_ks_{prefix}_{}", Uuid::new_v4()));
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn db_path(&self) -> PathBuf {
            self.0.join("keystore.ffen.db")
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn initialize_unlock_and_wrong_password() {
        let tmp = TempDirGuard::new("init_unlock");
        let db_path = tmp.db_path();
        assert!(!Keystore::exists(&db_path));

        let (ks, recovery_key) = Keystore::initialize_with_params(
            &db_path,
            "correct-horse-battery-staple",
            KdfParams::fast_for_test(),
        )
        .expect("initialize keystore");

        assert!(Keystore::exists(&db_path));
        assert!(ks.is_unlocked());
        assert_eq!(ks.path(), db_path.as_path());
        assert_eq!(ks.record_count(), 0);

        // Verify recovery key format: 8 groups of 8 uppercase hex chars separated by '-'.
        let parts: Vec<&str> = recovery_key.split('-').collect();
        assert_eq!(parts.len(), 8);
        for part in parts {
            assert_eq!(part.len(), 8);
            assert!(part
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
        }

        drop(ks);

        // Correct password unlocks cleanly.
        let unlocked = Keystore::unlock(&db_path, "correct-horse-battery-staple")
            .expect("unlock with correct password");
        assert!(unlocked.is_unlocked());
        assert_eq!(unlocked.record_count(), 0);

        // Wrong password fails with AuthenticationFailed.
        let err = Keystore::unlock(&db_path, "wrong-password")
            .err()
            .expect("wrong password must fail");
        assert!(
            matches!(err, FfenError::AuthenticationFailed),
            "expected AuthenticationFailed, got {err:?}"
        );
    }

    #[test]
    fn generate_update_retrieve_and_persist_records() {
        let tmp = TempDirGuard::new("persist");
        let db_path = tmp.db_path();

        let (mut ks, _) =
            Keystore::initialize_with_params(&db_path, "master-pass", KdfParams::fast_for_test())
                .expect("init");

        let (outer_id, outer_key) = ks
            .generate_and_store_key(
                KeyEntryKind::OuterWrapper,
                "XChaCha20-Poly1305",
                "secret_folder",
                None,
                None,
            )
            .expect("store outer wrapper key");

        let (folder_id, folder_key) = ks
            .generate_and_store_key(
                KeyEntryKind::Folder,
                "AES-256-GCM",
                "secret_folder",
                None,
                Some(outer_id),
            )
            .expect("store folder key");

        let (file_id, file_key) = ks
            .generate_and_store_key(
                KeyEntryKind::File,
                "AES-256-GCM",
                "report.pdf",
                Some("docs/report.pdf".to_string()),
                Some(folder_id),
            )
            .expect("store file key");

        ks.update_record(
            outer_id,
            "aabbccddeeff00112233445566778899aabbccddeeff0011".to_string(),
            "deadbeef".to_string(),
            Some("/vaults/secret_folder.ffen".to_string()),
            vec![folder_id],
        )
        .expect("update outer record");

        ks.update_record(
            folder_id,
            "00112233445566778899aabb".to_string(),
            "cafebabe".to_string(),
            None,
            vec![file_id],
        )
        .expect("update folder record");

        assert_eq!(ks.record_count(), 3);
        assert_eq!(*ks.get_key(outer_id).unwrap(), *outer_key);
        assert_eq!(*ks.get_key(folder_id).unwrap(), *folder_key);
        assert_eq!(*ks.get_key(file_id).unwrap(), *file_key);

        // Reload from disk and verify everything persisted.
        drop(ks);
        let reloaded = Keystore::unlock(&db_path, "master-pass").expect("reload");
        assert_eq!(reloaded.record_count(), 3);
        assert_eq!(*reloaded.get_key(outer_id).unwrap(), *outer_key);
        assert_eq!(*reloaded.get_key(folder_id).unwrap(), *folder_key);
        assert_eq!(*reloaded.get_key(file_id).unwrap(), *file_key);

        let outer_rec = reloaded.get_record(outer_id).unwrap();
        assert_eq!(outer_rec.original_name, "secret_folder");
        assert_eq!(
            outer_rec.vault_path.as_deref(),
            Some("/vaults/secret_folder.ffen")
        );
        assert_eq!(outer_rec.children, vec![folder_id]);
        assert_eq!(outer_rec.plaintext_sha256, "deadbeef");

        let file_rec = reloaded.get_record(file_id).unwrap();
        assert_eq!(
            file_rec.original_rel_path.as_deref(),
            Some("docs/report.pdf")
        );
        assert_eq!(file_rec.parent_id, Some(folder_id));

        // Only top-level vaults (parent_id == None, OuterWrapper or Folder) are listed.
        let vaults = reloaded.list_vaults().unwrap();
        assert_eq!(vaults.len(), 1);
        assert_eq!(vaults[0].id, outer_id);
        assert_eq!(vaults[0].kind, KeyEntryKind::OuterWrapper);
        assert_eq!(vaults[0].child_count, 1);
    }

    #[test]
    fn lock_zeroizes_and_blocks_operations() {
        let tmp = TempDirGuard::new("lock");
        let db_path = tmp.db_path();

        let (mut ks, _) =
            Keystore::initialize_with_params(&db_path, "secret", KdfParams::fast_for_test())
                .expect("init");
        let (id, _) = ks
            .generate_and_store_key(KeyEntryKind::File, "AES-256-GCM", "a.txt", None, None)
            .expect("store");

        assert!(ks.is_unlocked());
        assert_eq!(ks.record_count(), 1);

        ks.lock();

        assert!(!ks.is_unlocked());
        assert_eq!(ks.record_count(), 0);
        assert_eq!(*ks.db_key, [0u8; KEY_LEN]);

        assert!(matches!(ks.get_key(id), Err(FfenError::KeystoreLocked)));
        assert!(matches!(ks.get_record(id), Err(FfenError::KeystoreLocked)));
        assert!(matches!(ks.list_vaults(), Err(FfenError::KeystoreLocked)));
        assert!(matches!(ks.save(), Err(FfenError::KeystoreLocked)));
        assert!(matches!(
            ks.generate_and_store_key(KeyEntryKind::File, "AES-256-GCM", "b.txt", None, None),
            Err(FfenError::KeystoreLocked)
        ));
        assert!(matches!(
            ks.update_record(id, String::new(), String::new(), None, Vec::new()),
            Err(FfenError::KeystoreLocked)
        ));
    }

    #[test]
    fn recovery_key_resets_master_password_and_preserves_keys() {
        let tmp = TempDirGuard::new("recovery");
        let db_path = tmp.db_path();

        let (mut ks, recovery_key) =
            Keystore::initialize_with_params(&db_path, "old-password", KdfParams::fast_for_test())
                .expect("init");

        let (id1, key1) = ks
            .generate_and_store_key(
                KeyEntryKind::Folder,
                "AES-256-GCM",
                "single_file_vault",
                None,
                None,
            )
            .expect("store key 1");
        let (id2, key2) = ks
            .generate_and_store_key(
                KeyEntryKind::File,
                "AES-256-GCM",
                "photo.png",
                Some("photo.png".to_string()),
                Some(id1),
            )
            .expect("store key 2");
        drop(ks);

        // Wrong recovery key must fail.
        let bad_err = Keystore::unlock_with_recovery_key(
            &db_path,
            "00000000-00000000-00000000-00000000-00000000-00000000-00000000-00000000",
            "new-password",
        )
        .err()
        .expect("wrong recovery key must fail");
        assert!(matches!(bad_err, FfenError::AuthenticationFailed));

        // Valid recovery key (also test lowercase tolerance) unlocks and rotates master password.
        let recovered = Keystore::unlock_with_recovery_key(
            &db_path,
            &recovery_key.to_lowercase(),
            "new-strong-password",
        )
        .expect("unlock with recovery key");

        assert!(recovered.is_unlocked());
        assert_eq!(recovered.record_count(), 2);
        assert_eq!(*recovered.get_key(id1).unwrap(), *key1);
        assert_eq!(*recovered.get_key(id2).unwrap(), *key2);
        drop(recovered);

        // Old password must no longer work.
        let old_err = Keystore::unlock(&db_path, "old-password")
            .err()
            .expect("old password must fail");
        assert!(matches!(old_err, FfenError::AuthenticationFailed));

        // New password must unlock and preserve all keys.
        let unlocked =
            Keystore::unlock(&db_path, "new-strong-password").expect("unlock with new password");
        assert_eq!(unlocked.record_count(), 2);
        assert_eq!(*unlocked.get_key(id1).unwrap(), *key1);
        assert_eq!(*unlocked.get_key(id2).unwrap(), *key2);
    }

    #[test]
    fn change_master_password_success_and_wrong_current_password() {
        let tmp = TempDirGuard::new("change_pw");
        let db_path = tmp.db_path();

        let (mut ks, recovery_key) =
            Keystore::initialize_with_params(&db_path, "initial-pass", KdfParams::fast_for_test())
                .expect("init");
        let (rec_id, rec_key) = ks
            .generate_and_store_key(
                KeyEntryKind::Folder,
                "AES-256-GCM",
                "important_docs",
                None,
                None,
            )
            .expect("store key");

        // Wrong current password must fail with AuthenticationFailed.
        let wrong_err = ks
            .change_master_password("wrong-current-pass", "updated-pass")
            .expect_err("wrong current password must fail");
        assert!(matches!(wrong_err, FfenError::AuthenticationFailed));

        // Empty new password must fail.
        let empty_err = ks
            .change_master_password("initial-pass", "")
            .expect_err("empty new password must fail");
        assert!(matches!(empty_err, FfenError::Keystore(_)));

        // Valid password change succeeds.
        ks.change_master_password("initial-pass", "rotated-pass")
            .expect("change master password");
        drop(ks);

        // Old password no longer works.
        assert!(matches!(
            Keystore::unlock(&db_path, "initial-pass"),
            Err(FfenError::AuthenticationFailed)
        ));

        // New password unlocks and preserves all records.
        let unlocked = Keystore::unlock(&db_path, "rotated-pass").expect("unlock with new pass");
        assert_eq!(unlocked.record_count(), 1);
        assert_eq!(*unlocked.get_key(rec_id).unwrap(), *rec_key);
        drop(unlocked);

        // Recovery slot is preserved and still works.
        let recovered =
            Keystore::unlock_with_recovery_key(&db_path, &recovery_key, "after-recovery-pass")
                .expect("recovery key should still work");
        assert_eq!(*recovered.get_key(rec_id).unwrap(), *rec_key);
    }

    #[test]
    fn update_vault_path_persists_and_rejects_missing_id() {
        let tmp = TempDirGuard::new("update_path");
        let db_path = tmp.db_path();

        let (mut ks, _) =
            Keystore::initialize_with_params(&db_path, "pass", KdfParams::fast_for_test())
                .expect("init");
        let (vault_id, _) = ks
            .generate_and_store_key(
                KeyEntryKind::OuterWrapper,
                "XChaCha20-Poly1305",
                "archive",
                None,
                None,
            )
            .expect("store key");

        // Missing ID returns KeyNotFound.
        let missing_id = Uuid::new_v4();
        assert!(matches!(
            ks.update_vault_path(missing_id, "/new/path.ffen".to_string()),
            Err(FfenError::KeyNotFound(_))
        ));

        // Valid update persists across reload.
        ks.update_vault_path(vault_id, "/moved/archive.ffen".to_string())
            .expect("update vault path");
        assert_eq!(
            ks.get_record(vault_id).unwrap().vault_path.as_deref(),
            Some("/moved/archive.ffen")
        );
        drop(ks);

        let reloaded = Keystore::unlock(&db_path, "pass").expect("reload");
        assert_eq!(
            reloaded.get_record(vault_id).unwrap().vault_path.as_deref(),
            Some("/moved/archive.ffen")
        );
    }

    #[test]
    fn delete_vault_record_cascades_children_and_persists() {
        let tmp = TempDirGuard::new("delete_cascade");
        let db_path = tmp.db_path();

        let (mut ks, _) =
            Keystore::initialize_with_params(&db_path, "pass", KdfParams::fast_for_test())
                .expect("init");

        // Build hierarchy: outer -> folder -> (file1 via children, file2 via parent_id only).
        let (outer_id, _) = ks
            .generate_and_store_key(
                KeyEntryKind::OuterWrapper,
                "XChaCha20-Poly1305",
                "proj",
                None,
                None,
            )
            .expect("outer");
        let (folder_id, _) = ks
            .generate_and_store_key(
                KeyEntryKind::Folder,
                "AES-256-GCM",
                "proj",
                None,
                Some(outer_id),
            )
            .expect("folder");
        let (file1_id, _) = ks
            .generate_and_store_key(
                KeyEntryKind::File,
                "AES-256-GCM",
                "a.txt",
                Some("a.txt".to_string()),
                Some(folder_id),
            )
            .expect("file1");
        let (file2_id, _) = ks
            .generate_and_store_key(
                KeyEntryKind::File,
                "AES-256-GCM",
                "b.txt",
                Some("b.txt".to_string()),
                Some(folder_id),
            )
            .expect("file2");
        // Unrelated vault that must remain untouched.
        let (other_id, other_key) = ks
            .generate_and_store_key(KeyEntryKind::Folder, "AES-256-GCM", "keep_me", None, None)
            .expect("other");

        ks.update_record(
            outer_id,
            String::new(),
            String::new(),
            None,
            vec![folder_id],
        )
        .expect("link outer -> folder");
        // Only put file1 in folder.children; file2 is linked solely via parent_id.
        ks.update_record(
            folder_id,
            String::new(),
            String::new(),
            None,
            vec![file1_id],
        )
        .expect("link folder -> file1");

        assert_eq!(ks.record_count(), 5);

        // Missing ID returns KeyNotFound.
        assert!(matches!(
            ks.delete_vault_record(Uuid::new_v4()),
            Err(FfenError::KeyNotFound(_))
        ));

        let removed = ks
            .delete_vault_record(outer_id)
            .expect("delete vault record");
        assert_eq!(removed, 4);
        assert_eq!(ks.record_count(), 1);
        assert!(matches!(
            ks.get_record(outer_id),
            Err(FfenError::KeyNotFound(_))
        ));
        assert!(matches!(
            ks.get_record(folder_id),
            Err(FfenError::KeyNotFound(_))
        ));
        assert!(matches!(
            ks.get_record(file1_id),
            Err(FfenError::KeyNotFound(_))
        ));
        assert!(matches!(
            ks.get_record(file2_id),
            Err(FfenError::KeyNotFound(_))
        ));
        assert_eq!(*ks.get_key(other_id).unwrap(), *other_key);
        drop(ks);

        // Verify deletion persisted to disk.
        let reloaded = Keystore::unlock(&db_path, "pass").expect("reload");
        assert_eq!(reloaded.record_count(), 1);
        assert_eq!(*reloaded.get_key(other_id).unwrap(), *other_key);
    }

    #[test]
    fn export_and_import_backup_valid_and_invalid() {
        let tmp = TempDirGuard::new("backup");
        let db_path = tmp.db_path();
        let backup_path = tmp.0.join("exported.ffen.db");
        let restored_path = tmp.0.join("restored.ffen.db");

        let (mut ks, _) =
            Keystore::initialize_with_params(&db_path, "backup-pass", KdfParams::fast_for_test())
                .expect("init");
        let (rec_id, rec_key) = ks
            .generate_and_store_key(
                KeyEntryKind::Folder,
                "AES-256-GCM",
                "vault_data",
                None,
                None,
            )
            .expect("store key");

        // Export backup and import it into a new location.
        ks.export_backup(&backup_path).expect("export backup");
        assert!(backup_path.is_file());

        Keystore::import_backup(&backup_path, &restored_path).expect("import valid backup");
        let restored = Keystore::unlock(&restored_path, "backup-pass").expect("unlock restored");
        assert_eq!(restored.record_count(), 1);
        assert_eq!(*restored.get_key(rec_id).unwrap(), *rec_key);
        drop(restored);

        // Invalid JSON file must be rejected without overwriting restored_path.
        let bad_json_path = tmp.0.join("corrupt.db");
        fs::write(&bad_json_path, b"not valid json at all").expect("write corrupt");
        let err = Keystore::import_backup(&bad_json_path, &restored_path)
            .expect_err("invalid json must be rejected");
        assert!(matches!(err, FfenError::InvalidFormat(_)));

        // Wrong magic must be rejected without overwriting restored_path.
        let bad_magic_path = tmp.0.join("bad_magic.db");
        let mut envelope_json: serde_json::Value =
            serde_json::from_slice(&fs::read(&backup_path).unwrap()).unwrap();
        envelope_json["magic"] = serde_json::Value::String("WRONG_MAGIC".to_string());
        fs::write(&bad_magic_path, serde_json::to_vec(&envelope_json).unwrap())
            .expect("write bad magic");
        let err = Keystore::import_backup(&bad_magic_path, &restored_path)
            .expect_err("wrong magic must be rejected");
        assert!(matches!(err, FfenError::InvalidFormat(_)));

        // Original restored keystore must still unlock intact after failed imports.
        let still_intact =
            Keystore::unlock(&restored_path, "backup-pass").expect("restored still intact");
        assert_eq!(*still_intact.get_key(rec_id).unwrap(), *rec_key);
    }

    #[test]
    fn batch_unsaved_generate_update_and_reload() {
        let tmp = TempDirGuard::new("batch_unsaved");
        let db_path = tmp.db_path();

        let (mut ks, _) =
            Keystore::initialize_with_params(&db_path, "batch-pass", KdfParams::fast_for_test())
                .expect("init");

        let (outer_id, outer_key) = ks
            .generate_key_unsaved(
                KeyEntryKind::OuterWrapper,
                "XChaCha20-Poly1305",
                "big_folder",
                None,
                None,
            )
            .expect("unsaved outer");
        let (folder_id, folder_key) = ks
            .generate_key_unsaved(
                KeyEntryKind::Folder,
                "AES-256-GCM",
                "big_folder",
                None,
                Some(outer_id),
            )
            .expect("unsaved folder");

        let mut file_entries = Vec::new();
        for i in 0..50 {
            let (fid, fkey) = ks
                .generate_key_unsaved(
                    KeyEntryKind::File,
                    "AES-256-GCM",
                    format!("file_{i}.txt"),
                    Some(format!("sub/file_{i}.txt")),
                    Some(folder_id),
                )
                .expect("unsaved file");
            file_entries.push((fid, fkey));
        }

        // Before save(), disk should still have 0 records.
        let before_save = Keystore::unlock(&db_path, "batch-pass").expect("unlock before save");
        assert_eq!(before_save.record_count(), 0);
        drop(before_save);

        // Save once after generating all keys.
        ks.save().expect("save generated keys");

        let after_gen = Keystore::unlock(&db_path, "batch-pass").expect("unlock after gen");
        assert_eq!(after_gen.record_count(), 52);
        assert_eq!(*after_gen.get_key(outer_id).unwrap(), *outer_key);
        assert_eq!(*after_gen.get_key(folder_id).unwrap(), *folder_key);
        for (fid, fkey) in &file_entries {
            assert_eq!(*after_gen.get_key(*fid).unwrap(), **fkey);
        }
        drop(after_gen);

        // Batch metadata updates without saving per record.
        let mut child_ids = Vec::with_capacity(file_entries.len());
        for (i, (fid, _)) in file_entries.iter().enumerate() {
            ks.update_record_unsaved(
                *fid,
                format!("nonce_{i:024}"),
                format!("sha_{i:060}"),
                None,
                Vec::new(),
            )
            .expect("unsaved file update");
            child_ids.push(*fid);
        }
        ks.update_record_unsaved(
            folder_id,
            "folder_nonce".to_string(),
            "folder_sha".to_string(),
            None,
            child_ids.clone(),
        )
        .expect("unsaved folder update");
        ks.update_record_unsaved(
            outer_id,
            "outer_nonce".to_string(),
            "outer_sha".to_string(),
            Some("/vaults/big_folder.ffen".to_string()),
            vec![folder_id],
        )
        .expect("unsaved outer update");

        // Missing ID returns KeyNotFound.
        assert!(matches!(
            ks.update_record_unsaved(
                Uuid::new_v4(),
                String::new(),
                String::new(),
                None,
                Vec::new()
            ),
            Err(FfenError::KeyNotFound(_))
        ));

        ks.save().expect("save metadata updates");
        drop(ks);

        // Reload from disk and verify every key and metadata field persisted.
        let reloaded = Keystore::unlock(&db_path, "batch-pass").expect("reload after updates");
        assert_eq!(reloaded.record_count(), 52);
        let outer_rec = reloaded.get_record(outer_id).unwrap();
        assert_eq!(outer_rec.nonce_hex, "outer_nonce");
        assert_eq!(outer_rec.plaintext_sha256, "outer_sha");
        assert_eq!(
            outer_rec.vault_path.as_deref(),
            Some("/vaults/big_folder.ffen")
        );
        assert_eq!(outer_rec.children, vec![folder_id]);

        let folder_rec = reloaded.get_record(folder_id).unwrap();
        assert_eq!(folder_rec.children, child_ids);
        for (i, (fid, fkey)) in file_entries.iter().enumerate() {
            assert_eq!(*reloaded.get_key(*fid).unwrap(), **fkey);
            let rec = reloaded.get_record(*fid).unwrap();
            assert_eq!(rec.nonce_hex, format!("nonce_{i:024}"));
            assert_eq!(rec.plaintext_sha256, format!("sha_{i:060}"));
        }

        // Verify unsaved methods reject locked keystore.
        let mut locked = reloaded;
        locked.lock();
        assert!(matches!(
            locked.generate_key_unsaved(KeyEntryKind::File, "AES-256-GCM", "x.txt", None, None),
            Err(FfenError::KeystoreLocked)
        ));
        assert!(matches!(
            locked.update_record_unsaved(outer_id, String::new(), String::new(), None, Vec::new()),
            Err(FfenError::KeystoreLocked)
        ));
    }

    #[test]
    fn rotate_recovery_key_invalidates_old_and_allows_recovery_with_new() {
        let dir = TempDirGuard::new("rotate_rk");
        let db_path = dir.db_path();
        let kdf = KdfParams::fast_for_test();

        let (mut ks, old_rk) = Keystore::initialize_with_params(&db_path, "master-pass-123", kdf)
            .expect("init keystore");

        // Wrong password must fail without changing recovery key.
        assert!(matches!(
            ks.rotate_recovery_key("wrong-pass"),
            Err(FfenError::AuthenticationFailed)
        ));

        let new_rk = ks
            .rotate_recovery_key("master-pass-123")
            .expect("rotate recovery key");
        assert_ne!(old_rk, new_rk);
        drop(ks);

        // Old recovery key must no longer work.
        assert!(matches!(
            Keystore::unlock_with_recovery_key(&db_path, &old_rk, "reset-pass-456"),
            Err(FfenError::AuthenticationFailed)
        ));

        // New recovery key must unlock and reset password cleanly.
        let recovered = Keystore::unlock_with_recovery_key(&db_path, &new_rk, "reset-pass-456")
            .expect("recover with new key");
        assert!(recovered.is_unlocked());
    }

    #[test]
    fn rejects_weak_and_excessive_argon2_params() {
        let dir = TempDirGuard::new("kdf_bounds");
        let db_path = dir.db_path();

        // Direct initialization must reject weak or excessive parameters.
        let invalid_cases = [
            KdfParams {
                m_cost: 4096,
                t_cost: 3,
                p_cost: 1,
            },
            KdfParams {
                m_cost: 65_536,
                t_cost: 1,
                p_cost: 1,
            },
            KdfParams {
                m_cost: 65_536,
                t_cost: 3,
                p_cost: 0,
            },
            KdfParams {
                m_cost: MAX_ARGON2_M_COST + 1,
                t_cost: 3,
                p_cost: 1,
            },
            KdfParams {
                m_cost: 65_536,
                t_cost: MAX_ARGON2_T_COST + 1,
                p_cost: 1,
            },
            KdfParams {
                m_cost: 65_536,
                t_cost: 3,
                p_cost: MAX_ARGON2_P_COST + 1,
            },
        ];
        for bad in invalid_cases {
            assert!(
                matches!(bad.validate(), Err(FfenError::Kdf(_))),
                "expected Kdf error for {bad:?}"
            );
            assert!(
                matches!(
                    Keystore::initialize_with_params(&db_path, "pw-12345678", bad),
                    Err(FfenError::Kdf(_))
                ),
                "initialize_with_params must reject {bad:?}"
            );
        }

        // Create a valid keystore, then tamper with its on-disk JSON Argon2 parameters.
        let (ks, rk) = Keystore::initialize_with_params(
            &db_path,
            "valid-pass-123",
            KdfParams::fast_for_test(),
        )
        .expect("init valid keystore");
        drop(ks);

        let raw = fs::read_to_string(&db_path).expect("read envelope");
        let mut json: serde_json::Value = serde_json::from_str(&raw).expect("parse json");
        json["argon2_m_cost"] = serde_json::json!(64);
        json["argon2_t_cost"] = serde_json::json!(1);
        fs::write(
            &db_path,
            serde_json::to_vec_pretty(&json).expect("serialize"),
        )
        .expect("write tampered");

        assert!(matches!(
            Keystore::unlock(&db_path, "valid-pass-123"),
            Err(FfenError::Kdf(_))
        ));
        assert!(matches!(
            Keystore::unlock_with_recovery_key(&db_path, &rk, "new-pass-456"),
            Err(FfenError::Kdf(_))
        ));
    }

    #[test]
    fn debug_output_redacts_key_hex() {
        let sentinel = "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef";
        let record = KeyRecord {
            id: Uuid::new_v4(),
            kind: KeyEntryKind::File,
            algorithm: "AES-256-GCM".to_string(),
            original_name: "secret.txt".to_string(),
            original_rel_path: Some("secret.txt".to_string()),
            key_hex: sentinel.to_string(),
            nonce_hex: "00112233445566778899aabb".to_string(),
            plaintext_sha256: "00".repeat(32),
            created_at: Timestamp::now(),
            parent_id: None,
            vault_path: None,
            children: Vec::new(),
        };
        let dbg = format!("{record:?}");
        assert!(
            !dbg.contains(sentinel),
            "KeyRecord Debug output must never leak key_hex"
        );
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn verify_backup_rejects_corrupted_hex_and_preserves_existing_dest() {
        let dir = TempDirGuard::new("verify_backup");
        let db_path = dir.db_path();
        let bad_backup = dir.0.join("bad_backup.db");

        let (ks, _) =
            Keystore::initialize_with_params(&db_path, "orig-pass-123", KdfParams::fast_for_test())
                .expect("init keystore");
        drop(ks);

        Keystore::verify_backup(&db_path).expect("valid keystore passes verify_backup");

        let orig_bytes = fs::read(&db_path).expect("read original");
        let mut json: serde_json::Value =
            serde_json::from_slice(&orig_bytes).expect("parse original");
        json["master_wrapped_dek_ct_hex"] = serde_json::json!("abcd"); // truncated ciphertext
        fs::write(&bad_backup, serde_json::to_vec(&json).unwrap()).expect("write bad backup");

        assert!(matches!(
            Keystore::verify_backup(&bad_backup),
            Err(FfenError::InvalidFormat(_))
        ));
        assert!(matches!(
            Keystore::import_backup(&bad_backup, &db_path),
            Err(FfenError::InvalidFormat(_))
        ));

        // Existing valid keystore must remain untouched after failed import.
        assert_eq!(fs::read(&db_path).unwrap(), orig_bytes);
        assert!(Keystore::unlock(&db_path, "orig-pass-123").is_ok());
    }
}
